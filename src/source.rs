//! Deterministic Git worktree source capture.
//!
//! The snapshot covers non-ignored tracked and untracked files in the working
//! tree. It deliberately excludes the repository's .git metadata and ASEQS's
//! own .aseqs state directory. Submodules, special files, and non-UTF-8 paths
//! are rejected rather than represented ambiguously.

use std::{
    collections::BTreeSet,
    fs,
    path::{Component, Path, PathBuf},
    process::Command,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canonical::ContentDigest;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSnapshot {
    /// Canonical absolute Git worktree root; a locator, not part of the digest.
    pub git_root: String,
    /// Full Git commit object ID at capture time.
    pub head_commit: String,
    /// Whether Git reports any staged, unstaged, or untracked changes.
    pub dirty: bool,
    /// Number of regular-file and symlink entries included in the snapshot.
    pub entry_count: u64,
    /// Digest of the deterministic workspace manifest and file contents.
    pub workspace_digest: ContentDigest,
}

#[derive(Debug, thiserror::Error)]
pub enum SourceCaptureError {
    #[error("Git command failed ({command}): {stderr}")]
    Git {
        command: &'static str,
        stderr: String,
    },
    #[error("source path is not valid UTF-8: {0}")]
    NonUtf8Path(String),
    #[error("unsupported source entry type: {0}")]
    UnsupportedEntry(String),
    #[error("unsafe relative source path: {0}")]
    UnsafePath(String),
    #[error("worktree changed while source capture was running")]
    UnstableCapture,
    #[error("failed to read source entry {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

fn git(root: &Path, args: &[&str], label: &'static str) -> Result<Vec<u8>, SourceCaptureError> {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|error| SourceCaptureError::Git {
            command: label,
            stderr: error.to_string(),
        })?;
    if !output.status.success() {
        return Err(SourceCaptureError::Git {
            command: label,
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(output.stdout)
}

fn append_field(hash: &mut Sha256, tag: u8, bytes: &[u8]) {
    hash.update([tag]);
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

fn validate_relative_path(path: &Path) -> Result<String, SourceCaptureError> {
    if path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(SourceCaptureError::UnsafePath(path.display().to_string()));
    }
    let text = path
        .to_str()
        .ok_or_else(|| SourceCaptureError::NonUtf8Path(path.display().to_string()))?
        .replace('\\', "/");
    if text.is_empty() || text == ".aseqs" || text.starts_with(".aseqs/") {
        return Err(SourceCaptureError::UnsafePath(text));
    }
    Ok(text)
}

/// Capture HEAD identity and a deterministic snapshot of the current worktree.
///
/// Git's standard ignore rules are honored. Deleted tracked files are absent
/// from the workspace snapshot; staged/unstaged changes are reflected in file
/// bytes and the dirty flag. Git submodules are rejected until recursive,
/// pinned submodule capture is implemented.
fn capture_source_once(root: &Path) -> Result<SourceSnapshot, SourceCaptureError> {
    let requested_root = root;
    let top = git(
        requested_root,
        &["rev-parse", "--show-toplevel"],
        "rev-parse",
    )?;
    let top = String::from_utf8(top)
        .map_err(|error| SourceCaptureError::NonUtf8Path(error.to_string()))?;
    let root = PathBuf::from(top.trim_end_matches(['\r', '\n']))
        .canonicalize()
        .map_err(|source| SourceCaptureError::Io {
            path: requested_root.display().to_string(),
            source,
        })?;
    let git_root = root.to_string_lossy().into_owned();

    let head = git(&root, &["rev-parse", "--verify", "HEAD"], "resolve HEAD")?;
    let head_commit = String::from_utf8(head)
        .map_err(|error| SourceCaptureError::Git {
            command: "resolve HEAD",
            stderr: error.to_string(),
        })?
        .trim()
        .to_owned();
    if !matches!(head_commit.len(), 40 | 64)
        || !head_commit.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(SourceCaptureError::Git {
            command: "resolve HEAD",
            stderr: "Git returned an invalid object ID".to_owned(),
        });
    }

    let status = git(
        &root,
        &[
            "status",
            "--porcelain=v2",
            "--untracked-files=all",
            "--ignore-submodules=none",
            "--",
            ".",
            ":(exclude).aseqs/**",
        ],
        "inspect worktree status",
    )?;
    let dirty = !status.is_empty();

    let listing = git(
        &root,
        &[
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ],
        "list source files",
    )?;
    let mut paths = BTreeSet::new();
    for raw in listing
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let raw_path = std::str::from_utf8(raw)
            .map_err(|error| SourceCaptureError::NonUtf8Path(error.to_string()))?;
        if raw_path == ".aseqs" || raw_path.starts_with(".aseqs/") {
            continue;
        }
        let path = PathBuf::from(raw_path);
        let normalized = validate_relative_path(&path)?;
        paths.insert((normalized, path));
    }

    let mut hash = Sha256::new();
    append_field(&mut hash, 0, b"ASEQS-WORKSPACE-SNAPSHOT-v1");
    append_field(&mut hash, 1, head_commit.as_bytes());
    let mut entry_count = 0_u64;

    for (normalized, relative) in paths {
        let absolute = root.join(&relative);
        let metadata = match fs::symlink_metadata(&absolute) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(SourceCaptureError::Io {
                    path: normalized,
                    source,
                });
            }
        };
        append_field(&mut hash, 2, normalized.as_bytes());

        if metadata.file_type().is_symlink() {
            let target = fs::read_link(&absolute).map_err(|source| SourceCaptureError::Io {
                path: normalized.clone(),
                source,
            })?;
            let target_text = target.to_str().ok_or_else(|| {
                SourceCaptureError::NonUtf8Path(format!("symlink target for {normalized}"))
            })?;
            append_field(&mut hash, 3, b"symlink");
            append_field(&mut hash, 4, target_text.as_bytes());
        } else if metadata.is_file() {
            let bytes = fs::read(&absolute).map_err(|source| SourceCaptureError::Io {
                path: normalized.clone(),
                source,
            })?;
            append_field(&mut hash, 3, b"file");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let executable = metadata.permissions().mode() & 0o111 != 0;
                append_field(
                    &mut hash,
                    5,
                    if executable {
                        &b"executable"[..]
                    } else {
                        &b"regular"[..]
                    },
                );
            }
            #[cfg(not(unix))]
            append_field(&mut hash, 5, b"regular");
            append_field(&mut hash, 6, &bytes);
        } else {
            return Err(SourceCaptureError::UnsupportedEntry(normalized));
        }
        entry_count += 1;
    }

    let digest = format!("sha256:{:x}", hash.finalize());
    let workspace_digest =
        ContentDigest::parse(digest).expect("SHA-256 output always has the canonical digest form");
    Ok(SourceSnapshot {
        git_root,
        head_commit,
        dirty,
        entry_count,
        workspace_digest,
    })
}


/// Capture a source snapshot twice and reject captures that observe different
/// repository or worktree states. This detects many concurrent-write races,
/// but is not an atomic filesystem snapshot: a writer that changes and restores
/// content between observations can still evade detection.
pub fn capture_source(root: impl AsRef<Path>) -> Result<SourceSnapshot, SourceCaptureError> {
    let root = root.as_ref();
    let first = capture_source_once(root)?;
    let second = capture_source_once(root)?;
    if first != second {
        return Err(SourceCaptureError::UnstableCapture);
    }
    Ok(second)
}
