//! Deterministic Git worktree source capture.
//!
//! The snapshot covers non-ignored tracked and untracked files in the working
//! tree. It deliberately excludes the repository's .git metadata and ASEQS's
//! own .aseqs state directory. Initialized submodules are captured recursively;
//! unresolved Git LFS pointers are identified without fetching their payloads.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Component, Path, PathBuf},
    process::Command,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    artifact_store::ArtifactStore,
    canonical::ContentDigest,
    source_materialization::{
        MaterializedEntryKind, MaterializedSourceEntry, SOURCE_MATERIALIZATION_SCHEMA_VERSION,
        SourceMaterializationError, SourceMaterializationManifest, persist_source_materialization,
    },
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSnapshot {
    /// Canonical absolute Git worktree root; a locator, not part of the digest.
    pub git_root: String,
    /// Full Git commit object ID at capture time.
    pub head_commit: String,
    /// Whether Git reports any staged, unstaged, or untracked changes.
    pub dirty: bool,
    /// Number of file, symlink, and recursive submodule entries included.
    pub entry_count: u64,
    /// Number of unresolved Git LFS pointer files represented in this snapshot.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unresolved_lfs_pointer_count: u64,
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
    #[error("source materialization failed: {0}")]
    Materialization(String),
    #[error("invalid or unsupported submodule at {path}: {reason}")]
    Submodule { path: String, reason: String },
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

fn is_zero(value: &u64) -> bool {
    *value == 0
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
    if text.is_empty() {
        return Err(SourceCaptureError::UnsafePath(text));
    }
    Ok(text)
}

/// Capture HEAD identity and a deterministic snapshot of the current worktree.
///
/// Git's standard ignore rules are honored. Deleted tracked files are absent
/// from the workspace snapshot; staged/unstaged changes are reflected in file
/// bytes and the dirty flag. Initialized submodules must match their pinned
/// gitlink commits and are recursively captured.
const MAX_SUBMODULE_DEPTH: usize = 16;
const LFS_POINTER_VERSION: &str = "version https://git-lfs.github.com/spec/v1";
const MAX_LFS_POINTER_BYTES: usize = 1024;

/// Return true only for a conservative, canonical Git LFS v1 pointer document.
/// The exact original bytes remain the manifest payload; parsing is for typed
/// classification only and never fetches or verifies the referenced object.
fn is_lfs_pointer(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() >= MAX_LFS_POINTER_BYTES || !bytes.ends_with(b"\n") {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    if !text.is_ascii() || text.contains('\r') {
        return false;
    }
    let mut lines = text[..text.len() - 1].split('\n');
    if lines.next() != Some(LFS_POINTER_VERSION) {
        return false;
    }

    let mut oid_seen = false;
    let mut size_seen = false;
    let mut previous_key: Option<&str> = None;
    let mut extension_priorities = BTreeSet::new();
    for line in lines {
        if line.is_empty() {
            return false;
        }
        let Some((key, value)) = line.split_once(' ') else {
            return false;
        };
        if value.is_empty()
            || value.starts_with(' ')
            || previous_key.is_some_and(|previous| previous >= key)
        {
            return false;
        }
        previous_key = Some(key);

        if let Some(extension) = key.strip_prefix("ext-") {
            if oid_seen || size_seen {
                return false;
            }
            let Some((priority, name)) = extension.split_once('-') else {
                return false;
            };
            if priority.len() != 1
                || !priority.bytes().all(|byte| byte.is_ascii_digit())
                || name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                || !extension_priorities.insert(priority.to_owned())
                || !is_sha256_oid(value.strip_prefix("sha256:").unwrap_or_default())
            {
                return false;
            }
            continue;
        }
        if key == "oid" {
            if oid_seen
                || size_seen
                || !is_sha256_oid(value.strip_prefix("sha256:").unwrap_or_default())
            {
                return false;
            }
            oid_seen = true;
            continue;
        }
        if key == "size" {
            if !oid_seen
                || size_seen
                || (value.len() > 1 && value.starts_with('0'))
                || !value.bytes().all(|byte| byte.is_ascii_digit())
                || value.parse::<i64>().is_err()
            {
                return false;
            }
            size_seen = true;
            continue;
        }
        return false;
    }
    oid_seen && size_seen
}

fn is_sha256_oid(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn gitlinks(root: &Path) -> Result<BTreeMap<String, (PathBuf, String)>, SourceCaptureError> {
    let index = git(
        root,
        &["ls-files", "--stage", "-z"],
        "list staged source entries",
    )?;
    let mut result = BTreeMap::new();
    for record in index
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty())
    {
        let separator = record
            .iter()
            .position(|byte| *byte == b'\t')
            .ok_or_else(|| SourceCaptureError::Git {
                command: "parse staged source entries",
                stderr: "Git returned a malformed index record".to_owned(),
            })?;
        let (metadata, raw_path_with_tab) = record.split_at(separator);
        let raw_path = &raw_path_with_tab[1..];
        let metadata = std::str::from_utf8(metadata)
            .map_err(|error| SourceCaptureError::NonUtf8Path(error.to_string()))?;
        let mut fields = metadata.split_ascii_whitespace();
        let mode = fields.next().unwrap_or_default();
        let object_id = fields.next().unwrap_or_default();
        let stage = fields.next().unwrap_or_default();
        if fields.next().is_some() || object_id.is_empty() || stage != "0" {
            return Err(SourceCaptureError::Git {
                command: "parse staged source entries",
                stderr: "unmerged or malformed index entry".to_owned(),
            });
        }
        if mode == "160000" {
            let raw_path = std::str::from_utf8(raw_path)
                .map_err(|error| SourceCaptureError::NonUtf8Path(error.to_string()))?;
            let relative = PathBuf::from(raw_path);
            let normalized = validate_relative_path(&relative)?;
            if object_id.len() != 40 && object_id.len() != 64 {
                return Err(SourceCaptureError::Submodule {
                    path: normalized,
                    reason: "gitlink has an invalid object ID".to_owned(),
                });
            }
            if !object_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(SourceCaptureError::Submodule {
                    path: normalized,
                    reason: "gitlink has a non-hexadecimal object ID".to_owned(),
                });
            }
            if result
                .insert(normalized.clone(), (relative, object_id.to_owned()))
                .is_some()
            {
                return Err(SourceCaptureError::Submodule {
                    path: normalized,
                    reason: "duplicate gitlink path".to_owned(),
                });
            }
        }
    }
    Ok(result)
}

fn capture_source_once(root: &Path) -> Result<SourceSnapshot, SourceCaptureError> {
    capture_source_once_at_depth(root, 0).map(|(snapshot, _)| snapshot)
}

type MaterializedCapture = (SourceMaterializationManifest, ContentDigest);

fn capture_source_once_at_depth(
    root: &Path,
    depth: usize,
) -> Result<(SourceSnapshot, Option<MaterializedCapture>), SourceCaptureError> {
    capture_source_once_at_depth_with_artifacts(root, depth, None)
}

fn capture_source_once_at_depth_with_artifacts(
    root: &Path,
    depth: usize,
    artifacts: Option<&ArtifactStore>,
) -> Result<(SourceSnapshot, Option<MaterializedCapture>), SourceCaptureError> {
    if depth > MAX_SUBMODULE_DEPTH {
        return Err(SourceCaptureError::Submodule {
            path: root.display().to_string(),
            reason: format!("maximum nesting depth ({MAX_SUBMODULE_DEPTH}) exceeded"),
        });
    }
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

    let status = if depth == 0 {
        git(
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
        )?
    } else {
        git(
            &root,
            &[
                "status",
                "--porcelain=v2",
                "--untracked-files=all",
                "--ignore-submodules=none",
            ],
            "inspect worktree status",
        )?
    };
    let dirty = !status.is_empty();

    let mut submodules = gitlinks(&root)?;
    if depth == 0 {
        submodules.retain(|path, _| path != ".aseqs" && !path.starts_with(".aseqs/"));
    }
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
    let mut paths = BTreeMap::new();
    for raw in listing
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let raw_path = std::str::from_utf8(raw)
            .map_err(|error| SourceCaptureError::NonUtf8Path(error.to_string()))?;
        if depth == 0 && (raw_path == ".aseqs" || raw_path.starts_with(".aseqs/")) {
            continue;
        }
        let path = PathBuf::from(raw_path);
        let normalized = validate_relative_path(&path)?;
        if !submodules.contains_key(&normalized) {
            paths.insert(normalized, path);
        }
    }

    let mut hash = Sha256::new();
    append_field(&mut hash, 0, b"ASEQS-WORKSPACE-SNAPSHOT-v3");
    append_field(&mut hash, 1, head_commit.as_bytes());
    let mut entry_count = 0_u64;
    let mut unresolved_lfs_pointer_count = 0_u64;
    let mut materialized_entries = Vec::new();
    let mut manifest_paths: BTreeSet<String> = paths.keys().cloned().collect();
    manifest_paths.extend(submodules.keys().cloned());

    // File and gitlink records share one path-sorted manifest namespace.
    for normalized in manifest_paths {
        if let Some((relative, expected_commit)) = submodules.get(&normalized) {
            let expected_path = root.join(relative);
            let actual_path =
                expected_path
                    .canonicalize()
                    .map_err(|source| SourceCaptureError::Submodule {
                        path: normalized.clone(),
                        reason: format!("submodule is not initialized or accessible: {source}"),
                    })?;
            if actual_path != expected_path {
                return Err(SourceCaptureError::Submodule {
                    path: normalized.clone(),
                    reason: "submodule resolves outside its expected worktree path".to_owned(),
                });
            }
            let (child, child_materialization) =
                capture_source_once_at_depth_with_artifacts(&actual_path, depth + 1, artifacts)
                    .map_err(|error| SourceCaptureError::Submodule {
                        path: normalized.clone(),
                        reason: error.to_string(),
                    })?;
            if child.head_commit != *expected_commit {
                return Err(SourceCaptureError::Submodule {
                    path: normalized.clone(),
                    reason: format!(
                        "checked-out HEAD {} does not match pinned gitlink {}",
                        child.head_commit, expected_commit
                    ),
                });
            }
            append_field(&mut hash, 7, normalized.as_bytes());
            append_field(&mut hash, 8, expected_commit.as_bytes());
            append_field(&mut hash, 9, child.head_commit.as_bytes());
            append_field(&mut hash, 10, child.workspace_digest.as_str().as_bytes());
            entry_count += 1 + child.entry_count;
            if let (Some(artifacts), Some((child_manifest, child_manifest_digest))) =
                (artifacts, child_materialization)
            {
                materialized_entries.push(MaterializedSourceEntry {
                    path: normalized.clone(),
                    kind: MaterializedEntryKind::Gitlink,
                    content_digest: None,
                    byte_length: 0,
                    executable: false,
                    gitlink_commit: Some(expected_commit.clone()),
                    child_workspace_digest: Some(child.workspace_digest.clone()),
                    child_manifest_digest: Some(child_manifest_digest),
                });
                for mut child_entry in child_manifest.entries {
                    child_entry.path = format!("{normalized}/{}", child_entry.path);
                    materialized_entries.push(child_entry);
                }
                let _ = artifacts;
            }
            continue;
        }

        let relative = paths
            .get(&normalized)
            .expect("manifest path must be a file or submodule");
        let absolute = root.join(relative);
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
            if let Some(artifacts) = artifacts {
                let digest = artifacts
                    .put(target_text.as_bytes())
                    .map_err(|error| SourceCaptureError::Materialization(error.to_string()))?;
                materialized_entries.push(MaterializedSourceEntry {
                    path: normalized.clone(),
                    kind: MaterializedEntryKind::Symlink,
                    content_digest: Some(digest),
                    byte_length: target_text.len() as u64,
                    executable: false,
                    gitlink_commit: None,
                    child_workspace_digest: None,
                    child_manifest_digest: None,
                });
            }
        } else if metadata.is_file() {
            let bytes = fs::read(&absolute).map_err(|source| SourceCaptureError::Io {
                path: normalized.clone(),
                source,
            })?;
            let is_pointer = is_lfs_pointer(&bytes);
            append_field(
                &mut hash,
                3,
                if is_pointer {
                    &b"lfs-pointer-unresolved"[..]
                } else {
                    &b"file"[..]
                },
            );
            if is_pointer {
                unresolved_lfs_pointer_count += 1;
            }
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
            if let Some(artifacts) = artifacts {
                let digest = artifacts
                    .put(&bytes)
                    .map_err(|error| SourceCaptureError::Materialization(error.to_string()))?;
                materialized_entries.push(MaterializedSourceEntry {
                    path: normalized.clone(),
                    kind: if is_pointer {
                        MaterializedEntryKind::UnresolvedLfsPointer
                    } else {
                        MaterializedEntryKind::File
                    },
                    content_digest: Some(digest),
                    byte_length: bytes.len() as u64,
                    executable: {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            metadata.permissions().mode() & 0o111 != 0
                        }
                        #[cfg(not(unix))]
                        {
                            false
                        }
                    },
                    gitlink_commit: None,
                    child_workspace_digest: None,
                    child_manifest_digest: None,
                });
            }
        } else {
            return Err(SourceCaptureError::UnsupportedEntry(normalized));
        }
        entry_count += 1;
    }

    let digest = format!("sha256:{:x}", hash.finalize());
    let workspace_digest =
        ContentDigest::parse(digest).expect("SHA-256 output always has the canonical digest form");
    let snapshot = SourceSnapshot {
        git_root,
        head_commit: head_commit.clone(),
        dirty,
        entry_count,
        unresolved_lfs_pointer_count,
        workspace_digest: workspace_digest.clone(),
    };
    let materialization = if let Some(artifacts) = artifacts {
        materialized_entries.sort_by(|left, right| left.path.cmp(&right.path));
        let manifest = SourceMaterializationManifest {
            schema_version: SOURCE_MATERIALIZATION_SCHEMA_VERSION,
            head_commit,
            workspace_digest,
            entries: materialized_entries,
        };
        let digest = persist_source_materialization(artifacts, &manifest).map_err(
            |error: SourceMaterializationError| {
                SourceCaptureError::Materialization(error.to_string())
            },
        )?;
        Some((manifest, digest))
    } else {
        None
    };
    Ok((snapshot, materialization))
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

/// Capture twice, publishing exact source bytes to CAS during the second
/// observation itself. A failed or unstable capture may leave unreferenced CAS
/// objects; the artifact-store garbage collector owns their later retirement.
pub fn capture_source_materialized(
    root: impl AsRef<Path>,
    artifacts: &ArtifactStore,
) -> Result<(SourceSnapshot, ContentDigest), SourceCaptureError> {
    let root = root.as_ref();
    let first = capture_source_once(root)?;
    let (second, materialization) =
        capture_source_once_at_depth_with_artifacts(root, 0, Some(artifacts))?;
    if first != second {
        return Err(SourceCaptureError::UnstableCapture);
    }
    let (_, manifest_digest) = materialization.ok_or_else(|| {
        SourceCaptureError::Materialization("materialization was not produced".to_owned())
    })?;
    Ok((second, manifest_digest))
}
