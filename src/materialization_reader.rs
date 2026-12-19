//! Reconstruct immutable source trees from a verified manifest and CAS only.
//!
//! Reconstruction never opens the original Git worktree. The destination is
//! populated in a sibling staging directory and published with a directory
//! rename after every entry has been written successfully.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use thiserror::Error;

use crate::{
    artifact_store::{ArtifactStore, ArtifactStoreError},
    canonical::ContentDigest,
    source_materialization::{
        MaterializedEntryKind, SourceMaterializationError, load_verified_materialization,
    },
};

#[derive(Debug, Error)]
pub enum MaterializationReconstructionError {
    #[error(transparent)]
    Source(#[from] SourceMaterializationError),
    #[error(transparent)]
    Artifact(#[from] ArtifactStoreError),
    #[error("reconstruction I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("destination already exists: {0}")]
    DestinationExists(PathBuf),
    #[error("destination has no parent directory")]
    MissingParent,
    #[error("symlink target is not valid UTF-8 on this platform")]
    InvalidSymlinkTarget,
}

/// Summary of a successfully reconstructed immutable source tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializationReconstruction {
    pub manifest_digest: ContentDigest,
    pub destination: PathBuf,
    pub regular_file_count: usize,
    pub symlink_count: usize,
    pub unresolved_lfs_pointer_count: usize,
    pub gitlink_count: usize,
}

/// Reconstruct a source tree using only the manifest digest and CAS objects.
///
/// The original repository is never consulted. Git LFS pointers are restored
/// byte-for-byte as pointer files; they are not hydrated. Symlinks are created
/// as symlinks and are never followed while populating the destination.
///
/// The destination must not already exist. A sibling staging directory is
/// used so an incomplete reconstruction is not published at the destination.
pub fn reconstruct_source_materialization(
    artifacts: &ArtifactStore,
    manifest_digest: &ContentDigest,
    destination: impl AsRef<Path>,
) -> Result<MaterializationReconstruction, MaterializationReconstructionError> {
    let destination = destination.as_ref().to_path_buf();
    if fs::symlink_metadata(&destination).is_ok() {
        return Err(MaterializationReconstructionError::DestinationExists(
            destination,
        ));
    }

    let manifest = load_verified_materialization(artifacts, manifest_digest)?;
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let name = destination
        .file_name()
        .ok_or(MaterializationReconstructionError::MissingParent)?
        .to_string_lossy();
    let staging = parent.join(format!(".{name}.aseqs-{}", uuid::Uuid::now_v7()));
    fs::create_dir(&staging)?;

    let result = populate_tree(artifacts, &manifest.entries, &staging);
    if let Err(error) = result {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }

    // Do not intentionally overwrite a destination that appeared while the
    // staging tree was being built.
    if fs::symlink_metadata(&destination).is_ok() {
        let _ = fs::remove_dir_all(&staging);
        return Err(MaterializationReconstructionError::DestinationExists(
            destination,
        ));
    }
    if let Err(error) = fs::rename(&staging, &destination) {
        let _ = fs::remove_dir_all(&staging);
        return Err(error.into());
    }

    let mut report = MaterializationReconstruction {
        manifest_digest: manifest_digest.clone(),
        destination,
        regular_file_count: 0,
        symlink_count: 0,
        unresolved_lfs_pointer_count: 0,
        gitlink_count: 0,
    };
    for entry in &manifest.entries {
        match entry.kind {
            MaterializedEntryKind::File => report.regular_file_count += 1,
            MaterializedEntryKind::Symlink => report.symlink_count += 1,
            MaterializedEntryKind::UnresolvedLfsPointer => {
                report.unresolved_lfs_pointer_count += 1
            }
            MaterializedEntryKind::Gitlink => report.gitlink_count += 1,
        }
    }
    Ok(report)
}

fn populate_tree(
    artifacts: &ArtifactStore,
    entries: &[crate::source_materialization::MaterializedSourceEntry],
    root: &Path,
) -> Result<(), MaterializationReconstructionError> {
    for entry in entries {
        let target = root.join(&entry.path);
        let parent = target
            .parent()
            .ok_or(MaterializationReconstructionError::MissingParent)?;
        fs::create_dir_all(parent)?;

        match entry.kind {
            MaterializedEntryKind::Gitlink => {
                fs::create_dir_all(&target)?;
            }
            MaterializedEntryKind::File | MaterializedEntryKind::UnresolvedLfsPointer => {
                let digest = entry.content_digest.as_ref().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "validated file entry has no content digest",
                    )
                })?;
                let bytes = artifacts.get(digest)?;
                if bytes.len() as u64 != entry.byte_length {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("CAS size mismatch while reconstructing {}", entry.path),
                    )
                    .into());
                }
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&target)?;
                file.write_all(&bytes)?;
                file.sync_all()?;
                set_file_executable(&target, entry.executable)?;
            }
            MaterializedEntryKind::Symlink => {
                let digest = entry.content_digest.as_ref().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "validated symlink entry has no content digest",
                    )
                })?;
                let bytes = artifacts.get(digest)?;
                if bytes.len() as u64 != entry.byte_length {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("CAS size mismatch while reconstructing {}", entry.path),
                    )
                    .into());
                }
                create_symlink(&bytes, &target)?;
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn create_symlink(
    target: &[u8],
    destination: &Path,
) -> Result<(), MaterializationReconstructionError> {
    use std::os::unix::{ffi::OsStrExt, fs::symlink};
    symlink(std::ffi::OsStr::from_bytes(target), destination)?;
    Ok(())
}

#[cfg(windows)]
fn create_symlink(
    target: &[u8],
    destination: &Path,
) -> Result<(), MaterializationReconstructionError> {
    use std::os::windows::fs::symlink_file;
    let target = std::str::from_utf8(target)
        .map_err(|_| MaterializationReconstructionError::InvalidSymlinkTarget)?;
    symlink_file(target, destination)?;
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn create_symlink(
    _target: &[u8],
    _destination: &Path,
) -> Result<(), MaterializationReconstructionError> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "symlink reconstruction is unsupported on this platform",
    )
    .into())
}

#[cfg(unix)]
fn set_file_executable(
    path: &Path,
    executable: bool,
) -> Result<(), MaterializationReconstructionError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if executable { 0o755 } else { 0o644 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_file_executable(
    _path: &Path,
    _executable: bool,
) -> Result<(), MaterializationReconstructionError> {
    // The source manifest retains the executable representation even on
    // platforms whose filesystem API cannot express POSIX executable bits.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        canonical::canonical_digest,
        source_materialization::{
            MaterializedSourceEntry, SOURCE_MATERIALIZATION_SCHEMA_VERSION,
            SourceMaterializationManifest, persist_source_materialization,
        },
    };

    #[test]
    fn reconstructs_files_lfs_pointers_and_gitlinks_from_cas_only() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-materialization-reader-{}",
            uuid::Uuid::now_v7()
        ));
        let artifacts = ArtifactStore::open(root.join("cas")).unwrap();
        let file_bytes = b"exact source bytes\0\xff";
        let lfs_bytes = b"version https://git-lfs.github.com/spec/v1\noid sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nsize 4\n";
        let file_digest = artifacts.put(file_bytes).unwrap();
        let lfs_digest = artifacts.put(lfs_bytes).unwrap();
        let manifest = SourceMaterializationManifest {
            schema_version: SOURCE_MATERIALIZATION_SCHEMA_VERSION,
            head_commit: "a".repeat(40),
            workspace_digest: canonical_digest(&serde_json::json!({"workspace": 1})).unwrap(),
            entries: vec![
                MaterializedSourceEntry {
                    path: "module".to_owned(),
                    kind: MaterializedEntryKind::Gitlink,
                    content_digest: None,
                    byte_length: 0,
                    executable: false,
                    gitlink_commit: Some("b".repeat(40)),
                    child_workspace_digest: Some(
                        canonical_digest(&serde_json::json!({"child": 1})).unwrap(),
                    ),
                    child_manifest_digest: Some(
                        canonical_digest(&serde_json::json!({"child_manifest": 1})).unwrap(),
                    ),
                },
                MaterializedSourceEntry {
                    path: "module/src/lib.rs".to_owned(),
                    kind: MaterializedEntryKind::File,
                    content_digest: Some(file_digest),
                    byte_length: file_bytes.len() as u64,
                    executable: true,
                    gitlink_commit: None,
                    child_workspace_digest: None,
                    child_manifest_digest: None,
                },
                MaterializedSourceEntry {
                    path: "vendor/large.bin".to_owned(),
                    kind: MaterializedEntryKind::UnresolvedLfsPointer,
                    content_digest: Some(lfs_digest),
                    byte_length: lfs_bytes.len() as u64,
                    executable: false,
                    gitlink_commit: None,
                    child_workspace_digest: None,
                    child_manifest_digest: None,
                },
            ],
        };

        // The child manifest binding is recursively checked by the loader, so
        // use a real child manifest rather than a synthetic digest.
        let child_manifest = SourceMaterializationManifest {
            schema_version: SOURCE_MATERIALIZATION_SCHEMA_VERSION,
            head_commit: "b".repeat(40),
            workspace_digest: canonical_digest(&serde_json::json!({"child": 1})).unwrap(),
            entries: vec![MaterializedSourceEntry {
                path: "src/lib.rs".to_owned(),
                kind: MaterializedEntryKind::File,
                content_digest: Some(artifacts.put(file_bytes).unwrap()),
                byte_length: file_bytes.len() as u64,
                executable: false,
                gitlink_commit: None,
                child_workspace_digest: None,
                child_manifest_digest: None,
            }],
        };
        let child_digest = persist_source_materialization(&artifacts, &child_manifest).unwrap();
        let mut manifest = manifest;
        manifest.entries[0].child_manifest_digest = Some(child_digest);
        let manifest_digest = persist_source_materialization(&artifacts, &manifest).unwrap();

        let destination = root.join("reconstructed");
        let report = reconstruct_source_materialization(
            &artifacts,
            &manifest_digest,
            &destination,
        )
        .unwrap();
        assert_eq!(report.regular_file_count, 1);
        assert_eq!(report.unresolved_lfs_pointer_count, 1);
        assert_eq!(report.gitlink_count, 1);
        assert_eq!(fs::read(destination.join("module/src/lib.rs")).unwrap(), file_bytes);
        assert_eq!(fs::read(destination.join("vendor/large.bin")).unwrap(), lfs_bytes);
        assert!(destination.join("module").is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(destination.join("module/src/lib.rs"))
                .unwrap()
                .permissions()
                .mode();
            assert_ne!(mode & 0o111, 0, "executable representation is restored");
        }
        assert!(matches!(
            reconstruct_source_materialization(&artifacts, &manifest_digest, &destination),
            Err(MaterializationReconstructionError::DestinationExists(_))
        ));

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn reconstructs_symlink_without_following_it() {
        use std::os::unix::fs::read_link;

        let root = std::env::temp_dir().join(format!(
            "aseqs-materialization-symlink-{}",
            uuid::Uuid::now_v7()
        ));
        let artifacts = ArtifactStore::open(root.join("cas")).unwrap();
        let target = b"../target";
        let target_digest = artifacts.put(target).unwrap();
        let manifest = SourceMaterializationManifest {
            schema_version: SOURCE_MATERIALIZATION_SCHEMA_VERSION,
            head_commit: "a".repeat(40),
            workspace_digest: canonical_digest(&serde_json::json!({"workspace": 2})).unwrap(),
            entries: vec![MaterializedSourceEntry {
                path: "links/source".to_owned(),
                kind: MaterializedEntryKind::Symlink,
                content_digest: Some(target_digest),
                byte_length: target.len() as u64,
                executable: false,
                gitlink_commit: None,
                child_workspace_digest: None,
                child_manifest_digest: None,
            }],
        };
        let digest = persist_source_materialization(&artifacts, &manifest).unwrap();
        let destination = root.join("tree");
        reconstruct_source_materialization(&artifacts, &digest, &destination).unwrap();
        assert_eq!(
            read_link(destination.join("links/source")).unwrap(),
            PathBuf::from("../target")
        );
        fs::remove_dir_all(root).unwrap();
    }
}
