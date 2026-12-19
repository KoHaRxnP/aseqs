//! Filesystem-backed content-addressed artifact storage.
//!
//! Artifacts are immutable and addressed by their SHA-256 digest. Writes stage
//! bytes in the store, fsync the staged file, and publish with a no-clobber
//! hard link so concurrent writers cannot replace an existing object.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::canonical::{ContentDigest, DigestFormatError};

#[derive(Debug, Error)]
pub enum ArtifactStoreError {
    #[error("artifact I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    InvalidDigest(#[from] DigestFormatError),
    #[error("artifact content does not match its address: {0}")]
    DigestMismatch(String),
    #[error("artifact digest is not present: {0}")]
    NotFound(String),
    #[error("artifact store root must be a directory")]
    InvalidRoot,
}

/// Integrity classification for a filesystem entry found during inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArtifactInventoryIntegrity {
    Valid,
    Corrupt,
    InvalidAddress,
    Unreadable,
}

/// A filesystem object discovered under the CAS object directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactInventoryEntry {
    pub digest: Option<ContentDigest>,
    pub relative_path: String,
    pub size_bytes: Option<u64>,
    /// Filesystem modification time in Unix seconds, when available.
    pub modified_unix_seconds: Option<u64>,
    pub integrity: ArtifactInventoryIntegrity,
}

/// Read-only snapshot of CAS objects and staging entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactInventory {
    pub objects: Vec<ArtifactInventoryEntry>,
    pub staging_entries: Vec<String>,
}

/// Result of examining one staging entry during explicit recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StagingRecoveryDisposition {
    Removed,
    RetainedRecent,
    RetainedInvalidName,
    RetainedNonRegular,
    RetainedUnknownTimestamp,
    Failed,
}

/// Per-entry outcome from conservative staging recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagingRecoveryEntry {
    pub name: String,
    pub disposition: StagingRecoveryDisposition,
    pub detail: Option<String>,
}

/// Report from an explicit staging cleanup under exclusive lifecycle access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagingRecoveryReport {
    pub cutoff_unix_seconds: u64,
    pub entries: Vec<StagingRecoveryEntry>,
}

/// Immutable SHA-256-addressed filesystem storage.
#[derive(Debug, Clone)]
pub struct ArtifactStore {
    root: PathBuf,
}

/// Holds a store-scoped advisory lock for the lifetime of the guard.
///
/// The lock file is intentionally persistent; the operating system releases
/// the lock when the handle is dropped or the process exits.
pub(crate) struct ArtifactLifecycleGuard {
    _file: File,
}

impl ArtifactStore {
    /// Open or initialize a store directory.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, ArtifactStoreError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        if !root.is_dir() {
            return Err(ArtifactStoreError::InvalidRoot);
        }
        let staging = root.join(".staging");
        fs::create_dir_all(staging)?;
        Ok(Self { root })
    }

    /// Acquire a shared lifecycle lock. Writers and attachments use shared
    /// access; a future collector must acquire exclusive access.
    pub(crate) fn lock_shared(&self) -> Result<ArtifactLifecycleGuard, ArtifactStoreError> {
        self.lock_lifecycle(false)
    }

    /// Acquire exclusive lifecycle access for maintenance operations.
    ///
    /// Callers must acquire this before opening a SQLite write transaction.
    pub(crate) fn lock_exclusive(&self) -> Result<ArtifactLifecycleGuard, ArtifactStoreError> {
        self.lock_lifecycle(true)
    }

    fn lock_lifecycle(
        &self,
        exclusive: bool,
    ) -> Result<ArtifactLifecycleGuard, ArtifactStoreError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.root.join(".aseqs-lifecycle.lock"))?;
        if exclusive {
            FileExt::lock_exclusive(&file)?;
        } else {
            FileExt::lock_shared(&file)?;
        }
        Ok(ArtifactLifecycleGuard { _file: file })
    }

    /// Store bytes once and return their stable content address.
    ///
    /// Repeated writes of identical bytes are idempotent. Existing objects are
    /// verified before being accepted; they are never overwritten.
    pub fn put(&self, bytes: &[u8]) -> Result<ContentDigest, ArtifactStoreError> {
        let _lifecycle = self.lock_shared()?;
        let digest = digest_bytes(bytes);
        let destination = self.object_path(&digest)?;
        let parent = destination
            .parent()
            .ok_or(ArtifactStoreError::InvalidRoot)?;
        fs::create_dir_all(parent)?;

        if destination.exists() {
            self.verify_at(&destination, &digest)?;
            return Ok(digest);
        }

        let staging = self.root.join(".staging");
        let temporary = staging.join(format!("{}.tmp", uuid::Uuid::now_v7()));
        let write_result = (|| -> Result<(), ArtifactStoreError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            match fs::hard_link(&temporary, &destination) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    self.verify_at(&destination, &digest)?;
                }
                Err(error) => return Err(error.into()),
            }
            Ok(())
        })();
        let _ = fs::remove_file(&temporary);
        write_result?;
        Ok(digest)
    }

    /// Read an object and verify its bytes against the requested digest.
    pub fn get(&self, digest: &ContentDigest) -> Result<Vec<u8>, ArtifactStoreError> {
        let _lifecycle = self.lock_shared()?;
        let path = self.object_path(digest)?;
        let mut file = File::open(&path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                ArtifactStoreError::NotFound(digest.as_str().to_owned())
            } else {
                ArtifactStoreError::Io(error)
            }
        })?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        if digest_bytes(&bytes) != *digest {
            return Err(ArtifactStoreError::DigestMismatch(
                digest.as_str().to_owned(),
            ));
        }
        Ok(bytes)
    }

    /// Return the verified object's byte length.
    pub fn size(&self, digest: &ContentDigest) -> Result<u64, ArtifactStoreError> {
        let _lifecycle = self.lock_shared()?;
        self.verify_at(&self.object_path(digest)?, digest)?;
        let metadata = fs::metadata(self.object_path(digest)?)?;
        Ok(metadata.len())
    }

    /// Return whether the object exists and is internally consistent.
    pub fn verify(&self, digest: &ContentDigest) -> Result<(), ArtifactStoreError> {
        let _lifecycle = self.lock_shared()?;
        let path = self.object_path(digest)?;
        self.verify_at(&path, digest)
    }

    /// Return the canonical on-disk location for a validated digest.
    pub fn object_path(&self, digest: &ContentDigest) -> Result<PathBuf, ArtifactStoreError> {
        let raw = digest
            .as_str()
            .strip_prefix("sha256:")
            .ok_or_else(|| ArtifactStoreError::DigestMismatch(digest.as_str().to_owned()))?;
        // ContentDigest validates lowercase hexadecimal and exact length.
        Ok(self.root.join("sha256").join(&raw[..2]).join(&raw[2..]))
    }

    /// Enumerate object files and staging entries without modifying the store.
    ///
    /// This is an inventory only: it does not remove stale staging files or
    /// unreferenced objects. Non-canonical entries are returned as findings.
    pub fn inventory(&self) -> Result<ArtifactInventory, ArtifactStoreError> {
        let lifecycle = self.lock_shared()?;
        self.inventory_with_lock(&lifecycle)
    }

    /// Inventory while the caller holds shared lifecycle access.
    pub(crate) fn inventory_with_lock(
        &self,
        _lifecycle: &ArtifactLifecycleGuard,
    ) -> Result<ArtifactInventory, ArtifactStoreError> {
        let mut objects = Vec::new();
        let objects_root = self.root.join("sha256");
        if objects_root.exists() {
            for shard_entry in fs::read_dir(&objects_root)? {
                let shard_entry = shard_entry?;
                let shard_name = shard_entry.file_name().to_string_lossy().into_owned();
                let shard_type = shard_entry.file_type()?;
                if !shard_type.is_dir() || shard_name.len() != 2 {
                    objects.push(ArtifactInventoryEntry {
                        digest: None,
                        relative_path: format!("sha256/{shard_name}"),
                        size_bytes: None,
                        modified_unix_seconds: None,
                        integrity: ArtifactInventoryIntegrity::InvalidAddress,
                    });
                    continue;
                }

                for object_entry in fs::read_dir(shard_entry.path())? {
                    let object_entry = object_entry?;
                    let object_name = object_entry.file_name().to_string_lossy().into_owned();
                    let relative_path = format!("sha256/{shard_name}/{object_name}");
                    let object_type = object_entry.file_type()?;
                    let digest =
                        ContentDigest::parse(format!("sha256:{shard_name}{object_name}")).ok();
                    if !object_type.is_file() || object_name.len() != 62 || digest.is_none() {
                        objects.push(ArtifactInventoryEntry {
                            digest: None,
                            relative_path,
                            size_bytes: None,
                            modified_unix_seconds: None,
                            integrity: ArtifactInventoryIntegrity::InvalidAddress,
                        });
                        continue;
                    }

                    let digest = digest.expect("checked above");
                    let metadata = fs::metadata(object_entry.path()).ok();
                    let size_bytes = metadata.as_ref().map(|metadata| metadata.len());
                    let modified_unix_seconds = metadata
                        .as_ref()
                        .and_then(|metadata| metadata.modified().ok())
                        .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|duration| duration.as_secs());
                    let integrity = match self.verify_at(&object_entry.path(), &digest) {
                        Ok(()) => ArtifactInventoryIntegrity::Valid,
                        Err(ArtifactStoreError::DigestMismatch(_)) => {
                            ArtifactInventoryIntegrity::Corrupt
                        }
                        Err(_) => ArtifactInventoryIntegrity::Unreadable,
                    };
                    objects.push(ArtifactInventoryEntry {
                        digest: Some(digest),
                        relative_path,
                        size_bytes,
                        modified_unix_seconds,
                        integrity,
                    });
                }
            }
        }

        let mut staging_entries = Vec::new();
        let staging_root = self.root.join(".staging");
        if staging_root.exists() {
            for entry in fs::read_dir(staging_root)? {
                let entry = entry?;
                staging_entries.push(entry.file_name().to_string_lossy().into_owned());
            }
            staging_entries.sort();
        }
        objects.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
        Ok(ArtifactInventory {
            objects,
            staging_entries,
        })
    }

    /// Remove only stale, canonical UUIDv7 staging files.
    ///
    /// The exclusive lifecycle lock ensures no active put operation can be
    /// using a staging file while this scan runs. Unknown names, non-regular
    /// entries, and entries without a trustworthy modification time are kept.
    /// The cutoff is explicit; this method never reads the wall clock.
    pub fn recover_staging_before(
        &self,
        cutoff_unix_seconds: u64,
    ) -> Result<StagingRecoveryReport, ArtifactStoreError> {
        let _lifecycle = self.lock_exclusive()?;
        let staging_root = self.root.join(".staging");
        let mut entries = Vec::new();
        for entry in fs::read_dir(&staging_root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) => {
                    entries.push(StagingRecoveryEntry {
                        name,
                        disposition: StagingRecoveryDisposition::Failed,
                        detail: Some(error.to_string()),
                    });
                    continue;
                }
            };
            if !metadata.file_type().is_file() {
                entries.push(StagingRecoveryEntry {
                    name,
                    disposition: StagingRecoveryDisposition::RetainedNonRegular,
                    detail: None,
                });
                continue;
            }

            let Some(stem) = name.strip_suffix(".tmp") else {
                entries.push(StagingRecoveryEntry {
                    name,
                    disposition: StagingRecoveryDisposition::RetainedInvalidName,
                    detail: None,
                });
                continue;
            };
            let valid_uuid_v7 = uuid::Uuid::parse_str(stem)
                .map(|id| id.get_version_num() == 7)
                .unwrap_or(false);
            if !valid_uuid_v7 {
                entries.push(StagingRecoveryEntry {
                    name,
                    disposition: StagingRecoveryDisposition::RetainedInvalidName,
                    detail: None,
                });
                continue;
            }

            let modified_unix_seconds = metadata
                .modified()
                .ok()
                .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|duration| duration.as_secs());
            let Some(modified_unix_seconds) = modified_unix_seconds else {
                entries.push(StagingRecoveryEntry {
                    name,
                    disposition: StagingRecoveryDisposition::RetainedUnknownTimestamp,
                    detail: None,
                });
                continue;
            };
            if modified_unix_seconds > cutoff_unix_seconds {
                entries.push(StagingRecoveryEntry {
                    name,
                    disposition: StagingRecoveryDisposition::RetainedRecent,
                    detail: None,
                });
                continue;
            }

            match fs::remove_file(&path) {
                Ok(()) => match sync_parent_directory(&path) {
                    Ok(()) => entries.push(StagingRecoveryEntry {
                        name,
                        disposition: StagingRecoveryDisposition::Removed,
                        detail: None,
                    }),
                    Err(error) => entries.push(StagingRecoveryEntry {
                        name,
                        disposition: StagingRecoveryDisposition::Failed,
                        detail: Some(format!(
                            "entry was removed but staging directory sync failed: {error}"
                        )),
                    }),
                },
                Err(error) => entries.push(StagingRecoveryEntry {
                    name,
                    disposition: StagingRecoveryDisposition::Failed,
                    detail: Some(error.to_string()),
                }),
            }
        }
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(StagingRecoveryReport {
            cutoff_unix_seconds,
            entries,
        })
    }

    /// Verify an object while the caller holds shared lifecycle access.
    pub(crate) fn verify_with_lock(
        &self,
        _lifecycle: &ArtifactLifecycleGuard,
        digest: &ContentDigest,
    ) -> Result<(), ArtifactStoreError> {
        self.verify_at(&self.object_path(digest)?, digest)
    }

    /// Return object modification time while the caller holds lifecycle access.
    pub(crate) fn modified_unix_seconds_with_lock(
        &self,
        _lifecycle: &ArtifactLifecycleGuard,
        digest: &ContentDigest,
    ) -> Result<u64, ArtifactStoreError> {
        let metadata = fs::metadata(self.object_path(digest)?)?;
        let modified = metadata.modified()?;
        let duration = modified
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        Ok(duration.as_secs())
    }

    /// Return object size while the caller holds shared lifecycle access.
    pub(crate) fn size_with_lock(
        &self,
        _lifecycle: &ArtifactLifecycleGuard,
        digest: &ContentDigest,
    ) -> Result<u64, ArtifactStoreError> {
        self.verify_at(&self.object_path(digest)?, digest)?;
        Ok(fs::metadata(self.object_path(digest)?)?.len())
    }

    /// Return the verified object size, or None when the object is absent.
    pub(crate) fn size_if_present_with_lock(
        &self,
        _lifecycle: &ArtifactLifecycleGuard,
        digest: &ContentDigest,
    ) -> Result<Option<u64>, ArtifactStoreError> {
        let path = self.object_path(digest)?;
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if !metadata.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "CAS object path is not a regular file",
            )
            .into());
        }
        self.verify_at(&path, digest)?;
        Ok(Some(metadata.len()))
    }

    /// Check whether a CAS namespace entry exists without requiring it to be a
    /// valid regular file. This is used to distinguish a failed unlink (entry
    /// remains) from an unlink that succeeded but whose directory sync failed.
    pub(crate) fn entry_exists_with_lock(
        &self,
        _lifecycle: &ArtifactLifecycleGuard,
        digest: &ContentDigest,
    ) -> Result<bool, ArtifactStoreError> {
        let path = self.object_path(digest)?;
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Remove a verified CAS object while the caller holds exclusive lifecycle access.
    ///
    /// Returns false when the object is already absent. On Unix, the parent
    /// directory is synced after unlink so the namespace update is requested
    /// durable before the caller appends a completion event. Other platforms
    /// rely on their filesystem's unlink durability semantics.
    pub(crate) fn remove_with_lock(
        &self,
        _lifecycle: &ArtifactLifecycleGuard,
        digest: &ContentDigest,
    ) -> Result<bool, ArtifactStoreError> {
        let path = self.object_path(digest)?;
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        if !metadata.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "CAS object path is not a regular file",
            )
            .into());
        }
        self.verify_at(&path, digest)?;
        fs::remove_file(&path)?;
        sync_parent_directory(&path)?;
        Ok(true)
    }

    fn verify_at(&self, path: &Path, digest: &ContentDigest) -> Result<(), ArtifactStoreError> {
        let mut file = File::open(path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                ArtifactStoreError::NotFound(digest.as_str().to_owned())
            } else {
                ArtifactStoreError::Io(error)
            }
        })?;
        let mut hasher = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
        }
        let actual = format!("sha256:{:x}", hasher.finalize());
        if actual != digest.as_str() {
            return Err(ArtifactStoreError::DigestMismatch(
                digest.as_str().to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(unix)]
fn sync_parent_directory(path: &Path) -> Result<(), ArtifactStoreError> {
    let parent = path.parent().ok_or(ArtifactStoreError::InvalidRoot)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent_directory(_path: &Path) -> Result<(), ArtifactStoreError> {
    // Portable std does not expose a directory-handle flush on all targets.
    // The journal protocol still makes interrupted unlink operations detectable.
    Ok(())
}

fn digest_bytes(bytes: &[u8]) -> ContentDigest {
    let digest = format!("sha256:{:x}", Sha256::digest(bytes));
    // SHA-256 formatting is guaranteed to satisfy ContentDigest's constructor.
    ContentDigest::parse(digest).expect("SHA-256 output is a valid content digest")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary_store() -> (PathBuf, ArtifactStore) {
        let path = std::env::temp_dir().join(format!("aseqs-artifacts-{}", uuid::Uuid::now_v7()));
        let store = ArtifactStore::open(&path).unwrap();
        (path, store)
    }

    #[test]
    fn publication_creates_a_persistent_lifecycle_lock_file() {
        let (path, store) = temporary_store();
        store.put(b"lock coordination").unwrap();
        let lock_path = path.join(".aseqs-lifecycle.lock");
        assert!(lock_path.is_file());
        drop(store);
        assert!(
            lock_path.is_file(),
            "the lock file remains in place after handles close"
        );
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn shared_and_exclusive_lifecycle_locks_are_mutually_exclusive() {
        let (path, store) = temporary_store();
        let shared = store.lock_shared().unwrap();
        let lock_path = path.join(".aseqs-lifecycle.lock");
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();

        assert!(
            FileExt::try_lock_exclusive(&contender).is_err(),
            "an exclusive lock must be rejected while shared access is held"
        );

        drop(shared);
        FileExt::try_lock_exclusive(&contender).unwrap();
        FileExt::unlock(&contender).unwrap();
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn exclusive_lifecycle_lock_blocks_shared_access() {
        let (path, store) = temporary_store();
        let exclusive = store.lock_exclusive().unwrap();
        let lock_path = path.join(".aseqs-lifecycle.lock");
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();

        assert!(
            FileExt::try_lock_shared(&contender).is_err(),
            "a shared lock must be rejected while exclusive access is held"
        );

        drop(exclusive);
        FileExt::try_lock_shared(&contender).unwrap();
        FileExt::unlock(&contender).unwrap();
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn staging_recovery_removes_only_old_canonical_uuid_v7_files() {
        let (path, store) = temporary_store();
        let staging = path.join(".staging");
        let old_name = format!("{}.tmp", uuid::Uuid::now_v7());
        let recent_name = format!("{}.tmp", uuid::Uuid::now_v7());
        let old_path = staging.join(&old_name);
        let recent_path = staging.join(&recent_name);
        let invalid_path = staging.join("unknown.tmp");
        let directory_path = staging.join(format!("{}.tmp", uuid::Uuid::now_v7()));

        fs::write(&old_path, b"orphaned staging bytes").unwrap();
        fs::write(&recent_path, b"recent staging bytes").unwrap();
        fs::write(&invalid_path, b"unrecognized staging bytes").unwrap();
        fs::create_dir(&directory_path).unwrap();
        let old_file = OpenOptions::new().write(true).open(&old_path).unwrap();
        old_file
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(100)),
            )
            .unwrap();
        let recent_file = OpenOptions::new().write(true).open(&recent_path).unwrap();
        recent_file
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(200)),
            )
            .unwrap();

        let report = store.recover_staging_before(150).unwrap();
        let disposition = |name: &str| {
            report
                .entries
                .iter()
                .find(|entry| entry.name == name)
                .unwrap()
                .disposition
                .clone()
        };
        assert_eq!(disposition(&old_name), StagingRecoveryDisposition::Removed);
        assert_eq!(
            disposition(&recent_name),
            StagingRecoveryDisposition::RetainedRecent
        );
        assert_eq!(
            disposition("unknown.tmp"),
            StagingRecoveryDisposition::RetainedInvalidName
        );
        assert_eq!(
            disposition(directory_path.file_name().unwrap().to_str().unwrap()),
            StagingRecoveryDisposition::RetainedNonRegular
        );
        assert!(!old_path.exists());
        assert!(recent_path.exists());
        assert!(invalid_path.exists());
        assert!(directory_path.is_dir());
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn namespace_presence_check_recognizes_non_regular_entries() {
        let (path, store) = temporary_store();
        let digest = store.put(b"entry replaced after authorization").unwrap();
        let object = store.object_path(&digest).unwrap();
        let lifecycle = store.lock_exclusive().unwrap();

        assert!(store.entry_exists_with_lock(&lifecycle, &digest).unwrap());
        fs::remove_file(&object).unwrap();
        fs::create_dir(&object).unwrap();
        assert!(store.entry_exists_with_lock(&lifecycle, &digest).unwrap());
        fs::remove_dir(&object).unwrap();
        assert!(!store.entry_exists_with_lock(&lifecycle, &digest).unwrap());

        drop(lifecycle);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn writes_deduplicates_reads_and_verifies() {
        let (path, store) = temporary_store();
        let bytes = b"reproducible verification report";
        let first = store.put(bytes).unwrap();
        let second = store.put(bytes).unwrap();
        assert_eq!(first, second);
        assert_eq!(store.get(&first).unwrap(), bytes);
        store.verify(&first).unwrap();
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn different_bytes_have_different_addresses() {
        let (path, store) = temporary_store();
        assert_ne!(store.put(b"alpha").unwrap(), store.put(b"beta").unwrap());
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn missing_objects_are_reported() {
        let (path, store) = temporary_store();
        let digest = digest_bytes(b"not stored");
        assert!(matches!(
            store.get(&digest),
            Err(ArtifactStoreError::NotFound(_))
        ));
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn detects_corrupted_object_bytes() {
        let (path, store) = temporary_store();
        let digest = store.put(b"original").unwrap();
        let object = store.object_path(&digest).unwrap();
        fs::write(object, b"tampered").unwrap();
        assert!(matches!(
            store.verify(&digest),
            Err(ArtifactStoreError::DigestMismatch(_))
        ));
        fs::remove_dir_all(path).unwrap();
    }
}
