//! Immutable, content-addressed source materialization manifests.
//!
//! A materialization manifest is intentionally independent of the mutable
//! worktree locator and workspace snapshot digest. It identifies the exact
//! source bytes retained in the artifact store and can therefore be consumed
//! by a verifier without reopening the original repository.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

use crate::{
    artifact_store::{ArtifactStore, ArtifactStoreError},
    canonical::{CanonicalizationError, ContentDigest, canonical_json},
};

pub const SOURCE_MATERIALIZATION_SCHEMA_VERSION: u32 = 1;

fn sha256_digest(bytes: &[u8]) -> ContentDigest {
    let digest = Sha256::digest(bytes);
    ContentDigest::parse(format!("sha256:{digest:x}")).expect("SHA-256 is canonical")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaterializedEntryKind {
    File,
    Symlink,
    UnresolvedLfsPointer,
    Gitlink,
}

/// One immutable entry in a materialized source tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaterializedSourceEntry {
    /// Normalized, repository-relative path using forward slashes.
    pub path: String,
    pub kind: MaterializedEntryKind,
    /// CAS object containing exact file bytes or symlink target bytes.
    /// Gitlinks have no direct content object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<ContentDigest>,
    /// Exact byte length of the content object, or zero for gitlinks.
    pub byte_length: u64,
    /// Executable bit representation for regular files; false otherwise.
    pub executable: bool,
    /// Pinned Git commit for a gitlink.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gitlink_commit: Option<String>,
    /// Workspace digest of the recursively captured child repository.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_workspace_digest: Option<ContentDigest>,
    /// Materialization manifest digest of the recursively captured child.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_manifest_digest: Option<ContentDigest>,
}

/// Canonical manifest for one complete source materialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMaterializationManifest {
    pub schema_version: u32,
    pub head_commit: String,
    pub workspace_digest: ContentDigest,
    pub entries: Vec<MaterializedSourceEntry>,
}

#[derive(Debug, Error)]
pub enum SourceMaterializationError {
    #[error("invalid source materialization manifest: {0}")]
    InvalidManifest(String),
    #[error("manifest bytes are not RFC 8785 canonical JSON")]
    NonCanonicalManifest,
    #[error("manifest digest does not match its canonical bytes")]
    ManifestDigestMismatch,
    #[error("source materialization CAS verification failed: {0}")]
    Artifact(#[from] ArtifactStoreError),
    #[error("source materialization canonicalization failed: {0}")]
    Canonicalization(#[from] CanonicalizationError),
}

impl SourceMaterializationManifest {
    /// Validate structural invariants before a manifest is persisted or used.
    pub fn validate(&self) -> Result<(), SourceMaterializationError> {
        if self.schema_version != SOURCE_MATERIALIZATION_SCHEMA_VERSION {
            return Err(SourceMaterializationError::InvalidManifest(format!(
                "unsupported schema version {}",
                self.schema_version
            )));
        }
        if !matches!(self.head_commit.len(), 40 | 64)
            || !self
                .head_commit
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(SourceMaterializationError::InvalidManifest(
                "HEAD commit is not a canonical Git object ID".to_owned(),
            ));
        }

        let mut paths = BTreeMap::new();
        let mut previous: Option<&str> = None;
        for entry in &self.entries {
            if entry.path.is_empty()
                || entry.path.starts_with('/')
                || entry.path.contains('\\')
                || entry
                    .path
                    .split('/')
                    .any(|part| part.is_empty() || part == "." || part == "..")
            {
                return Err(SourceMaterializationError::InvalidManifest(format!(
                    "unsafe entry path {:?}",
                    entry.path
                )));
            }
            if previous.is_some_and(|path| path >= entry.path.as_str())
                || paths.contains_key(entry.path.as_str())
            {
                return Err(SourceMaterializationError::InvalidManifest(
                    "entries must have unique paths in strict lexical order".to_owned(),
                ));
            }
            let mut parent = entry.path.as_str();
            while let Some((ancestor, _)) = parent.rsplit_once('/') {
                if paths
                    .get(ancestor)
                    .is_some_and(|kind| *kind != MaterializedEntryKind::Gitlink)
                {
                    return Err(SourceMaterializationError::InvalidManifest(format!(
                        "entry {} is nested beneath a non-directory entry",
                        entry.path
                    )));
                }
                parent = ancestor;
            }
            previous = Some(&entry.path);

            match entry.kind {
                MaterializedEntryKind::File | MaterializedEntryKind::UnresolvedLfsPointer => {
                    if entry.content_digest.is_none()
                        || entry.gitlink_commit.is_some()
                        || entry.child_workspace_digest.is_some()
                        || entry.child_manifest_digest.is_some()
                    {
                        return Err(SourceMaterializationError::InvalidManifest(format!(
                            "file entry {} has inconsistent fields",
                            entry.path
                        )));
                    }
                }
                MaterializedEntryKind::Symlink => {
                    if entry.content_digest.is_none()
                        || entry.executable
                        || entry.gitlink_commit.is_some()
                        || entry.child_workspace_digest.is_some()
                        || entry.child_manifest_digest.is_some()
                    {
                        return Err(SourceMaterializationError::InvalidManifest(format!(
                            "symlink entry {} has inconsistent fields",
                            entry.path
                        )));
                    }
                }
                MaterializedEntryKind::Gitlink => {
                    let valid_commit = entry.gitlink_commit.as_ref().is_some_and(|commit| {
                        matches!(commit.len(), 40 | 64)
                            && commit.bytes().all(|byte| byte.is_ascii_hexdigit())
                    });
                    if entry.content_digest.is_some()
                        || entry.byte_length != 0
                        || entry.executable
                        || !valid_commit
                        || entry.child_workspace_digest.is_none()
                        || entry.child_manifest_digest.is_none()
                    {
                        return Err(SourceMaterializationError::InvalidManifest(format!(
                            "gitlink entry {} has inconsistent fields",
                            entry.path
                        )));
                    }
                }
            }
            paths.insert(entry.path.as_str(), entry.kind);
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, SourceMaterializationError> {
        self.validate()?;
        Ok(canonical_json(self)?)
    }
}

/// Persist a canonical manifest after verifying every referenced CAS object.
pub fn persist_source_materialization(
    artifacts: &ArtifactStore,
    manifest: &SourceMaterializationManifest,
) -> Result<ContentDigest, SourceMaterializationError> {
    manifest.validate()?;
    for entry in &manifest.entries {
        if let Some(digest) = &entry.content_digest {
            let bytes = artifacts.get(digest)?;
            if bytes.len() as u64 != entry.byte_length {
                return Err(SourceMaterializationError::InvalidManifest(format!(
                    "CAS size mismatch for {}",
                    entry.path
                )));
            }
        }
        if let Some(child_digest) = &entry.child_manifest_digest {
            let child = load_verified_materialization(artifacts, child_digest)?;
            if entry.child_workspace_digest.as_ref() != Some(&child.workspace_digest)
                || entry.gitlink_commit.as_deref() != Some(child.head_commit.as_str())
            {
                return Err(SourceMaterializationError::InvalidManifest(format!(
                    "child materialization identity mismatch for {}",
                    entry.path
                )));
            }
        }
    }
    let bytes = manifest.canonical_bytes()?;
    let digest = artifacts.put(&bytes)?;
    load_verified_materialization(artifacts, &digest)?;
    Ok(digest)
}

/// Load and fully verify a materialization using only its manifest and CAS.
///
/// The caller must already know the manifest digest from a trusted revision
/// binding. No worktree fallback is performed.
pub fn load_verified_materialization(
    artifacts: &ArtifactStore,
    manifest_digest: &ContentDigest,
) -> Result<SourceMaterializationManifest, SourceMaterializationError> {
    let bytes = artifacts.get(manifest_digest)?;
    let manifest: SourceMaterializationManifest = serde_json::from_slice(&bytes)
        .map_err(|error| SourceMaterializationError::InvalidManifest(error.to_string()))?;
    manifest.validate()?;
    if manifest.canonical_bytes()? != bytes {
        return Err(SourceMaterializationError::NonCanonicalManifest);
    }
    if sha256_digest(&bytes) != *manifest_digest {
        return Err(SourceMaterializationError::ManifestDigestMismatch);
    }

    for entry in &manifest.entries {
        if let Some(digest) = &entry.content_digest {
            let content = artifacts.get(digest)?;
            if content.len() as u64 != entry.byte_length {
                return Err(SourceMaterializationError::InvalidManifest(format!(
                    "CAS size mismatch for {}",
                    entry.path
                )));
            }
        }
        if let Some(child_digest) = &entry.child_manifest_digest {
            // Verify the child manifest recursively, not merely its address,
            // and bind its captured identity to the parent gitlink record.
            let child = load_verified_materialization(artifacts, child_digest)?;
            if entry.child_workspace_digest.as_ref() != Some(&child.workspace_digest)
                || entry.gitlink_commit.as_deref() != Some(child.head_commit.as_str())
            {
                return Err(SourceMaterializationError::InvalidManifest(format!(
                    "child materialization identity mismatch for {}",
                    entry.path
                )));
            }
        }
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn digest_bytes(bytes: &[u8]) -> ContentDigest {
        sha256_digest(bytes)
    }

    #[test]
    fn manifest_round_trips_from_cas_and_verifies_referenced_content() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-materialization-manifest-{}",
            uuid::Uuid::now_v7()
        ));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let content = artifacts.put(b"source bytes").unwrap();
        let manifest = SourceMaterializationManifest {
            schema_version: SOURCE_MATERIALIZATION_SCHEMA_VERSION,
            head_commit: "a".repeat(40),
            workspace_digest: digest_bytes(b"workspace identity"),
            entries: vec![MaterializedSourceEntry {
                path: "src/lib.rs".to_owned(),
                kind: MaterializedEntryKind::File,
                content_digest: Some(content),
                byte_length: 12,
                executable: false,
                gitlink_commit: None,
                child_workspace_digest: None,
                child_manifest_digest: None,
            }],
        };
        let digest = persist_source_materialization(&artifacts, &manifest).unwrap();
        assert_eq!(
            load_verified_materialization(&artifacts, &digest).unwrap(),
            manifest
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn manifest_rejects_unsafe_or_unsorted_paths() {
        let manifest = SourceMaterializationManifest {
            schema_version: SOURCE_MATERIALIZATION_SCHEMA_VERSION,
            head_commit: "a".repeat(40),
            workspace_digest: digest_bytes(b"workspace"),
            entries: vec![MaterializedSourceEntry {
                path: "../escape".to_owned(),
                kind: MaterializedEntryKind::File,
                content_digest: Some(digest_bytes(b"x")),
                byte_length: 1,
                executable: false,
                gitlink_commit: None,
                child_workspace_digest: None,
                child_manifest_digest: None,
            }],
        };
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn manifest_allows_nested_entries_only_beneath_gitlinks() {
        let manifest = SourceMaterializationManifest {
            schema_version: SOURCE_MATERIALIZATION_SCHEMA_VERSION,
            head_commit: "a".repeat(40),
            workspace_digest: digest_bytes(b"parent workspace"),
            entries: vec![
                MaterializedSourceEntry {
                    path: "modules/child".to_owned(),
                    kind: MaterializedEntryKind::Gitlink,
                    content_digest: None,
                    byte_length: 0,
                    executable: false,
                    gitlink_commit: Some("b".repeat(40)),
                    child_workspace_digest: Some(digest_bytes(b"child workspace")),
                    child_manifest_digest: Some(digest_bytes(b"child manifest")),
                },
                MaterializedSourceEntry {
                    path: "modules/child/src/lib.rs".to_owned(),
                    kind: MaterializedEntryKind::File,
                    content_digest: Some(digest_bytes(b"child source")),
                    byte_length: 12,
                    executable: false,
                    gitlink_commit: None,
                    child_workspace_digest: None,
                    child_manifest_digest: None,
                },
            ],
        };
        assert!(manifest.validate().is_ok());

        let mut invalid = manifest;
        invalid.entries[0].kind = MaterializedEntryKind::File;
        invalid.entries[0].content_digest = Some(digest_bytes(b"not a gitlink"));
        invalid.entries[0].byte_length = 13;
        invalid.entries[0].gitlink_commit = None;
        invalid.entries[0].child_workspace_digest = None;
        invalid.entries[0].child_manifest_digest = None;
        assert!(invalid.validate().is_err());
    }

}
