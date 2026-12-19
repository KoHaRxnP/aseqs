//! Deterministic assurance domain and policy evaluator.
//!
//! This crate deliberately keeps evaluation pure: no filesystem, network,
//! wall-clock access, or model calls are performed by the evaluator.

pub mod artifact_store;
pub mod canonical;
pub mod domain;
pub mod evaluator;
pub mod materialization_reader;
pub mod policy;
pub mod source;
pub mod source_materialization;
pub mod storage;

pub use source::{SourceCaptureError, SourceSnapshot, capture_source, capture_source_materialized};

pub use artifact_store::{
    ArtifactInventory, ArtifactInventoryEntry, ArtifactInventoryIntegrity, ArtifactStore,
    ArtifactStoreError, StagingRecoveryDisposition, StagingRecoveryEntry, StagingRecoveryReport,
};
pub use canonical::*;
pub use domain::*;
pub use evaluator::{
    ASSESSMENT_INPUT_DIGEST_CONTRACT, Assessment, EvaluationError, GateDecision, GateState,
    ObligationResult, ReasonCode, assessment_digest, assessment_input_digest,
    assessment_input_digest_with_materialization, assessment_input_digest_with_source, evaluate,
};
pub use policy::*;

pub use materialization_reader::{
    MaterializationReconstruction, MaterializationReconstructionError,
    reconstruct_source_materialization,
};
pub use storage::{
    ArtifactAuditFinding, ArtifactAuditReport, ArtifactAuditStatus, ArtifactGcApprovalAction,
    ArtifactGcApprovalEvent, ArtifactGcBlockedEntry, ArtifactGcBlocker, ArtifactGcCandidate,
    ArtifactGcExecutionEntry, ArtifactGcExecutionReport, ArtifactGcExecutionStatus, ArtifactGcPlan,
    ArtifactLink, ArtifactRetirementEvent, ArtifactRetirementRecoveryFailure,
    ArtifactRetirementRecoveryReport, ArtifactRetirementState, SqliteStore, StoreError,
    StoredAssessment, StoredRevisionSource,
};

pub use source_materialization::{
    MaterializedEntryKind, MaterializedSourceEntry, SOURCE_MATERIALIZATION_SCHEMA_VERSION,
    SourceMaterializationError, SourceMaterializationManifest, load_verified_materialization,
    persist_source_materialization,
};
