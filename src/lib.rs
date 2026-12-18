//! Deterministic assurance domain and policy evaluator.
//!
//! This crate deliberately keeps evaluation pure: no filesystem, network,
//! wall-clock access, or model calls are performed by the evaluator.

pub mod artifact_store;
pub mod canonical;
pub mod domain;
pub mod evaluator;
pub mod policy;
pub mod storage;
pub mod source;

pub use source::{SourceCaptureError, SourceSnapshot, capture_source};

pub use artifact_store::{
    ArtifactInventory, ArtifactInventoryEntry, ArtifactInventoryIntegrity, ArtifactStore,
    ArtifactStoreError, StagingRecoveryDisposition, StagingRecoveryEntry, StagingRecoveryReport,
};
pub use canonical::*;
pub use domain::*;
pub use evaluator::{
    ASSESSMENT_INPUT_DIGEST_CONTRACT, Assessment, EvaluationError, GateDecision, GateState,
    ObligationResult, ReasonCode, assessment_digest, assessment_input_digest, evaluate,
};
pub use policy::*;
pub use storage::{
    ArtifactAuditFinding, ArtifactAuditReport, ArtifactAuditStatus, ArtifactGcApprovalAction,
    ArtifactGcApprovalEvent, ArtifactGcBlockedEntry, ArtifactGcBlocker, ArtifactGcCandidate,
    ArtifactGcExecutionEntry, ArtifactGcExecutionReport, ArtifactGcExecutionStatus, ArtifactGcPlan,
    ArtifactLink, ArtifactRetirementEvent, ArtifactRetirementRecoveryFailure,
    ArtifactRetirementRecoveryReport, ArtifactRetirementState, SqliteStore, StoreError,
    StoredAssessment, StoredRevisionSource,
};
