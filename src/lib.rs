//! Deterministic assurance domain and policy evaluator.
//! Evaluation remains pure: no filesystem, network, wall-clock, or model calls.
pub mod alert_observation;
pub mod alerts;
pub mod artifact_store;
pub mod canonical;
pub mod comparison;
pub mod coordinator;
pub mod domain;
pub mod evaluator;
pub mod explanation;
pub mod incident;
pub mod materialization_reader;
pub mod notification;
pub mod policy;
pub mod source;
pub mod source_materialization;
pub mod storage;
pub mod trend;
pub mod verifier;
pub mod verifier_workflow;
pub use alert_observation::QualityAlertObservation;
pub use alerts::{
    QualityAlert, QualityAlertError, QualityAlertKind, QualityAlertPolicy, QualityAlertSeverity,
    evaluate_quality_alerts,
};
pub use artifact_store::{
    ArtifactInventory, ArtifactInventoryEntry, ArtifactInventoryIntegrity, ArtifactStore,
    ArtifactStoreError, StagingRecoveryDisposition, StagingRecoveryEntry, StagingRecoveryReport,
};
pub use canonical::*;
pub use comparison::{
    AssessmentComparison, AssessmentComparisonSnapshot, ChangeDirection, EvidenceDelta, GateChange,
    ObligationChange, SupersededEvidenceChange, compare_assessments,
};
pub use coordinator::{
    CoordinatorError, InvocationReport, InvocationState, VerifierInvocation, VerifierPlan,
    VerifierPlanRecoveryReport, VerifierPlanReport, execute_verifier_plan,
    recover_interrupted_verifier_plan_run,
};
pub use domain::*;
pub use evaluator::{
    ASSESSMENT_INPUT_DIGEST_CONTRACT, Assessment, EVALUATOR_CONTRACT_VERSION, EvaluationError,
    GateDecision, GateState, ObligationResult, ReasonCode, assessment_digest,
    assessment_input_digest, assessment_input_digest_with_materialization,
    assessment_input_digest_with_source, evaluate,
};

pub use explanation::{
    EvidenceDisposition, EvidenceTrace, GateExplanation, ObligationExplanation, OverallDirection,
    PolicyObligationChange, QualityChangeExplanation, QualityChangeSummary, ReasonExplanation,
    explain_assessment_change,
};
pub use incident::{
    IncidentError, IncidentEvent, IncidentEventAction, IncidentProjection, IncidentStatus,
    alert_fingerprint, match_alerts_to_incidents, project_incident,
};
pub use materialization_reader::{
    MaterializationReconstruction, MaterializationReconstructionError,
    reconstruct_source_materialization,
};
pub use notification::{
    NOTIFICATION_ENVELOPE_VERSION, NotificationDeliveryAttempt, NotificationDeliveryClaim,
    NotificationDeliveryOutcome, NotificationDeliveryStart, NotificationDestination,\n    NotificationEnvelope, NotificationError,
    NotificationIntent, NotificationPolicy, notification_title, plan_notification_intents,
};
pub use policy::*;
pub use source::{SourceCaptureError, SourceSnapshot, capture_source, capture_source_materialized};
pub use source_materialization::{
    MaterializedEntryKind, MaterializedSourceEntry, SOURCE_MATERIALIZATION_SCHEMA_VERSION,
    SourceMaterializationError, SourceMaterializationManifest, load_verified_materialization,
    persist_source_materialization,
};
pub use storage::{
    ArtifactAuditFinding, ArtifactAuditReport, ArtifactAuditStatus, ArtifactGcApprovalAction,
    ArtifactGcApprovalEvent, ArtifactGcBlockedEntry, ArtifactGcBlocker, ArtifactGcCandidate,
    ArtifactGcExecutionEntry, ArtifactGcExecutionReport, ArtifactGcExecutionStatus, ArtifactGcPlan,
    ArtifactLink, ArtifactRetirementEvent, ArtifactRetirementRecoveryFailure,
    ArtifactRetirementRecoveryReport, ArtifactRetirementState, SqliteStore, StoreError,
    StoredAssessment, StoredRevisionSource, StoredVerifierExecution, StoredVerifierPlanRun,
    StoredVerifierPlanRunEvent, StoredVerifierPlanRunRecovery, VerifierPlanRunEventType,
    VerifierPlanRunInvocationEvent,
};
pub use trend::{
    AssessmentTrendPoint, IndependenceCount, QualityTrend, RecurringObligationFailure, TrendError,
    TrendPattern, TrendTransition, analyze_quality_trend,
};
pub use verifier::{
    CapturedOutput, DETERMINISTIC_VERIFIER_CONTRACT_VERSION, VerifierEnvironment, VerifierError,
    VerifierExecution, VerifierOutcome, VerifierSpec, execute_verifier,
};

pub use verifier_workflow::{
    VerifierWorkflowError, VerifierWorkflowResult, execute_verifier_for_revision,
};
