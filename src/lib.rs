//! Deterministic assurance domain and policy evaluator.
//! Evaluation remains pure: no filesystem, network, wall-clock, or model calls.
pub mod alert_observation;
pub mod alerts;
pub mod artifact_store;
pub mod canonical;
pub mod comparison;
pub mod coordinator;
pub mod credential_backend;
pub mod domain;
pub mod evaluator;
pub mod explanation;
pub mod incident;
pub mod materialization_reader;
pub mod notification;
pub mod notification_adapter;
pub mod notification_adapter_host;
pub mod notification_config;
pub mod notification_dispatcher;
pub mod notification_worker;
pub mod policy;
pub(crate) mod process_tree;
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
pub use credential_backend::{
    CredentialBackendHostError, CredentialBackendProcessSpec, CredentialBackendRequest,
    CredentialBackendResponse, MAX_CREDENTIAL_BACKEND_REQUEST_BYTES,
    MAX_CREDENTIAL_BACKEND_STDERR_BYTES, MAX_CREDENTIAL_BACKEND_STDOUT_BYTES,
    MAX_CREDENTIAL_BACKEND_TIMEOUT_MS, NOTIFICATION_CREDENTIAL_BACKEND_PROTOCOL,
    NOTIFICATION_CREDENTIAL_BACKEND_PROTOCOL_VERSION, ProcessNotificationCredentialBackend,
    run_credential_backend,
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
    NotificationDeliveryHistoryEntry, NotificationDeliveryOutcome, NotificationDeliveryStart,
    NotificationDestination, NotificationEnvelope, NotificationError, NotificationIntent,
    NotificationPolicy, NotificationRequeueEvent, notification_title, plan_notification_intents,
};
pub use notification_adapter::{
    MAX_NOTIFICATION_RETRY_HINT_SECONDS, MAX_PROVIDER_RECEIPT_BYTES, NOTIFICATION_ADAPTER_PROTOCOL,
    NOTIFICATION_ADAPTER_PROTOCOL_VERSION, NotificationAdapterError, NotificationAdapterRequest,
    NotificationAdapterResponse, NotificationAdapterResult, notification_adapter_outcome,
    validate_notification_adapter_response,
};
pub use notification_adapter_host::{
    MAX_NOTIFICATION_ADAPTER_REQUEST_BYTES, MAX_NOTIFICATION_ADAPTER_STDERR_BYTES,
    MAX_NOTIFICATION_ADAPTER_STDOUT_BYTES, MAX_NOTIFICATION_ADAPTER_TIMEOUT_MS,
    MAX_NOTIFICATION_CREDENTIAL_BYTES, MAX_NOTIFICATION_CREDENTIALS, NotificationAdapterHostError,
    NotificationAdapterProcessResult, NotificationAdapterProcessSpec, NotificationCredentialError,
    NotificationCredentialRequest, NotificationCredentialResolver, run_notification_adapter,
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
    ArtifactRetirementRecoveryReport, ArtifactRetirementState, NotificationOutboxSummary,
    SqliteStore, StoreError, StoredAssessment, StoredRevisionSource, StoredVerifierExecution,
    StoredVerifierPlanRun, StoredVerifierPlanRunEvent, StoredVerifierPlanRunRecovery,
    VerifierPlanRunEventType, VerifierPlanRunInvocationEvent,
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

pub use notification_dispatcher::{
    MAX_NOTIFICATION_DISPATCH_ATTEMPTS, MAX_NOTIFICATION_RETRY_DELAY_SECONDS,
    NotificationDispatchError, NotificationDispatchPolicy, NotificationDispatchResult,
    dispatch_one_notification,
};
pub use notification_worker::{
    MAX_NOTIFICATION_WORKER_POLL_INTERVAL, MAX_NOTIFICATION_WORKERS,
    MIN_NOTIFICATION_WORKER_POLL_INTERVAL, NotificationWorkerClock, NotificationWorkerError,
    NotificationWorkerOptions, NotificationWorkerReport, NotificationWorkerShutdown,
    SystemNotificationWorkerClock, run_notification_workers,
};

pub use notification_config::{
    ConfiguredNotificationCredentialResolver, NOTIFICATION_RUNTIME_CONFIG_VERSION,
    NotificationCredentialBackend, NotificationCredentialBinding,
    NotificationCredentialBindingError, NotificationRuntimeConfig,
    ProcessConfiguredNotificationCredentialResolver,
    NotificationRuntimeConfigSummary, resolve_notification_credential_backend_ref,
};
