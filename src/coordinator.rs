//! Deterministic, sequential orchestration of verifier invocations.
//!
//! The coordinator preserves plan order and records partial completion. It is
//! intentionally serial in v1: concurrency would complicate resource limits,
//! failure ordering, and reproducibility before those contracts are explicit.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    artifact_store::ArtifactStore,
    canonical::{CanonicalizationError, ContentDigest, canonical_digest},
    domain::{ProjectId, RevisionId, validate_prefixed_uuid},
    storage::SqliteStore,
    verifier::{VerifierOutcome, VerifierSpec},
    verifier_workflow::{
        VerifierWorkflowError, VerifierWorkflowResult, execute_verifier_for_revision,
    },
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierInvocation {
    /// Stable identifier for this planned invocation.
    pub id: String,
    pub spec: VerifierSpec,
    pub activity_id: String,
    pub obligation_ids: Vec<String>,
    pub supersedes: Option<String>,
    pub supersession_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierPlan {
    pub id: String,
    /// Invocations are executed in this exact order.
    pub invocations: Vec<VerifierInvocation>,
    /// Stop after the first workflow error or non-passing execution outcome.
    pub stop_on_non_pass: bool,
}

impl VerifierPlan {
    pub fn validate(&self) -> Result<(), CoordinatorError> {
        if validate_prefixed_uuid(&self.id, "vpl").is_err() || self.invocations.is_empty() {
            return Err(CoordinatorError::InvalidPlan);
        }
        let mut invocation_ids = BTreeSet::new();
        for invocation in &self.invocations {
            if validate_prefixed_uuid(&invocation.id, "vin").is_err()
                || !invocation_ids.insert(&invocation.id)
                || validate_prefixed_uuid(&invocation.activity_id, "act").is_err()
                || invocation.obligation_ids.is_empty()
            {
                return Err(CoordinatorError::InvalidInvocation(invocation.id.clone()));
            }
            invocation.spec.validate()?;
            let mut obligations = BTreeSet::new();
            for obligation_id in &invocation.obligation_ids {
                if !["req", "cst", "asm"]
                    .iter()
                    .any(|prefix| validate_prefixed_uuid(obligation_id, prefix).is_ok())
                    || !obligations.insert(obligation_id)
                {
                    return Err(CoordinatorError::InvalidInvocation(invocation.id.clone()));
                }
            }
            match (&invocation.supersedes, &invocation.supersession_reason) {
                (None, None) => {}
                (Some(previous), Some(reason))
                    if validate_prefixed_uuid(previous, "evd").is_ok()
                        && !reason.trim().is_empty() => {}
                _ => return Err(CoordinatorError::InvalidInvocation(invocation.id.clone())),
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum InvocationState {
    Completed { workflow: VerifierWorkflowResult },
    WorkflowError { message: String },
    NotRun { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationReport {
    pub invocation_id: String,
    pub state: InvocationState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierPlanReport {
    pub plan_id: String,
    pub plan_digest: ContentDigest,
    pub project_id: ProjectId,
    pub revision_id: RevisionId,
    pub reports: Vec<InvocationReport>,
    pub all_passed: bool,
}

#[derive(Debug, Error)]
pub enum CoordinatorError {
    #[error("invalid verifier plan")]
    InvalidPlan,
    #[error("invalid verifier invocation: {0}")]
    InvalidInvocation(String),
    #[error(transparent)]
    Verifier(#[from] crate::verifier::VerifierError),
    #[error(transparent)]
    Digest(#[from] CanonicalizationError),
}

/// Execute a validated plan in declared order and persist each result as it
/// completes. A later failure never rolls back already persisted Evidence.
/// When stop_on_non_pass is true, remaining invocations are explicitly marked
/// NotRun rather than silently omitted.
pub fn execute_verifier_plan(
    store: &mut SqliteStore,
    artifacts: &ArtifactStore,
    plan: &VerifierPlan,
    project_id: &ProjectId,
    revision_id: &RevisionId,
) -> Result<VerifierPlanReport, CoordinatorError> {
    plan.validate()?;
    let plan_digest = canonical_digest(plan)?;
    let mut reports = Vec::with_capacity(plan.invocations.len());
    let mut stopped_reason: Option<String> = None;
    let mut all_passed = true;

    for invocation in &plan.invocations {
        if let Some(reason) = stopped_reason.as_ref() {
            reports.push(InvocationReport {
                invocation_id: invocation.id.clone(),
                state: InvocationState::NotRun {
                    reason: reason.clone(),
                },
            });
            all_passed = false;
            continue;
        }

        match execute_verifier_for_revision(
            store,
            artifacts,
            &invocation.spec,
            project_id,
            revision_id,
            invocation.activity_id.clone(),
            invocation.obligation_ids.clone(),
            invocation.supersedes.clone(),
            invocation.supersession_reason.clone(),
        ) {
            Ok(workflow) => {
                let passed = workflow.execution.outcome == VerifierOutcome::Passed;
                reports.push(InvocationReport {
                    invocation_id: invocation.id.clone(),
                    state: InvocationState::Completed { workflow },
                });
                if !passed {
                    all_passed = false;
                    if plan.stop_on_non_pass {
                        stopped_reason = Some(
                            "a previous verifier execution did not pass".to_owned(),
                        );
                    }
                }
            }
            Err(error) => {
                all_passed = false;
                reports.push(InvocationReport {
                    invocation_id: invocation.id.clone(),
                    state: InvocationState::WorkflowError {
                        message: error.to_string(),
                    },
                });
                if plan.stop_on_non_pass {
                    stopped_reason = Some("a previous verifier workflow failed".to_owned());
                }
            }
        }
    }

    Ok(VerifierPlanReport {
        plan_id: plan.id.clone(),
        plan_digest,
        project_id: project_id.clone(),
        revision_id: revision_id.clone(),
        reports,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invocation() -> VerifierInvocation {
        VerifierInvocation {
            id: format!("vin_{}", uuid::Uuid::now_v7()),
            spec: VerifierSpec {
                id: "test.example".to_owned(),
                version: "1.0.0".to_owned(),
                executable: std::path::PathBuf::from("/bin/true"),
                arguments: Vec::new(),
                environment: Default::default(),
                timeout_ms: 1_000,
                max_stdout_bytes: 1024,
                max_stderr_bytes: 1024,
                scope: "validate coordinator plan".to_owned(),
                limitations: vec!["plan validation only".to_owned()],
            },
            activity_id: format!("act_{}", uuid::Uuid::now_v7()),
            obligation_ids: vec![format!("req_{}", uuid::Uuid::now_v7())],
            supersedes: None,
            supersession_reason: None,
        }
    }

    #[test]
    fn plan_validation_accepts_unique_well_formed_invocations() {
        let plan = VerifierPlan {
            id: format!("vpl_{}", uuid::Uuid::now_v7()),
            invocations: vec![invocation(), invocation()],
            stop_on_non_pass: true,
        };
        assert!(plan.validate().is_ok());
        assert!(canonical_digest(&plan).is_ok());
    }

    #[test]
    fn plan_validation_rejects_duplicate_invocation_ids_before_execution() {
        let first = invocation();
        let mut second = invocation();
        second.id = first.id.clone();
        let plan = VerifierPlan {
            id: format!("vpl_{}", uuid::Uuid::now_v7()),
            invocations: vec![first, second],
            stop_on_non_pass: true,
        };
        assert!(matches!(
            plan.validate(),
            Err(CoordinatorError::InvalidInvocation(_))
        ));
    }

    #[test]
    fn plan_validation_rejects_empty_obligation_scope() {
        let mut item = invocation();
        item.obligation_ids.clear();
        let plan = VerifierPlan {
            id: format!("vpl_{}", uuid::Uuid::now_v7()),
            invocations: vec![item],
            stop_on_non_pass: false,
        };
        assert!(matches!(
            plan.validate(),
            Err(CoordinatorError::InvalidInvocation(_))
        ));
    }
}
