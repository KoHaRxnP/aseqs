//! Deterministic, sequential orchestration of verifier invocations.
//!
//! The coordinator preserves plan order and records partial completion. It is
//! intentionally serial in v1: concurrency would complicate resource limits,
//! failure ordering, and reproducibility before those contracts are explicit.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Hard ceilings for a single plan. These bound declared sequential work and
/// retained CAS output before any verifier process is started.
pub const MAX_PLAN_INVOCATIONS: usize = 64;
pub const MAX_PLAN_TIMEOUT_MS: u128 = 30 * 60 * 1_000;
pub const MAX_PLAN_RETAINED_OUTPUT_BYTES: u128 = 64 * 1024 * 1024;

use crate::{
    artifact_store::ArtifactStore,
    canonical::{CanonicalizationError, ContentDigest, canonical_digest, canonical_json},
    domain::{ProjectId, RevisionId, validate_prefixed_uuid},
    storage::{
        SqliteStore, StoreError, StoredVerifierPlanRunRecovery, VerifierPlanInvocationBinding,
        VerifierPlanRunEventType, VerifierPlanRunInvocationEvent,
    },
    verifier::{VerifierOutcome, VerifierSpec},
    verifier_workflow::{VerifierWorkflowResult, execute_verifier_for_plan_invocation},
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
        if validate_prefixed_uuid(&self.id, "vpl").is_err()
            || self.invocations.is_empty()
            || self.invocations.len() > MAX_PLAN_INVOCATIONS
        {
            return Err(CoordinatorError::InvalidPlan);
        }
        let mut total_timeout_ms = 0_u128;
        let mut total_retained_output_bytes = 0_u128;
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
            total_timeout_ms += u128::from(invocation.spec.timeout_ms);
            total_retained_output_bytes +=
                invocation.spec.max_stdout_bytes as u128 + invocation.spec.max_stderr_bytes as u128;
            if total_timeout_ms > MAX_PLAN_TIMEOUT_MS
                || total_retained_output_bytes > MAX_PLAN_RETAINED_OUTPUT_BYTES
            {
                return Err(CoordinatorError::InvalidPlan);
            }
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum InvocationState {
    Completed {
        workflow: Box<VerifierWorkflowResult>,
    },
    WorkflowError {
        message: String,
    },
    NotRun {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InvocationReport {
    pub invocation_id: String,
    pub state: InvocationState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifierPlanRecoveryReport {
    pub run_id: String,
    pub completed_invocations: u64,
    pub next_ordinal: u64,
    pub next_invocation_id: Option<String>,
    /// None for legacy runs; Some(true) means started but no terminal result,
    /// Some(false) means the next invocation was never started.
    pub next_invocation_started: Option<bool>,
    pub recovery: StoredVerifierPlanRunRecovery,
    pub automatic_resume: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifierPlanReport {
    pub run_id: String,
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
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

fn verifier_plan_audit_summary(plan: &VerifierPlan) -> serde_json::Value {
    let invocations: Vec<serde_json::Value> = plan
        .invocations
        .iter()
        .map(|invocation| {
            serde_json::json!({
                "id": invocation.id,
                "activity_id": invocation.activity_id,
                "obligation_ids": invocation.obligation_ids,
                "supersedes": invocation.supersedes,
                "verifier": {
                    "id": invocation.spec.id,
                    "version": invocation.spec.version,
                    "executable_name": invocation.spec.executable.file_name()
                        .map(|name| name.to_string_lossy().into_owned()),
                    "argument_count": invocation.spec.arguments.len(),
                    "environment_keys": invocation.spec.environment.keys().collect::<Vec<_>>(),
                    "timeout_ms": invocation.spec.timeout_ms,
                    "max_stdout_bytes": invocation.spec.max_stdout_bytes,
                    "max_stderr_bytes": invocation.spec.max_stderr_bytes,
                }
            })
        })
        .collect();
    serde_json::json!({
        "id": plan.id,
        "stop_on_non_pass": plan.stop_on_non_pass,
        "invocations": invocations
    })
}

fn persist_invocation_report(
    store: &mut SqliteStore,
    run_id: &str,
    ordinal: u64,
    invocation_report: &InvocationReport,
) -> Result<(), CoordinatorError> {
    let payload = serde_json::to_value(&invocation_report.state)?;
    let (event_type, execution_id, evidence_id) = match &invocation_report.state {
        InvocationState::Completed { workflow } => (
            VerifierPlanRunEventType::Completed,
            Some(workflow.execution.execution_id.as_str()),
            Some(workflow.evidence_id.as_str()),
        ),
        InvocationState::WorkflowError { .. } => {
            (VerifierPlanRunEventType::WorkflowError, None, None)
        }
        InvocationState::NotRun { .. } => (VerifierPlanRunEventType::NotRun, None, None),
    };
    store.append_verifier_plan_run_invocation(
        run_id,
        &VerifierPlanRunInvocationEvent {
            ordinal,
            invocation_id: invocation_report.invocation_id.clone(),
            event_type,
            payload,
            execution_id: execution_id.map(str::to_owned),
            evidence_id: evidence_id.map(str::to_owned),
        },
    )?;
    Ok(())
}

/// Record an explicit interruption checkpoint for an unfinished plan run.
///
/// This is inspection/reconciliation only. The original executable arguments,
/// environment values, and other replay-critical inputs are intentionally not
/// stored in the redacted ledger, so this API never resumes or replays work.
pub fn recover_interrupted_verifier_plan_run(
    store: &mut SqliteStore,
    run_id: &str,
    reason: &str,
) -> Result<VerifierPlanRecoveryReport, CoordinatorError> {
    let run = store
        .load_verifier_plan_run(run_id)?
        .ok_or(CoordinatorError::InvalidPlan)?;
    if run.finalized {
        return Err(CoordinatorError::InvalidPlan);
    }
    let recovery = store.record_verifier_plan_run_interruption(run_id, reason)?;
    let completed_invocations = run
        .events
        .iter()
        .filter(|event| event.event_type == VerifierPlanRunEventType::Completed)
        .count() as u64;
    Ok(VerifierPlanRecoveryReport {
        run_id: run_id.to_owned(),
        completed_invocations,
        next_ordinal: recovery.next_ordinal,
        next_invocation_id: recovery.next_invocation_id.clone(),
        next_invocation_started: recovery.next_invocation_started,
        recovery,
        automatic_resume: false,
    })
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
    let plan_summary = verifier_plan_audit_summary(plan);
    let plan_bytes = canonical_json(&plan_summary)?;
    let plan_json = String::from_utf8(plan_bytes).map_err(|_| CoordinatorError::InvalidPlan)?;
    let run_id = format!("vpr_{}", uuid::Uuid::now_v7());
    let materialization_digest = store
        .load_revision_materialization_digest(project_id, revision_id)?
        .ok_or(CoordinatorError::InvalidPlan)?;
    store.start_verifier_plan_run(
        &run_id,
        &plan_json,
        project_id,
        revision_id,
        &materialization_digest,
        &plan_digest,
    )?;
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
            persist_invocation_report(
                store,
                &run_id,
                (reports.len() - 1) as u64,
                reports.last().expect("report was just appended"),
            )?;
            continue;
        }

        let ordinal = (reports.len()) as u64;
        store.start_verifier_plan_run_invocation(&run_id, ordinal, &invocation.id)?;
        let mut completion_event_persisted = false;
        match execute_verifier_for_plan_invocation(
            store,
            artifacts,
            &invocation.spec,
            project_id,
            revision_id,
            invocation.activity_id.clone(),
            invocation.obligation_ids.clone(),
            invocation.supersedes.clone(),
            invocation.supersession_reason.clone(),
            VerifierPlanInvocationBinding {
                run_id: run_id.clone(),
                ordinal,
                invocation_id: invocation.id.clone(),
            },
        ) {
            Ok(workflow) => {
                completion_event_persisted = true;
                let passed = workflow.execution.outcome == VerifierOutcome::Passed;
                reports.push(InvocationReport {
                    invocation_id: invocation.id.clone(),
                    state: InvocationState::Completed {
                        workflow: Box::new(workflow),
                    },
                });
                if !passed {
                    all_passed = false;
                    if plan.stop_on_non_pass {
                        stopped_reason =
                            Some("a previous verifier execution did not pass".to_owned());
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
        if !completion_event_persisted {
            persist_invocation_report(
                store,
                &run_id,
                ordinal,
                reports.last().expect("report was just appended"),
            )?;
        }
    }

    let report = VerifierPlanReport {
        run_id: run_id.clone(),
        plan_id: plan.id.clone(),
        plan_digest,
        project_id: project_id.clone(),
        revision_id: revision_id.clone(),
        reports,
        all_passed,
    };
    store.finalize_verifier_plan_run(&run_id, &serde_json::to_value(&report)?)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::canonical_digest;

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
    fn plan_validation_rejects_aggregate_timeout_budget_overflow() {
        let mut first = invocation();
        let mut second = invocation();
        first.spec.timeout_ms = (MAX_PLAN_TIMEOUT_MS / 2) as u64 + 1;
        second.spec.timeout_ms = (MAX_PLAN_TIMEOUT_MS / 2) as u64 + 1;
        let plan = VerifierPlan {
            id: format!("vpl_{}", uuid::Uuid::now_v7()),
            invocations: vec![first, second],
            stop_on_non_pass: false,
        };
        assert!(matches!(
            plan.validate(),
            Err(CoordinatorError::InvalidPlan)
        ));
    }

    #[test]
    fn plan_validation_rejects_aggregate_output_budget_overflow() {
        let mut item = invocation();
        item.spec.max_stdout_bytes = MAX_PLAN_RETAINED_OUTPUT_BYTES as usize;
        item.spec.max_stderr_bytes = 1;
        let plan = VerifierPlan {
            id: format!("vpl_{}", uuid::Uuid::now_v7()),
            invocations: vec![item],
            stop_on_non_pass: false,
        };
        assert!(matches!(
            plan.validate(),
            Err(CoordinatorError::InvalidPlan)
        ));
    }

    #[test]
    fn plan_validation_rejects_too_many_invocations() {
        let plan = VerifierPlan {
            id: format!("vpl_{}", uuid::Uuid::now_v7()),
            invocations: (0..=MAX_PLAN_INVOCATIONS).map(|_| invocation()).collect(),
            stop_on_non_pass: false,
        };
        assert!(matches!(
            plan.validate(),
            Err(CoordinatorError::InvalidPlan)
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

    #[cfg(unix)]
    #[test]
    fn coordinator_executes_in_order_and_persists_each_evidence_record() {
        use crate::{
            canonical::canonical_digest,
            source::SourceSnapshot,
            source_materialization::{
                SOURCE_MATERIALIZATION_SCHEMA_VERSION, SourceMaterializationManifest,
            },
        };
        use std::path::PathBuf;

        let directory = tempfile::tempdir().unwrap();
        let artifacts = ArtifactStore::open(directory.path().join("cas")).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let project = ProjectId::parse(format!("prj_{}", uuid::Uuid::now_v7())).unwrap();
        let revision = RevisionId::parse(format!("rev_{}", uuid::Uuid::now_v7())).unwrap();
        store.create_project(&project).unwrap();

        let source = SourceSnapshot {
            git_root: directory.path().display().to_string(),
            head_commit: "d".repeat(40),
            dirty: false,
            entry_count: 0,
            unresolved_lfs_pointer_count: 0,
            workspace_digest: canonical_digest(&serde_json::json!({"coordinator": "test"}))
                .unwrap(),
        };
        let manifest = SourceMaterializationManifest {
            schema_version: SOURCE_MATERIALIZATION_SCHEMA_VERSION,
            head_commit: source.head_commit.clone(),
            workspace_digest: source.workspace_digest.clone(),
            entries: Vec::new(),
        };
        let manifest_digest = artifacts.put(&manifest.canonical_bytes().unwrap()).unwrap();
        store
            .register_captured_revision_materialized(
                &artifacts,
                &project,
                &revision,
                &source,
                &manifest_digest,
            )
            .unwrap();

        let make_invocation = |executable: &str| VerifierInvocation {
            id: format!("vin_{}", uuid::Uuid::now_v7()),
            spec: VerifierSpec {
                id: "test.coordinator".to_owned(),
                version: "1.0.0".to_owned(),
                executable: PathBuf::from(executable),
                arguments: Vec::new(),
                environment: Default::default(),
                timeout_ms: 5_000,
                max_stdout_bytes: 1024,
                max_stderr_bytes: 1024,
                scope: "coordinator integration test".to_owned(),
                limitations: vec!["does not prove production behavior".to_owned()],
            },
            activity_id: format!("act_{}", uuid::Uuid::now_v7()),
            obligation_ids: vec![format!("req_{}", uuid::Uuid::now_v7())],
            supersedes: None,
            supersession_reason: None,
        };
        let mut plan = VerifierPlan {
            id: format!("vpl_{}", uuid::Uuid::now_v7()),
            invocations: vec![make_invocation("/bin/true"), make_invocation("/bin/true")],
            stop_on_non_pass: true,
        };
        plan.invocations[0]
            .spec
            .arguments
            .push("--token=private-argument-value".to_owned());
        plan.invocations[0].spec.environment.insert(
            "ASEQS_TEST_SECRET".to_owned(),
            "private-environment-value".to_owned(),
        );
        let report =
            execute_verifier_plan(&mut store, &artifacts, &plan, &project, &revision).unwrap();

        assert!(report.all_passed);
        assert_eq!(report.reports.len(), 2);
        assert!(
            report
                .reports
                .iter()
                .all(|item| matches!(&item.state, InvocationState::Completed { .. }))
        );
        assert_eq!(store.load_evidence(&project).unwrap().len(), 2);
        let stored_run = store
            .load_verifier_plan_run(&report.run_id)
            .unwrap()
            .expect("completed plan run should be durable");
        assert!(stored_run.finalized);
        assert_eq!(stored_run.plan_digest, report.plan_digest);
        let audit_summary = stored_run.plan.to_string();
        assert!(!audit_summary.contains("private-argument-value"));
        assert!(!audit_summary.contains("private-environment-value"));
        assert!(audit_summary.contains("ASEQS_TEST_SECRET"));
        assert_eq!(stored_run.events.len(), 4);
        assert_eq!(stored_run.invocation_starts.len(), 2);
        assert_eq!(
            stored_run.invocation_starts[0].invocation_id,
            plan.invocations[0].id
        );
        assert_eq!(
            stored_run.invocation_starts[1].invocation_id,
            plan.invocations[1].id
        );
        assert_eq!(
            stored_run.events[1].event_type,
            VerifierPlanRunEventType::Completed
        );
        assert_eq!(
            stored_run.events[2].event_type,
            VerifierPlanRunEventType::Completed
        );
        for (index, event) in stored_run.events[1..3].iter().enumerate() {
            let InvocationState::Completed { workflow } = &report.reports[index].state else {
                panic!("expected completed invocation");
            };
            assert_eq!(
                event.execution_id.as_deref(),
                Some(workflow.execution.execution_id.as_str())
            );
            assert_eq!(
                event.evidence_id.as_deref(),
                Some(workflow.evidence_id.as_str())
            );
            assert_eq!(
                event.payload,
                serde_json::to_value(&report.reports[index].state).unwrap()
            );
        }
        assert_eq!(
            stored_run.events[3].event_type,
            VerifierPlanRunEventType::Finalized
        );

        // A valid event digest alone is insufficient: the event must still
        // describe the exact immutable execution referenced by its row.
        let mut tampered_event = stored_run.events[1].payload.clone();
        tampered_event["workflow"]["execution"]["execution_id"] =
            serde_json::Value::String(format!("vex_{}", uuid::Uuid::now_v7()));
        let tampered_json =
            String::from_utf8(crate::canonical::canonical_json(&tampered_event).unwrap())
                .unwrap();
        let tampered_digest = canonical_digest(&tampered_event).unwrap();
        store
            .connection
            .execute_batch("DROP TRIGGER verifier_plan_run_events_no_update;")
            .unwrap();
        store
            .connection
            .execute(
                "UPDATE verifier_plan_run_events
                 SET payload_json = ?1, payload_digest = ?2
                 WHERE event_id = ?3",
                rusqlite::params![
                    tampered_json,
                    tampered_digest.as_str(),
                    stored_run.events[1].event_id
                ],
            )
            .unwrap();
        assert!(
            store.load_verifier_plan_run(&report.run_id).is_err(),
            "a digest-consistent event that disagrees with its execution must be rejected"
        );

        let fail_fast_plan = VerifierPlan {
            id: format!("vpl_{}", uuid::Uuid::now_v7()),
            invocations: vec![make_invocation("/bin/false"), make_invocation("/bin/true")],
            stop_on_non_pass: true,
        };
        let stopped =
            execute_verifier_plan(&mut store, &artifacts, &fail_fast_plan, &project, &revision)
                .unwrap();
        assert!(!stopped.all_passed);
        assert!(matches!(
            &stopped.reports[0].state,
            InvocationState::Completed { workflow }
                if workflow.execution.outcome == VerifierOutcome::Failed
        ));
        assert!(matches!(
            &stopped.reports[1].state,
            InvocationState::NotRun { .. }
        ));
        assert_eq!(store.load_evidence(&project).unwrap().len(), 3);
        let stopped_run = store
            .load_verifier_plan_run(&stopped.run_id)
            .unwrap()
            .expect("fail-fast plan run should be durable");
        assert!(stopped_run.finalized);
        assert_eq!(stopped_run.events.len(), 4);
        assert_eq!(stopped_run.invocation_starts.len(), 1);
        assert_eq!(
            stopped_run.invocation_starts[0].invocation_id,
            fail_fast_plan.invocations[0].id
        );
        assert_eq!(
            stopped_run.events[1].event_type,
            VerifierPlanRunEventType::Completed
        );
        assert_eq!(
            stopped_run.events[2].event_type,
            VerifierPlanRunEventType::NotRun
        );

        let interrupted_plan = VerifierPlan {
            id: format!("vpl_{}", uuid::Uuid::now_v7()),
            invocations: vec![make_invocation("/bin/true"), make_invocation("/bin/true")],
            stop_on_non_pass: false,
        };
        let interrupted_summary = verifier_plan_audit_summary(&interrupted_plan);
        let interrupted_json =
            String::from_utf8(canonical_json(&interrupted_summary).unwrap()).unwrap();
        let interrupted_digest = canonical_digest(&interrupted_plan).unwrap();
        let interrupted_run_id = format!("vpr_{}", uuid::Uuid::now_v7());
        let materialization_digest = store
            .load_revision_materialization_digest(&project, &revision)
            .unwrap()
            .unwrap();
        store
            .start_verifier_plan_run(
                &interrupted_run_id,
                &interrupted_json,
                &project,
                &revision,
                &materialization_digest,
                &interrupted_digest,
            )
            .unwrap();
        store
            .start_verifier_plan_run_invocation(
                &interrupted_run_id,
                0,
                &interrupted_plan.invocations[0].id,
            )
            .unwrap();
        persist_invocation_report(
            &mut store,
            &interrupted_run_id,
            0,
            &InvocationReport {
                invocation_id: interrupted_plan.invocations[0].id.clone(),
                state: InvocationState::WorkflowError {
                    message: "simulated process interruption boundary".to_owned(),
                },
            },
        )
        .unwrap();
        let recovery = recover_interrupted_verifier_plan_run(
            &mut store,
            &interrupted_run_id,
            "process terminated before remaining invocations were recorded",
        )
        .unwrap();
        assert_eq!(recovery.completed_invocations, 0);
        assert_eq!(recovery.next_ordinal, 1);
        assert_eq!(recovery.next_invocation_started, Some(false));
        assert_eq!(
            recovery.next_invocation_id.as_deref(),
            Some(interrupted_plan.invocations[1].id.as_str())
        );
        assert!(!recovery.automatic_resume);
        let repeated_recovery = recover_interrupted_verifier_plan_run(
            &mut store,
            &interrupted_run_id,
            "repeated inspection",
        )
        .unwrap();
        assert_eq!(
            recovery.recovery.recovery_id,
            repeated_recovery.recovery.recovery_id
        );
        let recovered_run = store
            .load_verifier_plan_run(&interrupted_run_id)
            .unwrap()
            .unwrap();
        assert!(!recovered_run.finalized);
        assert_eq!(recovered_run.recovery, Some(recovery.recovery));

        // A durable start with no terminal event is an unknown in-flight result,
        // not an invocation that can safely be replayed or marked not_run.
        let in_flight_run_id = format!("vpr_{}", uuid::Uuid::now_v7());
        store
            .start_verifier_plan_run(
                &in_flight_run_id,
                &interrupted_json,
                &project,
                &revision,
                &materialization_digest,
                &interrupted_digest,
            )
            .unwrap();
        store
            .start_verifier_plan_run_invocation(
                &in_flight_run_id,
                0,
                &interrupted_plan.invocations[0].id,
            )
            .unwrap();
        let in_flight_recovery = recover_interrupted_verifier_plan_run(
            &mut store,
            &in_flight_run_id,
            "simulated termination after invocation start",
        )
        .unwrap();
        assert_eq!(in_flight_recovery.next_ordinal, 0);
        assert_eq!(in_flight_recovery.next_invocation_started, Some(true));
        assert_eq!(
            in_flight_recovery.next_invocation_id.as_deref(),
            Some(interrupted_plan.invocations[0].id.as_str())
        );
        let in_flight_run = store
            .load_verifier_plan_run(&in_flight_run_id)
            .unwrap()
            .unwrap();
        assert_eq!(in_flight_run.events.len(), 1);
        assert_eq!(in_flight_run.invocation_starts.len(), 1);
        assert_eq!(in_flight_run.invocation_starts[0].ordinal, 0);
        assert!(!in_flight_run.finalized);
        assert!(in_flight_run.recovery.is_some());

        assert!(
            persist_invocation_report(
                &mut store,
                &interrupted_run_id,
                1,
                &InvocationReport {
                    invocation_id: interrupted_plan.invocations[1].id.clone(),
                    state: InvocationState::NotRun {
                        reason: "must remain interrupted".to_owned(),
                    },
                },
            )
            .is_err(),
            "an interruption checkpoint must prevent later plan events"
        );
    }
}
