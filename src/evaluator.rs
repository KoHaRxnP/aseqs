use serde::{Deserialize, Serialize};

use crate::canonical::{CanonicalizationError, ContentDigest, canonical_digest};
use thiserror::Error;

use crate::{
    domain::{
        Evidence, EvidenceOutcome, EvidenceSetError, ProjectId, RevisionId, validate_evidence_set,
    },
    policy::{Policy, PolicyError},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObligationResult {
    Satisfied,
    Failed,
    Inconclusive,
    Blocked,
    Exempted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateState {
    Pass,
    Fail,
    Inconclusive,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReasonCode {
    pub code: String,
    pub evidence_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObligationAssessment {
    pub obligation_id: String,
    pub result: ObligationResult,
    pub reasons: Vec<ReasonCode>,
    pub accepted_evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateDecision {
    pub gate_id: String,
    pub state: GateState,
    pub obligations: Vec<ObligationAssessment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessment {
    pub project_id: ProjectId,
    pub revision_id: RevisionId,
    pub policy_id: String,
    pub gates: Vec<GateDecision>,
}

/// Digest the serialized assessment output; this is not a substitute for a digest of its full input set.
pub fn assessment_digest(assessment: &Assessment) -> Result<ContentDigest, CanonicalizationError> {
    canonical_digest(assessment)
}

/// Stable identifier for the deterministic evaluator semantics used by assessments.
pub const EVALUATOR_CONTRACT_VERSION: &str = "aseqs-evaluator/v1";

pub const ASSESSMENT_INPUT_DIGEST_CONTRACT: &str = "aseqs-assessment-input/v1";

#[derive(Serialize)]
struct AssessmentInputDocument<'a> {
    contract: &'static str,
    project_id: &'a ProjectId,
    revision_id: &'a RevisionId,
    policy: &'a Policy,
    evidence: Vec<&'a Evidence>,
}

/// Digest validated normalized inputs, sorting evidence records by ID before canonicalization.
pub fn assessment_input_digest(
    policy: &Policy,
    project_id: &ProjectId,
    revision_id: &RevisionId,
    evidence: &[Evidence],
) -> Result<ContentDigest, EvaluationError> {
    policy.validate()?;
    validate_evidence_set(evidence)?;
    let mut ordered_evidence: Vec<_> = evidence.iter().collect();
    ordered_evidence.sort_by(|left, right| left.id.cmp(&right.id));

    canonical_digest(&AssessmentInputDocument {
        contract: ASSESSMENT_INPUT_DIGEST_CONTRACT,
        project_id,
        revision_id,
        policy,
        evidence: ordered_evidence,
    })
    .map_err(EvaluationError::from)
}

#[derive(Serialize)]
struct BoundAssessmentInputDocument<'a> {
    contract: &'static str,
    project_id: &'a ProjectId,
    revision_id: &'a RevisionId,
    source_digest: &'a ContentDigest,
    policy: &'a Policy,
    evidence: Vec<&'a Evidence>,
}

/// Digest normalized inputs together with the immutable source identity bound to the revision.
pub fn assessment_input_digest_with_source(
    policy: &Policy,
    project_id: &ProjectId,
    revision_id: &RevisionId,
    source_digest: &ContentDigest,
    evidence: &[Evidence],
) -> Result<ContentDigest, EvaluationError> {
    policy.validate()?;
    validate_evidence_set(evidence)?;
    let mut ordered_evidence: Vec<_> = evidence.iter().collect();
    ordered_evidence.sort_by(|left, right| left.id.cmp(&right.id));

    canonical_digest(&BoundAssessmentInputDocument {
        contract: "aseqs-assessment-input/v2",
        project_id,
        revision_id,
        source_digest,
        policy,
        evidence: ordered_evidence,
    })
    .map_err(EvaluationError::from)
}

#[derive(Serialize)]
struct MaterializedAssessmentInputDocument<'a> {
    contract: &'static str,
    project_id: &'a ProjectId,
    revision_id: &'a RevisionId,
    source_digest: &'a ContentDigest,
    materialization_digest: &'a ContentDigest,
    policy: &'a Policy,
    evidence: Vec<&'a Evidence>,
}

/// Digest assessment inputs bound to both the captured source identity and its
/// immutable, content-addressed materialization.
pub fn assessment_input_digest_with_materialization(
    policy: &Policy,
    project_id: &ProjectId,
    revision_id: &RevisionId,
    source_digest: &ContentDigest,
    materialization_digest: &ContentDigest,
    evidence: &[Evidence],
) -> Result<ContentDigest, EvaluationError> {
    policy.validate()?;
    validate_evidence_set(evidence)?;
    let mut ordered_evidence: Vec<_> = evidence.iter().collect();
    ordered_evidence.sort_by(|left, right| left.id.cmp(&right.id));

    canonical_digest(&MaterializedAssessmentInputDocument {
        contract: "aseqs-assessment-input/v3",
        project_id,
        revision_id,
        source_digest,
        materialization_digest,
        policy,
        evidence: ordered_evidence,
    })
    .map_err(EvaluationError::from)
}

#[derive(Debug, Error)]
pub enum EvaluationError {
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Evidence(#[from] EvidenceSetError),
    #[error(transparent)]
    Canonicalization(#[from] CanonicalizationError),
}

/// Evaluate normalized inputs without I/O, clocks, randomness, or model inference.
pub fn evaluate(
    policy: &Policy,
    project_id: &ProjectId,
    revision_id: &RevisionId,
    evidence: &[Evidence],
) -> Result<Assessment, EvaluationError> {
    policy.validate()?;
    let mut ordered_evidence = evidence.to_vec();
    ordered_evidence.sort_by(|left, right| left.id.cmp(&right.id));
    validate_evidence_set(&ordered_evidence)?;
    let superseded_ids: std::collections::BTreeSet<String> = ordered_evidence
        .iter()
        .filter_map(|item| item.supersedes.clone())
        .collect();
    let gates = policy
        .gates
        .iter()
        .map(|gate| {
            let obligations: Vec<_> = gate
                .obligations
                .iter()
                .map(|obligation| {
                    assess_obligation(
                        obligation,
                        project_id,
                        revision_id,
                        &ordered_evidence,
                        &superseded_ids,
                    )
                })
                .collect();
            let state = aggregate_gate(&obligations);
            GateDecision {
                gate_id: gate.id.clone(),
                state,
                obligations,
            }
        })
        .collect();
    Ok(Assessment {
        project_id: project_id.clone(),
        revision_id: revision_id.clone(),
        policy_id: policy.id.clone(),
        gates,
    })
}

fn assess_obligation(
    obligation: &crate::policy::ObligationPolicy,
    project_id: &ProjectId,
    revision_id: &RevisionId,
    evidence: &[Evidence],
    superseded_ids: &std::collections::BTreeSet<String>,
) -> ObligationAssessment {
    let mut reasons = Vec::new();
    let mut accepted = Vec::new();
    let mut outcomes = Vec::new();

    for item in evidence
        .iter()
        .filter(|e| e.obligation_ids.iter().any(|id| id == &obligation.id))
    {
        if superseded_ids.contains(&item.id) {
            reasons.push(reason("EVIDENCE_SUPERSEDED", Some(&item.id)));
            continue;
        }
        if &item.project_id != project_id {
            reasons.push(reason("EVIDENCE_PROJECT_MISMATCH", Some(&item.id)));
            continue;
        }
        if !obligation.allowed_activity_ids.contains(&item.activity_id) {
            reasons.push(reason("EVIDENCE_ACTIVITY_NOT_ALLOWED", Some(&item.id)));
            continue;
        }
        if item.independence < obligation.minimum_independence {
            reasons.push(reason("EVIDENCE_INDEPENDENCE_INSUFFICIENT", Some(&item.id)));
            continue;
        }
        if obligation.require_current_revision {
            if !item.revision_is_known {
                reasons.push(reason("EVIDENCE_REVISION_UNKNOWN", Some(&item.id)));
                continue;
            }
            if item.revision_id.as_ref() != Some(revision_id) {
                reasons.push(reason("EVIDENCE_REVISION_MISMATCH", Some(&item.id)));
                continue;
            }
        }
        accepted.push(item.id.clone());
        outcomes.push(item.outcome);
    }

    // A failure is never erased merely because another producer reports success.
    let result = if outcomes.contains(&EvidenceOutcome::Failed) {
        reasons.push(reason("EVIDENCE_FAILED", None));
        ObligationResult::Failed
    } else if outcomes.contains(&EvidenceOutcome::Blocked) {
        reasons.push(reason("EVIDENCE_BLOCKED", None));
        ObligationResult::Blocked
    } else if outcomes.contains(&EvidenceOutcome::Passed) {
        reasons.push(reason("OBLIGATION_SATISFIED", None));
        ObligationResult::Satisfied
    } else if outcomes.contains(&EvidenceOutcome::Inconclusive) {
        reasons.push(reason("EVIDENCE_INCONCLUSIVE", None));
        ObligationResult::Inconclusive
    } else if outcomes.contains(&EvidenceOutcome::NotRun) {
        reasons.push(reason("EVIDENCE_NOT_RUN", None));
        ObligationResult::Inconclusive
    } else {
        reasons.push(reason("EVIDENCE_MISSING", None));
        ObligationResult::Inconclusive
    };

    ObligationAssessment {
        obligation_id: obligation.id.clone(),
        result,
        reasons,
        accepted_evidence_ids: accepted,
    }
}

fn aggregate_gate(obligations: &[ObligationAssessment]) -> GateState {
    if obligations
        .iter()
        .any(|o| o.result == ObligationResult::Failed)
    {
        GateState::Fail
    } else if obligations
        .iter()
        .any(|o| o.result == ObligationResult::Blocked)
    {
        GateState::Blocked
    } else if obligations
        .iter()
        .any(|o| o.result == ObligationResult::Inconclusive)
    {
        GateState::Inconclusive
    } else {
        GateState::Pass
    }
}

fn reason(code: &str, evidence_id: Option<&str>) -> ReasonCode {
    ReasonCode {
        code: code.to_owned(),
        evidence_id: evidence_id.map(str::to_owned),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{domain::*, policy::*};
    use proptest::prelude::*;

    fn fixture() -> (Policy, ProjectId, RevisionId) {
        let project = ProjectId::parse(format!("prj_{}", uuid::Uuid::now_v7())).unwrap();
        let revision = RevisionId::parse(format!("rev_{}", uuid::Uuid::now_v7())).unwrap();
        let policy = Policy {
            id: "pol_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            gates: vec![GatePolicy {
                id: "gat_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
                obligations: vec![ObligationPolicy {
                    id: "req_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
                    allowed_activity_ids: vec!["act_018f1f2a-7b3c-7abc-8def-0123456789ab".into()],
                    minimum_independence: IndependenceLevel::IndependentAgent,
                    require_current_revision: true,
                }],
            }],
        };
        (policy, project, revision)
    }

    fn evidence(
        project: &ProjectId,
        revision: &RevisionId,
        outcome: EvidenceOutcome,
        _id: &str,
    ) -> Evidence {
        Evidence {
            id: format!("evd_{}", uuid::Uuid::now_v7()),
            project_id: project.clone(),
            revision_id: Some(revision.clone()),
            activity_id: "act_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            outcome,
            independence: IndependenceLevel::IndependentAgent,
            obligation_ids: vec!["req_018f1f2a-7b3c-7abc-8def-0123456789ab".into()],
            revision_is_known: true,
            supersedes: None,
            supersession_reason: None,
        }
    }

    #[test]
    fn explicit_supersession_uses_corrected_record_and_retains_history_reason() {
        let (policy, project, revision) = fixture();
        let old = evidence(&project, &revision, EvidenceOutcome::Failed, "old");
        let mut corrected = evidence(&project, &revision, EvidenceOutcome::Passed, "corrected");
        corrected.supersedes = Some(old.id.clone());
        corrected.supersession_reason =
            Some("The original runner parsed the test report incorrectly".into());
        let result = evaluate(
            &policy,
            &project,
            &revision,
            &[old.clone(), corrected.clone()],
        )
        .unwrap();
        assert_eq!(result.gates[0].state, GateState::Pass);
        let obligation = &result.gates[0].obligations[0];
        assert_eq!(obligation.accepted_evidence_ids, vec![corrected.id]);
        assert!(
            obligation
                .reasons
                .iter()
                .any(|reason| reason.code == "EVIDENCE_SUPERSEDED"
                    && reason.evidence_id.as_deref() == Some(old.id.as_str()))
        );
    }

    #[test]
    fn malformed_evidence_set_prevents_assessment() {
        let (policy, project, revision) = fixture();
        let mut invalid = evidence(&project, &revision, EvidenceOutcome::Passed, "invalid");
        invalid.id = "evd-not-a-uuid".into();
        assert!(matches!(
            evaluate(&policy, &project, &revision, &[invalid]),
            Err(EvaluationError::Evidence(
                EvidenceSetError::InvalidEvidenceId(_)
            ))
        ));
    }

    #[test]
    fn assessment_digest_is_deterministic_and_sensitive_to_decisions() {
        let (policy, project, revision) = fixture();
        let assessment = evaluate(&policy, &project, &revision, &[]).unwrap();
        let first = assessment_digest(&assessment).unwrap();
        let second = assessment_digest(&assessment).unwrap();
        assert_eq!(first, second);

        let mut changed = assessment.clone();
        changed.gates[0].state = GateState::Fail;
        assert_ne!(first, assessment_digest(&changed).unwrap());
    }

    #[test]
    fn assessment_input_digest_is_independent_of_evidence_order() {
        let (policy, project, revision) = fixture();
        let first_evidence = evidence(&project, &revision, EvidenceOutcome::Passed, "first");
        let second_evidence =
            evidence(&project, &revision, EvidenceOutcome::Inconclusive, "second");
        let first = assessment_input_digest(
            &policy,
            &project,
            &revision,
            &[first_evidence.clone(), second_evidence.clone()],
        )
        .unwrap();
        let reversed = assessment_input_digest(
            &policy,
            &project,
            &revision,
            &[second_evidence.clone(), first_evidence.clone()],
        )
        .unwrap();
        assert_eq!(first, reversed);

        let mut changed = second_evidence;
        changed.outcome = EvidenceOutcome::Failed;
        let changed_digest =
            assessment_input_digest(&policy, &project, &revision, &[first_evidence, changed])
                .unwrap();
        assert_ne!(first, changed_digest);
    }

    #[test]
    fn evaluation_output_is_independent_of_evidence_input_order() {
        let (policy, project, revision) = fixture();
        let first_evidence = evidence(&project, &revision, EvidenceOutcome::Passed, "first");
        let second_evidence =
            evidence(&project, &revision, EvidenceOutcome::Inconclusive, "second");
        let forward = evaluate(
            &policy,
            &project,
            &revision,
            &[first_evidence.clone(), second_evidence.clone()],
        )
        .unwrap();
        let reverse = evaluate(
            &policy,
            &project,
            &revision,
            &[second_evidence, first_evidence],
        )
        .unwrap();
        assert_eq!(forward, reverse);
    }

    #[test]
    fn missing_evidence_is_inconclusive_not_pass() {
        let (policy, project, revision) = fixture();
        let result = evaluate(&policy, &project, &revision, &[]).unwrap();
        assert_eq!(result.gates[0].state, GateState::Inconclusive);
        assert_eq!(
            result.gates[0].obligations[0].reasons[0].code,
            "EVIDENCE_MISSING"
        );
    }

    #[test]
    fn revision_mismatch_is_not_accepted() {
        let (policy, project, revision) = fixture();
        let other = RevisionId::parse(format!("rev_{}", uuid::Uuid::now_v7())).unwrap();
        let item = evidence(
            &project,
            &other,
            EvidenceOutcome::Passed,
            "evd-old-revision",
        );
        let result = evaluate(&policy, &project, &revision, &[item]).unwrap();
        assert_eq!(result.gates[0].state, GateState::Inconclusive);
        assert!(
            result.gates[0].obligations[0]
                .accepted_evidence_ids
                .is_empty()
        );
    }

    #[test]
    fn a_pass_cannot_erase_a_failure() {
        let (policy, project, revision) = fixture();
        let items = [
            evidence(&project, &revision, EvidenceOutcome::Passed, "evd-pass"),
            evidence(&project, &revision, EvidenceOutcome::Failed, "evd-fail"),
        ];
        let result = evaluate(&policy, &project, &revision, &items).unwrap();
        assert_eq!(result.gates[0].state, GateState::Fail);
    }

    #[test]
    fn blocked_evidence_is_not_overridden_by_a_pass() {
        let (policy, project, revision) = fixture();
        let items = [
            evidence(&project, &revision, EvidenceOutcome::Passed, "evd-pass"),
            evidence(&project, &revision, EvidenceOutcome::Blocked, "evd-blocked"),
        ];
        let result = evaluate(&policy, &project, &revision, &items).unwrap();
        assert_eq!(result.gates[0].state, GateState::Blocked);
    }

    #[test]
    fn not_run_evidence_is_distinct_from_missing_evidence() {
        let (policy, project, revision) = fixture();
        let item = evidence(&project, &revision, EvidenceOutcome::NotRun, "evd-not-run");
        let result = evaluate(&policy, &project, &revision, &[item]).unwrap();
        assert_eq!(result.gates[0].state, GateState::Inconclusive);
        assert_eq!(
            result.gates[0].obligations[0].reasons[0].code,
            "EVIDENCE_NOT_RUN"
        );
    }

    #[test]
    fn insufficient_independence_is_rejected() {
        let (policy, project, revision) = fixture();
        let mut item = evidence(&project, &revision, EvidenceOutcome::Passed, "evd-self");
        item.independence = IndependenceLevel::SelfCheck;
        let result = evaluate(&policy, &project, &revision, &[item]).unwrap();
        assert_eq!(result.gates[0].state, GateState::Inconclusive);
        assert_eq!(
            result.gates[0].obligations[0].reasons[0].code,
            "EVIDENCE_INDEPENDENCE_INSUFFICIENT"
        );
    }

    #[test]
    fn wrong_project_evidence_is_rejected() {
        let (policy, project, revision) = fixture();
        let other = ProjectId::parse(format!("prj_{}", uuid::Uuid::now_v7())).unwrap();
        let item = evidence(
            &other,
            &revision,
            EvidenceOutcome::Passed,
            "evd-other-project",
        );
        let result = evaluate(&policy, &project, &revision, &[item]).unwrap();
        assert_eq!(result.gates[0].state, GateState::Inconclusive);
        assert_eq!(
            result.gates[0].obligations[0].reasons[0].code,
            "EVIDENCE_PROJECT_MISMATCH"
        );
    }

    proptest! {
        #[test]
        fn any_failed_evidence_for_an_obligation_forces_gate_failure(extra_passes in 0usize..20) {
            let (policy, project, revision) = fixture();
            let mut items = vec![evidence(&project, &revision, EvidenceOutcome::Failed, "evd-failed")];
            for index in 0..extra_passes {
                items.push(evidence(&project, &revision, EvidenceOutcome::Passed, &format!("evd-pass-{index}")));
            }
            let result = evaluate(&policy, &project, &revision, &items).unwrap();
            prop_assert_eq!(result.gates[0].state, GateState::Fail);
        }
    }
}
