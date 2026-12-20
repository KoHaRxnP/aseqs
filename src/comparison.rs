//! Deterministic, evidence-traceable comparison of two persisted assessments.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{
    domain::Evidence,
    evaluator::{GateState, ObligationResult},
    policy::Policy,
    storage::StoredAssessment,
};

/// Complete, integrity-checked inputs associated with one persisted assessment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssessmentComparisonSnapshot {
    pub stored: StoredAssessment,
    pub policy: Policy,
    /// Exactly the evidence linked to this assessment, not all evidence for its project.
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeDirection {
    Improved,
    Regressed,
    Unchanged,
    Incomparable,
    Added,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateChange {
    pub gate_id: String,
    pub direction: ChangeDirection,
    pub before: Option<GateState>,
    pub after: Option<GateState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObligationChange {
    pub obligation_id: String,
    pub gate_id_before: Option<String>,
    pub gate_id_after: Option<String>,
    pub direction: ChangeDirection,
    pub before: Option<ObligationResult>,
    pub after: Option<ObligationResult>,
    /// True when the result's supporting evidence or reason codes changed.
    pub basis_changed: bool,
    pub evidence_ids_before: Vec<String>,
    pub evidence_ids_after: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupersededEvidenceChange {
    pub predecessor_id: String,
    pub replacement_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceDelta {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub superseded: Vec<SupersededEvidenceChange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssessmentComparison {
    pub before_assessment_id: String,
    pub after_assessment_id: String,
    pub project_changed: bool,
    pub revision_changed: bool,
    pub policy_changed: bool,
    pub evidence_changed: bool,
    pub source_changed: bool,
    pub materialization_changed: bool,
    pub evaluator_contract_changed: bool,
    pub gates: Vec<GateChange>,
    pub obligations: Vec<ObligationChange>,
    pub evidence: EvidenceDelta,
}

/// Compare two verified snapshots. This function is pure and makes no causal
/// claim where policy and evidence changed together; it reports both dimensions.
pub fn compare_assessments(
    before: &AssessmentComparisonSnapshot,
    after: &AssessmentComparisonSnapshot,
) -> AssessmentComparison {
    let before_gates: BTreeMap<_, _> = before
        .stored
        .assessment
        .gates
        .iter()
        .map(|gate| (gate.gate_id.as_str(), gate))
        .collect();
    let after_gates: BTreeMap<_, _> = after
        .stored
        .assessment
        .gates
        .iter()
        .map(|gate| (gate.gate_id.as_str(), gate))
        .collect();
    let gate_ids: BTreeSet<_> = before_gates
        .keys()
        .chain(after_gates.keys())
        .copied()
        .collect();

    let mut gates = Vec::new();
    for id in gate_ids {
        let left = before_gates.get(id).copied();
        let right = after_gates.get(id).copied();
        let direction = match (left, right) {
            (None, Some(_)) => ChangeDirection::Added,
            (Some(_), None) => ChangeDirection::Removed,
            (Some(a), Some(b)) => gate_direction(a.state, b.state),
            (None, None) => unreachable!(),
        };
        if direction != ChangeDirection::Unchanged {
            gates.push(GateChange {
                gate_id: id.to_owned(),
                direction,
                before: left.map(|gate| gate.state),
                after: right.map(|gate| gate.state),
            });
        }
    }

    let before_obligations = obligation_map(before);
    let after_obligations = obligation_map(after);
    let obligation_ids: BTreeSet<_> = before_obligations
        .keys()
        .chain(after_obligations.keys())
        .copied()
        .collect();
    let mut obligations = Vec::new();
    for id in obligation_ids {
        let left = before_obligations.get(id).copied();
        let right = after_obligations.get(id).copied();
        let (direction, before_result, after_result) = match (left, right) {
            (None, Some((_, item))) => (ChangeDirection::Added, None, Some(item.result)),
            (Some((_, item)), None) => (ChangeDirection::Removed, Some(item.result), None),
            (Some((_, a)), Some((_, b))) => (
                obligation_direction(a.result, b.result),
                Some(a.result),
                Some(b.result),
            ),
            (None, None) => unreachable!(),
        };
        let before_ids = left
            .map(|(_, item)| item.accepted_evidence_ids.clone())
            .unwrap_or_default();
        let after_ids = right
            .map(|(_, item)| item.accepted_evidence_ids.clone())
            .unwrap_or_default();
        let before_reasons = left.map(|(_, item)| item.reasons.clone());
        let after_reasons = right.map(|(_, item)| item.reasons.clone());
        let basis_changed = before_ids != after_ids || before_reasons != after_reasons;
        if direction != ChangeDirection::Unchanged || basis_changed {
            obligations.push(ObligationChange {
                obligation_id: id.to_owned(),
                gate_id_before: left.map(|(gate, _)| gate.to_owned()),
                gate_id_after: right.map(|(gate, _)| gate.to_owned()),
                direction,
                before: before_result,
                after: after_result,
                basis_changed,
                evidence_ids_before: before_ids,
                evidence_ids_after: after_ids,
            });
        }
    }

    let before_evidence: BTreeMap<_, _> = before
        .evidence
        .iter()
        .map(|item| (item.id.as_str(), item))
        .collect();
    let after_evidence: BTreeMap<_, _> = after
        .evidence
        .iter()
        .map(|item| (item.id.as_str(), item))
        .collect();
    let before_ids: BTreeSet<_> = before_evidence.keys().copied().collect();
    let after_ids: BTreeSet<_> = after_evidence.keys().copied().collect();
    let added: Vec<_> = after_ids
        .difference(&before_ids)
        .map(|id| (*id).to_owned())
        .collect();
    let removed: Vec<_> = before_ids
        .difference(&after_ids)
        .map(|id| (*id).to_owned())
        .collect();
    let superseded = added
        .iter()
        .filter_map(|replacement_id| {
            after_evidence
                .get(replacement_id.as_str())
                .and_then(|item| item.supersedes.as_ref())
                .filter(|predecessor_id| before_ids.contains(predecessor_id.as_str()))
                .map(|predecessor_id| SupersededEvidenceChange {
                    predecessor_id: predecessor_id.clone(),
                    replacement_id: replacement_id.clone(),
                })
        })
        .collect();

    AssessmentComparison {
        before_assessment_id: before.stored.id.clone(),
        after_assessment_id: after.stored.id.clone(),
        project_changed: before.stored.assessment.project_id != after.stored.assessment.project_id,
        revision_changed: before.stored.assessment.revision_id != after.stored.assessment.revision_id,
        policy_changed: before.stored.policy_digest != after.stored.policy_digest,
        evidence_changed: !added.is_empty() || !removed.is_empty(),
        source_changed: before.stored.source_digest != after.stored.source_digest,
        materialization_changed: before.stored.materialization_digest
            != after.stored.materialization_digest,
        evaluator_contract_changed: before.stored.evaluator_contract
            != after.stored.evaluator_contract,
        gates,
        obligations,
        evidence: EvidenceDelta { added, removed, superseded },
    }
}

fn obligation_map<'a>(
    snapshot: &'a AssessmentComparisonSnapshot,
) -> BTreeMap<&'a str, (&'a str, &'a crate::evaluator::ObligationAssessment)> {
    snapshot
        .stored
        .assessment
        .gates
        .iter()
        .flat_map(|gate| {
            gate.obligations.iter().map(move |item| {
                (
                    item.obligation_id.as_str(),
                    (gate.gate_id.as_str(), item),
                )
            })
        })
        .collect()
}

fn gate_direction(before: GateState, after: GateState) -> ChangeDirection {
    use GateState::*;
    match (before, after) {
        (a, b) if a == b => ChangeDirection::Unchanged,
        (Pass, _) => ChangeDirection::Regressed,
        (_, Pass) => ChangeDirection::Improved,
        _ => ChangeDirection::Incomparable,
    }
}

fn obligation_direction(before: ObligationResult, after: ObligationResult) -> ChangeDirection {
    use ObligationResult::*;
    match (before, after) {
        (a, b) if a == b => ChangeDirection::Unchanged,
        (Satisfied, _) => ChangeDirection::Regressed,
        (_, Satisfied) => ChangeDirection::Improved,
        _ => ChangeDirection::Incomparable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        canonical::ContentDigest,
        domain::{EvidenceOutcome, IndependenceLevel, ProjectId, RevisionId},
        evaluator::{Assessment, GateDecision, ObligationAssessment, ReasonCode},
    };

    fn snapshot(
        id: &str,
        result: ObligationResult,
        state: GateState,
        policy_digest: &str,
        evidence: Vec<Evidence>,
    ) -> AssessmentComparisonSnapshot {
        let project_id =
            ProjectId::parse("prj_018f1f2a-7b3c-7abc-8def-0123456789ab").unwrap();
        let revision_id =
            RevisionId::parse("rev_018f1f2a-7b3c-7abc-8def-0123456789ab").unwrap();
        let assessment = Assessment {
            project_id,
            revision_id,
            policy_id: "pol_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            gates: vec![GateDecision {
                gate_id: "gat_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
                state,
                obligations: vec![ObligationAssessment {
                    obligation_id: "req_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
                    result,
                    reasons: vec![ReasonCode {
                        code: "test".into(),
                        evidence_id: evidence.first().map(|e| e.id.clone()),
                    }],
                    accepted_evidence_ids: evidence.iter().map(|e| e.id.clone()).collect(),
                }],
            }],
        };
        let policy = Policy {
            id: assessment.policy_id.clone(),
            gates: vec![],
        };
        AssessmentComparisonSnapshot {
            stored: StoredAssessment {
                id: id.into(),
                source_digest: None,
                materialization_digest: None,
                policy_digest: ContentDigest::parse(policy_digest).unwrap(),
                input_digest: ContentDigest::parse(
                    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                )
                .unwrap(),
                output_digest: ContentDigest::parse(
                    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                )
                .unwrap(),
                evaluator_contract: "aseqs-evaluator/v1".into(),
                assessment,
            },
            policy,
            evidence,
        }
    }

    fn evidence(id: &str, outcome: EvidenceOutcome, supersedes: Option<&str>) -> Evidence {
        Evidence {
            id: id.into(),
            project_id: ProjectId::parse("prj_018f1f2a-7b3c-7abc-8def-0123456789ab").unwrap(),
            revision_id: Some(
                RevisionId::parse("rev_018f1f2a-7b3c-7abc-8def-0123456789ab").unwrap(),
            ),
            activity_id: "act_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            outcome,
            independence: IndependenceLevel::ExternalTool,
            obligation_ids: vec!["req_018f1f2a-7b3c-7abc-8def-0123456789ab".into()],
            revision_is_known: true,
            supersedes: supersedes.map(str::to_owned),
            supersession_reason: supersedes.map(|_| "correction".into()),
        }
    }

    #[test]
    fn reports_gate_and_obligation_improvement_and_evidence_trace() {
        let old_id = "evd_018f1f2a-7b3c-7abc-8def-0123456789ab";
        let new_id = "evd_018f1f2a-7b3c-7abc-8def-0123456789ac";
        let before = snapshot(
            "ast_before",
            ObligationResult::Failed,
            GateState::Fail,
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            vec![evidence(old_id, EvidenceOutcome::Failed, None)],
        );
        let after = snapshot(
            "ast_after",
            ObligationResult::Satisfied,
            GateState::Pass,
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            vec![
                evidence(old_id, EvidenceOutcome::Failed, None),
                evidence(new_id, EvidenceOutcome::Passed, Some(old_id)),
            ],
        );
        let diff = compare_assessments(&before, &after);
        assert_eq!(diff.gates[0].direction, ChangeDirection::Improved);
        assert_eq!(diff.obligations[0].direction, ChangeDirection::Improved);
        assert_eq!(diff.evidence.added, vec![new_id]);
        assert_eq!(
            diff.evidence.superseded,
            vec![SupersededEvidenceChange {
                predecessor_id: old_id.into(),
                replacement_id: new_id.into()
            }]
        );
        assert!(!diff.policy_changed);
    }

    #[test]
    fn distinguishes_policy_change_from_evidence_change() {
        let before = snapshot(
            "ast_before",
            ObligationResult::Inconclusive,
            GateState::Inconclusive,
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            vec![],
        );
        let after = snapshot(
            "ast_after",
            ObligationResult::Inconclusive,
            GateState::Inconclusive,
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            vec![],
        );
        let diff = compare_assessments(&before, &after);
        assert!(diff.policy_changed);
        assert!(!diff.evidence_changed);
        assert!(diff.gates.is_empty());
        assert!(diff.obligations.is_empty());
    }
}
