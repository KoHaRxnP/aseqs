//! Human-readable, deterministic explanation traces for assessment changes.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{
    comparison::{
        AssessmentComparison, AssessmentComparisonSnapshot, ChangeDirection, ObligationChange,
        compare_assessments,
    },
    domain::{Evidence, EvidenceOutcome, IndependenceLevel},
    evaluator::{GateState, ReasonCode},
    policy::{ObligationPolicy, Policy},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverallDirection {
    Improved,
    Regressed,
    Mixed,
    Unchanged,
    Incomparable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityChangeSummary {
    pub direction: OverallDirection,
    pub improved_gates: usize,
    pub regressed_gates: usize,
    pub incomparable_gates: usize,
    pub improved_obligations: usize,
    pub regressed_obligations: usize,
    pub incomparable_obligations: usize,
    pub added_or_removed_gates: usize,
    pub added_or_removed_obligations: usize,
    pub added_evidence: usize,
    pub removed_evidence: usize,
    pub changed_policy_obligations: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReasonExplanation {
    pub code: String,
    pub meaning: String,
    pub evidence_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceDisposition {
    Accepted,
    Rejected,
    Superseded,
    NotAccepted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceTrace {
    pub evidence_id: String,
    pub outcome: EvidenceOutcome,
    pub activity_id: String,
    pub independence: IndependenceLevel,
    pub revision_id: Option<String>,
    pub disposition: EvidenceDisposition,
    pub reason_codes: Vec<String>,
    pub supersedes: Option<String>,
    pub supersession_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyObligationChange {
    pub obligation_id: String,
    pub gate_id_before: Option<String>,
    pub gate_id_after: Option<String>,
    pub allowed_activities_changed: bool,
    pub minimum_independence_changed: bool,
    pub require_current_revision_changed: bool,
    pub before_allowed_activity_ids: Vec<String>,
    pub after_allowed_activity_ids: Vec<String>,
    pub before_minimum_independence: Option<IndependenceLevel>,
    pub after_minimum_independence: Option<IndependenceLevel>,
    pub before_require_current_revision: Option<bool>,
    pub after_require_current_revision: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObligationExplanation {
    pub change: ObligationChange,
    pub before_reasons: Vec<ReasonExplanation>,
    pub after_reasons: Vec<ReasonExplanation>,
    pub before_evidence: Vec<EvidenceTrace>,
    pub after_evidence: Vec<EvidenceTrace>,
    pub policy_change: Option<PolicyObligationChange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateExplanation {
    pub gate_id: String,
    pub before: Option<GateState>,
    pub after: Option<GateState>,
    pub direction: ChangeDirection,
    pub affected_obligation_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityChangeExplanation {
    pub comparison: AssessmentComparison,
    pub summary: QualityChangeSummary,
    pub gate_explanations: Vec<GateExplanation>,
    pub obligation_explanations: Vec<ObligationExplanation>,
    pub policy_obligation_changes: Vec<PolicyObligationChange>,
    /// Stable machine-readable factors; these are correlation indicators, not causal claims.
    pub change_factors: Vec<String>,
    pub limitations: Vec<String>,
}

/// Build a deterministic explanation from two verified persisted-assessment snapshots.
/// The output traces decisions to their exact input Evidence and policy settings.
pub fn explain_assessment_change(
    before: &AssessmentComparisonSnapshot,
    after: &AssessmentComparisonSnapshot,
) -> QualityChangeExplanation {
    let comparison = compare_assessments(before, after);
    let policy_changes = compare_policy_obligations(&before.policy, &after.policy);
    let before_obligations = obligation_decisions(before);
    let after_obligations = obligation_decisions(after);

    let obligation_explanations: Vec<ObligationExplanation> = comparison
        .obligations
        .iter()
        .map(|change| {
            let before_decision = before_obligations.get(change.obligation_id.as_str());
            let after_decision = after_obligations.get(change.obligation_id.as_str());
            let policy_change = policy_changes
                .iter()
                .find(|item| item.obligation_id == change.obligation_id)
                .cloned();
            ObligationExplanation {
                change: change.clone(),
                before_reasons: before_decision
                    .map(|item| explain_reasons(&item.reasons))
                    .unwrap_or_default(),
                after_reasons: after_decision
                    .map(|item| explain_reasons(&item.reasons))
                    .unwrap_or_default(),
                before_evidence: before_decision
                    .map(|item| trace_evidence(&before.evidence, &change.obligation_id, item))
                    .unwrap_or_default(),
                after_evidence: after_decision
                    .map(|item| trace_evidence(&after.evidence, &change.obligation_id, item))
                    .unwrap_or_default(),
                policy_change,
            }
        })
        .collect();

    let gate_explanations = comparison
        .gates
        .iter()
        .map(|gate| GateExplanation {
            gate_id: gate.gate_id.clone(),
            before: gate.before,
            after: gate.after,
            direction: gate.direction,
            affected_obligation_ids: obligation_explanations
                .iter()
                .filter(|item| {
                    item.change.gate_id_before.as_deref() == Some(gate.gate_id.as_str())
                        || item.change.gate_id_after.as_deref() == Some(gate.gate_id.as_str())
                })
                .map(|item| item.change.obligation_id.clone())
                .collect(),
        })
        .collect::<Vec<_>>();

    let improved_gates = comparison
        .gates
        .iter()
        .filter(|item| item.direction == ChangeDirection::Improved)
        .count();
    let regressed_gates = comparison
        .gates
        .iter()
        .filter(|item| item.direction == ChangeDirection::Regressed)
        .count();
    let incomparable_gates = comparison
        .gates
        .iter()
        .filter(|item| item.direction == ChangeDirection::Incomparable)
        .count();
    let improved_obligations = comparison
        .obligations
        .iter()
        .filter(|item| item.direction == ChangeDirection::Improved)
        .count();
    let regressed_obligations = comparison
        .obligations
        .iter()
        .filter(|item| item.direction == ChangeDirection::Regressed)
        .count();
    let incomparable_obligations = comparison
        .obligations
        .iter()
        .filter(|item| item.direction == ChangeDirection::Incomparable)
        .count();
    let direction = overall_direction(
        improved_gates + improved_obligations,
        regressed_gates + regressed_obligations,
        incomparable_gates + incomparable_obligations,
        comparison.gates.is_empty() && comparison.obligations.is_empty(),
        comparison
            .gates
            .iter()
            .filter(|item| {
                matches!(
                    item.direction,
                    ChangeDirection::Added | ChangeDirection::Removed
                )
            })
            .count()
            + comparison
                .obligations
                .iter()
                .filter(|item| {
                    matches!(
                        item.direction,
                        ChangeDirection::Added | ChangeDirection::Removed
                    )
                })
                .count(),
    );

    let mut change_factors = Vec::new();
    if comparison.policy_changed {
        change_factors.push("policy_changed".into());
    }
    if comparison.evidence_changed {
        change_factors.push("evidence_set_changed".into());
    }
    if comparison.source_changed {
        change_factors.push("source_identity_changed".into());
    }
    if comparison.materialization_changed {
        change_factors.push("source_materialization_changed".into());
    }
    if comparison.evaluator_contract_changed {
        change_factors.push("evaluator_contract_changed".into());
    }
    if comparison.project_changed {
        change_factors.push("project_identity_changed".into());
    }
    if comparison.revision_changed {
        change_factors.push("revision_identity_changed".into());
    }
    if !policy_changes.is_empty() {
        change_factors.push("obligation_policy_configuration_changed".into());
    }

    QualityChangeExplanation {
        summary: QualityChangeSummary {
            direction,
            improved_gates,
            regressed_gates,
            incomparable_gates,
            improved_obligations,
            regressed_obligations,
            incomparable_obligations,
            added_or_removed_gates: comparison
                .gates
                .iter()
                .filter(|item| {
                    matches!(
                        item.direction,
                        ChangeDirection::Added | ChangeDirection::Removed
                    )
                })
                .count(),
            added_or_removed_obligations: comparison
                .obligations
                .iter()
                .filter(|item| {
                    matches!(
                        item.direction,
                        ChangeDirection::Added | ChangeDirection::Removed
                    )
                })
                .count(),
            added_evidence: comparison.evidence.added.len(),
            removed_evidence: comparison.evidence.removed.len(),
            changed_policy_obligations: policy_changes.len(),
        },
        comparison,
        gate_explanations,
        obligation_explanations,
        policy_obligation_changes: policy_changes,
        change_factors,
        limitations: vec![
            "Change factors identify correlated input changes; they do not establish causality when multiple inputs changed."
                .into(),
            "Historical evaluator implementations are not replayed; both snapshots must be loadable by the current evaluator contract."
                .into(),
            "Evidence traces describe persisted metadata and decision disposition; they do not independently validate the external verifier's real-world correctness."
                .into(),
        ],
    }
}

fn overall_direction(
    improvements: usize,
    regressions: usize,
    incomparable: usize,
    no_decision_changes: bool,
    structural_changes: usize,
) -> OverallDirection {
    match (
        improvements > 0,
        regressions > 0,
        incomparable > 0 || structural_changes > 0,
    ) {
        (true, true, _) => OverallDirection::Mixed,
        (_, _, true) => OverallDirection::Incomparable,
        (true, false, false) => OverallDirection::Improved,
        (false, true, false) => OverallDirection::Regressed,
        (false, false, false) if no_decision_changes => OverallDirection::Unchanged,
        _ => OverallDirection::Unchanged,
    }
}

fn obligation_decisions(
    snapshot: &AssessmentComparisonSnapshot,
) -> BTreeMap<&str, &crate::evaluator::ObligationAssessment> {
    snapshot
        .stored
        .assessment
        .gates
        .iter()
        .flat_map(|gate| {
            gate.obligations
                .iter()
                .map(|item| (item.obligation_id.as_str(), item))
        })
        .collect()
}

fn compare_policy_obligations(before: &Policy, after: &Policy) -> Vec<PolicyObligationChange> {
    let before_map = policy_obligation_map(before);
    let after_map = policy_obligation_map(after);
    let ids: BTreeSet<_> = before_map.keys().chain(after_map.keys()).copied().collect();
    ids.into_iter()
        .filter_map(|id| {
            let left = before_map.get(id).copied();
            let right = after_map.get(id).copied();
            let (before_gate, before_policy) = left
                .map(|(gate, policy)| (Some(gate.to_owned()), Some(policy)))
                .unwrap_or((None, None));
            let (after_gate, after_policy) = right
                .map(|(gate, policy)| (Some(gate.to_owned()), Some(policy)))
                .unwrap_or((None, None));
            let before_activities = before_policy
                .map(|item| sorted_strings(&item.allowed_activity_ids))
                .unwrap_or_default();
            let after_activities = after_policy
                .map(|item| sorted_strings(&item.allowed_activity_ids))
                .unwrap_or_default();
            let activities_changed = before_activities != after_activities;
            let independence_changed = before_policy.map(|item| item.minimum_independence)
                != after_policy.map(|item| item.minimum_independence);
            let current_revision_changed = before_policy.map(|item| item.require_current_revision)
                != after_policy.map(|item| item.require_current_revision);
            let gate_changed = before_gate != after_gate;
            if !activities_changed
                && !independence_changed
                && !current_revision_changed
                && !gate_changed
            {
                return None;
            }
            Some(PolicyObligationChange {
                obligation_id: id.to_owned(),
                gate_id_before: before_gate,
                gate_id_after: after_gate,
                allowed_activities_changed: activities_changed,
                minimum_independence_changed: independence_changed,
                require_current_revision_changed: current_revision_changed,
                before_allowed_activity_ids: before_activities,
                after_allowed_activity_ids: after_activities,
                before_minimum_independence: before_policy.map(|item| item.minimum_independence),
                after_minimum_independence: after_policy.map(|item| item.minimum_independence),
                before_require_current_revision: before_policy
                    .map(|item| item.require_current_revision),
                after_require_current_revision: after_policy
                    .map(|item| item.require_current_revision),
            })
        })
        .collect()
}

fn policy_obligation_map<'a>(
    policy: &'a Policy,
) -> BTreeMap<&'a str, (&'a str, &'a ObligationPolicy)> {
    policy
        .gates
        .iter()
        .flat_map(|gate| {
            gate.obligations
                .iter()
                .map(move |item| (item.id.as_str(), (gate.id.as_str(), item)))
        })
        .collect()
}

fn sorted_strings(values: &[String]) -> Vec<String> {
    let mut result = values.to_vec();
    result.sort();
    result
}

fn trace_evidence(
    evidence: &[Evidence],
    obligation_id: &str,
    decision: &crate::evaluator::ObligationAssessment,
) -> Vec<EvidenceTrace> {
    let superseded: BTreeSet<_> = evidence
        .iter()
        .filter_map(|item| item.supersedes.as_deref())
        .collect();
    evidence
        .iter()
        .filter(|item| item.obligation_ids.iter().any(|id| id == obligation_id))
        .map(|item| {
            let reason_codes: Vec<_> = decision
                .reasons
                .iter()
                .filter(|reason| reason.evidence_id.as_deref() == Some(item.id.as_str()))
                .map(|reason| reason.code.clone())
                .collect();
            let disposition = if superseded.contains(item.id.as_str()) {
                EvidenceDisposition::Superseded
            } else if decision.accepted_evidence_ids.contains(&item.id) {
                EvidenceDisposition::Accepted
            } else if !reason_codes.is_empty() {
                EvidenceDisposition::Rejected
            } else {
                EvidenceDisposition::NotAccepted
            };
            EvidenceTrace {
                evidence_id: item.id.clone(),
                outcome: item.outcome,
                activity_id: item.activity_id.clone(),
                independence: item.independence,
                revision_id: item.revision_id.as_ref().map(|id| id.as_str().to_owned()),
                disposition,
                reason_codes,
                supersedes: item.supersedes.clone(),
                supersession_reason: item.supersession_reason.clone(),
            }
        })
        .collect()
}

fn explain_reasons(reasons: &[ReasonCode]) -> Vec<ReasonExplanation> {
    reasons
        .iter()
        .map(|reason| ReasonExplanation {
            code: reason.code.clone(),
            meaning: reason_meaning(&reason.code).into(),
            evidence_id: reason.evidence_id.clone(),
        })
        .collect()
}

fn reason_meaning(code: &str) -> &'static str {
    match code {
        "EVIDENCE_SUPERSEDED" => "This Evidence record was replaced by a later correction.",
        "EVIDENCE_PROJECT_MISMATCH" => "The Evidence belongs to a different project.",
        "EVIDENCE_ACTIVITY_NOT_ALLOWED" => {
            "The Evidence activity is not allowed by this obligation's policy."
        }
        "EVIDENCE_INDEPENDENCE_INSUFFICIENT" => {
            "The Evidence does not meet the minimum independence level."
        }
        "EVIDENCE_REVISION_UNKNOWN" => {
            "The Evidence producer could not establish the checked revision."
        }
        "EVIDENCE_REVISION_MISMATCH" => "The Evidence does not target the current revision.",
        "EVIDENCE_FAILED" => {
            "At least one accepted Evidence record reports failure; a pass cannot cancel it."
        }
        "EVIDENCE_BLOCKED" => "At least one accepted Evidence record reports a blocked outcome.",
        "OBLIGATION_SATISFIED" => {
            "At least one accepted Evidence record passed and no accepted failure or block takes precedence."
        }
        "EVIDENCE_INCONCLUSIVE" => "The accepted Evidence is inconclusive.",
        "EVIDENCE_NOT_RUN" => "The Evidence indicates that verification was not run.",
        "EVIDENCE_MISSING" => "No eligible Evidence was available for this obligation.",
        _ => "The evaluator emitted a reason code without a registered explanatory description.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        canonical::ContentDigest,
        comparison::AssessmentComparisonSnapshot,
        domain::{EvidenceOutcome, IndependenceLevel, ProjectId, RevisionId},
        evaluator::{Assessment, GateDecision, ObligationAssessment, ObligationResult, ReasonCode},
        policy::{GatePolicy, ObligationPolicy},
        storage::StoredAssessment,
    };

    fn make_snapshot(
        assessment_id: &str,
        result: ObligationResult,
        gate_state: GateState,
        evidence: Vec<Evidence>,
        allowed_activity_ids: Vec<String>,
    ) -> AssessmentComparisonSnapshot {
        let project_id = ProjectId::parse("prj_018f1f2a-7b3c-7abc-8def-0123456789ab").unwrap();
        let revision_id = RevisionId::parse("rev_018f1f2a-7b3c-7abc-8def-0123456789ab").unwrap();
        let obligation_id = "req_018f1f2a-7b3c-7abc-8def-0123456789ab";
        let gate_id = "gat_018f1f2a-7b3c-7abc-8def-0123456789ab";
        let activity_id = "act_018f1f2a-7b3c-7abc-8def-0123456789ab";
        let policy = Policy {
            id: "pol_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            gates: vec![GatePolicy {
                id: gate_id.into(),
                obligations: vec![ObligationPolicy {
                    id: obligation_id.into(),
                    allowed_activity_ids,
                    minimum_independence: IndependenceLevel::ExternalTool,
                    require_current_revision: true,
                }],
            }],
        };
        let assessment = Assessment {
            project_id,
            revision_id,
            policy_id: policy.id.clone(),
            gates: vec![GateDecision {
                gate_id: gate_id.into(),
                state: gate_state,
                obligations: vec![ObligationAssessment {
                    obligation_id: obligation_id.into(),
                    result,
                    reasons: vec![ReasonCode {
                        code: match result {
                            ObligationResult::Satisfied => "OBLIGATION_SATISFIED",
                            ObligationResult::Failed => "EVIDENCE_FAILED",
                            ObligationResult::Inconclusive => "EVIDENCE_MISSING",
                            ObligationResult::Blocked => "EVIDENCE_BLOCKED",
                            ObligationResult::Exempted => "EXEMPTED",
                        }
                        .into(),
                        evidence_id: None,
                    }],
                    accepted_evidence_ids: {
                        let superseded: BTreeSet<_> = evidence
                            .iter()
                            .filter_map(|item| item.supersedes.as_deref())
                            .collect();
                        evidence
                            .iter()
                            .filter(|item| !superseded.contains(item.id.as_str()))
                            .map(|item| item.id.clone())
                            .collect()
                    },
                }],
            }],
        };
        AssessmentComparisonSnapshot {
            stored: StoredAssessment {
                id: assessment_id.into(),
                source_digest: None,
                materialization_digest: None,
                policy_digest: ContentDigest::parse(
                    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                )
                .unwrap(),
                input_digest: ContentDigest::parse(
                    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                )
                .unwrap(),
                output_digest: ContentDigest::parse(
                    "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                )
                .unwrap(),
                evaluator_contract: "aseqs-evaluator/v1".into(),
                assessment,
            },
            policy,
            evidence,
        }
    }

    fn evidence(id: &str, outcome: EvidenceOutcome) -> Evidence {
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
            supersedes: None,
            supersession_reason: None,
        }
    }

    #[test]
    fn explanation_traces_decision_reasons_and_exact_evidence() {
        let old_id = "evd_018f1f2a-7b3c-7abc-8def-0123456789ab";
        let new_id = "evd_018f1f2a-7b3c-7abc-8def-0123456789ac";
        let before = make_snapshot(
            "ast_before",
            ObligationResult::Failed,
            GateState::Fail,
            vec![evidence(old_id, EvidenceOutcome::Failed)],
            vec!["act_018f1f2a-7b3c-7abc-8def-0123456789ab".into()],
        );
        let mut correction = evidence(new_id, EvidenceOutcome::Passed);
        correction.supersedes = Some(old_id.into());
        correction.supersession_reason = Some("Corrected verifier result".into());
        let after = make_snapshot(
            "ast_after",
            ObligationResult::Satisfied,
            GateState::Pass,
            vec![evidence(old_id, EvidenceOutcome::Failed), correction],
            vec!["act_018f1f2a-7b3c-7abc-8def-0123456789ab".into()],
        );
        let explanation = explain_assessment_change(&before, &after);
        assert_eq!(explanation.summary.direction, OverallDirection::Improved);
        assert_eq!(
            explanation.obligation_explanations[0].before_evidence[0].disposition,
            EvidenceDisposition::Accepted
        );
        assert_eq!(
            explanation.obligation_explanations[0].after_evidence[0].disposition,
            EvidenceDisposition::Superseded
        );
        assert_eq!(
            explanation.obligation_explanations[0].after_evidence[1].disposition,
            EvidenceDisposition::Accepted
        );
        assert_eq!(
            explanation.obligation_explanations[0].before_reasons[0].meaning,
            "At least one accepted Evidence record reports failure; a pass cannot cancel it."
        );
        assert!(
            explanation
                .change_factors
                .contains(&"evidence_set_changed".into())
        );
        assert!(
            explanation.obligation_explanations[0]
                .policy_change
                .is_none()
        );
    }

    #[test]
    fn explanation_identifies_specific_policy_field_changes() {
        let evidence = vec![];
        let before = make_snapshot(
            "ast_before",
            ObligationResult::Inconclusive,
            GateState::Inconclusive,
            evidence.clone(),
            vec!["act_018f1f2a-7b3c-7abc-8def-0123456789ab".into()],
        );
        let mut after = make_snapshot(
            "ast_after",
            ObligationResult::Inconclusive,
            GateState::Inconclusive,
            evidence,
            vec!["act_018f1f2a-7b3c-7abc-8def-0123456789ac".into()],
        );
        after.stored.policy_digest = ContentDigest::parse(
            "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        )
        .unwrap();
        let explanation = explain_assessment_change(&before, &after);
        assert_eq!(explanation.summary.changed_policy_obligations, 1);
        assert!(explanation.policy_obligation_changes[0].allowed_activities_changed);
        assert!(
            explanation
                .change_factors
                .contains(&"policy_changed".into())
        );
    }
}
