//! Deterministic trend analysis across explicitly ordered, verified assessment snapshots.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    comparison::AssessmentComparisonSnapshot,
    domain::{Evidence, IndependenceLevel, ProjectId},
    evaluator::ObligationResult,
    explanation::{OverallDirection, explain_assessment_change},
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TrendError {
    #[error("quality trend requires at least two assessments")]
    InsufficientAssessments,
    #[error("all assessments in a trend must belong to the same project")]
    ProjectMismatch,
    #[error("assessment identifiers must be unique in a trend")]
    DuplicateAssessment,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssessmentTrendPoint {
    pub assessment_id: String,
    pub revision_id: String,
    pub policy_digest: String,
    pub evaluator_contract: String,
    pub satisfied_obligations: usize,
    pub failed_obligations: usize,
    pub inconclusive_obligations: usize,
    pub blocked_obligations: usize,
    pub exempted_obligations: usize,
    /// Accepted Evidence is counted once per assessment, even if it supports
    /// multiple obligations in that assessment.
    pub accepted_evidence_count: usize,
    pub accepted_evidence_independence: Vec<IndependenceCount>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndependenceCount {
    pub level: IndependenceLevel,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrendTransition {
    pub before_assessment_id: String,
    pub after_assessment_id: String,
    pub direction: OverallDirection,
    pub improved_obligations: usize,
    pub regressed_obligations: usize,
    pub incomparable_obligations: usize,
    pub policy_changed: bool,
    pub evidence_changed: bool,
    pub revision_changed: bool,
    pub source_changed: bool,
    pub materialization_changed: bool,
    pub evaluator_contract_changed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrendPattern {
    InsufficientHistory,
    SustainedImprovement,
    SustainedRegression,
    TransientImprovement,
    TransientRegression,
    MixedOrVolatile,
    NoDirectionalChange,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecurringObligationFailure {
    pub obligation_id: String,
    pub failed_assessment_count: usize,
    pub observed_assessment_count: usize,
    pub consecutive_failed_assessments: usize,
    pub latest_result: ObligationResult,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityTrend {
    pub project_id: ProjectId,
    /// Snapshots are analyzed in the exact order supplied by the caller.
    /// ASEQS does not infer chronology from UUIDs or revision identifiers.
    pub observations: Vec<AssessmentTrendPoint>,
    pub transitions: Vec<TrendTransition>,
    pub pattern: TrendPattern,
    pub recurring_failures: Vec<RecurringObligationFailure>,
    pub policy_change_count: usize,
    pub evidence_change_count: usize,
    pub limitations: Vec<String>,
}

/// Analyze a caller-ordered sequence of integrity-checked assessment snapshots.
///
/// This is a descriptive trend, not a causal model. Policy, revision, source,
/// evaluator, and Evidence changes are surfaced independently. No scalar
/// quality score is synthesized from heterogeneous obligation states.
pub fn analyze_quality_trend(
    snapshots: &[AssessmentComparisonSnapshot],
) -> Result<QualityTrend, TrendError> {
    if snapshots.len() < 2 {
        return Err(TrendError::InsufficientAssessments);
    }
    let project_id = snapshots[0].stored.assessment.project_id.clone();
    if snapshots
        .iter()
        .any(|snapshot| snapshot.stored.assessment.project_id != project_id)
    {
        return Err(TrendError::ProjectMismatch);
    }
    let mut ids = BTreeSet::new();
    if snapshots
        .iter()
        .any(|snapshot| !ids.insert(snapshot.stored.id.as_str()))
    {
        return Err(TrendError::DuplicateAssessment);
    }

    let observations = snapshots.iter().map(trend_point).collect::<Vec<_>>();
    let transitions = snapshots
        .windows(2)
        .map(|pair| {
            let explanation = explain_assessment_change(&pair[0], &pair[1]);
            let comparison = explanation.comparison;
            TrendTransition {
                before_assessment_id: comparison.before_assessment_id,
                after_assessment_id: comparison.after_assessment_id,
                direction: explanation.summary.direction,
                improved_obligations: explanation.summary.improved_obligations,
                regressed_obligations: explanation.summary.regressed_obligations,
                incomparable_obligations: explanation.summary.incomparable_obligations,
                policy_changed: comparison.policy_changed,
                evidence_changed: comparison.evidence_changed,
                revision_changed: comparison.revision_changed,
                source_changed: comparison.source_changed,
                materialization_changed: comparison.materialization_changed,
                evaluator_contract_changed: comparison.evaluator_contract_changed,
            }
        })
        .collect::<Vec<_>>();

    let recurring_failures = recurring_failures(snapshots);
    let pattern = classify_pattern(&transitions);
    let policy_change_count = transitions
        .iter()
        .filter(|item| item.policy_changed)
        .count();
    let evidence_change_count = transitions
        .iter()
        .filter(|item| item.evidence_changed)
        .count();

    Ok(QualityTrend {
        project_id,
        observations,
        transitions,
        pattern,
        recurring_failures,
        policy_change_count,
        evidence_change_count,
        limitations: vec![
            "Assessment order is supplied by the caller; ASEQS does not infer chronology from IDs.".into(),
            "Trend direction summarizes evaluator decisions, not a universal scalar quality score.".into(),
            "Policy, Evidence, revision, source, and evaluator changes may be correlated; no causal attribution is made.".into(),
            "Accepted Evidence independence counts describe recorded classifications, not proof that a verifier is genuinely independent or correct.".into(),
            "Only obligations present in an assessment contribute to that observation; additions and removals are not silently treated as failures or improvements.".into(),
        ],
    })
}

fn trend_point(snapshot: &AssessmentComparisonSnapshot) -> AssessmentTrendPoint {
    let mut counts = [0usize; 5];
    let mut accepted_ids = BTreeSet::new();
    for gate in &snapshot.stored.assessment.gates {
        for obligation in &gate.obligations {
            let index = match obligation.result {
                ObligationResult::Satisfied => 0,
                ObligationResult::Failed => 1,
                ObligationResult::Inconclusive => 2,
                ObligationResult::Blocked => 3,
                ObligationResult::Exempted => 4,
            };
            counts[index] += 1;
            accepted_ids.extend(obligation.accepted_evidence_ids.iter().cloned());
        }
    }
    let evidence: BTreeMap<&str, &Evidence> = snapshot
        .evidence
        .iter()
        .map(|item| (item.id.as_str(), item))
        .collect();
    let accepted = accepted_ids
        .iter()
        .filter_map(|id| evidence.get(id.as_str()).copied())
        .collect::<Vec<_>>();
    let levels = [
        IndependenceLevel::SelfCheck,
        IndependenceLevel::SameAgentDifferentContext,
        IndependenceLevel::IndependentAgent,
        IndependenceLevel::ExternalTool,
    ];
    let accepted_evidence_independence = levels
        .into_iter()
        .map(|level| IndependenceCount {
            level,
            count: accepted
                .iter()
                .filter(|item| item.independence == level)
                .count(),
        })
        .collect();

    AssessmentTrendPoint {
        assessment_id: snapshot.stored.id.clone(),
        revision_id: snapshot.stored.assessment.revision_id.as_str().to_owned(),
        policy_digest: snapshot.stored.policy_digest.as_str().to_owned(),
        evaluator_contract: snapshot.stored.evaluator_contract.clone(),
        satisfied_obligations: counts[0],
        failed_obligations: counts[1],
        inconclusive_obligations: counts[2],
        blocked_obligations: counts[3],
        exempted_obligations: counts[4],
        accepted_evidence_count: accepted.len(),
        accepted_evidence_independence,
    }
}

fn recurring_failures(
    snapshots: &[AssessmentComparisonSnapshot],
) -> Vec<RecurringObligationFailure> {
    let mut obligation_ids = BTreeSet::new();
    for snapshot in snapshots {
        for gate in &snapshot.stored.assessment.gates {
            for obligation in &gate.obligations {
                obligation_ids.insert(obligation.obligation_id.clone());
            }
        }
    }

    let mut failures = obligation_ids
        .into_iter()
        .filter_map(|obligation_id| {
            let results = snapshots
                .iter()
                .map(|snapshot| {
                    snapshot
                        .stored
                        .assessment
                        .gates
                        .iter()
                        .flat_map(|gate| gate.obligations.iter())
                        .find(|item| item.obligation_id == obligation_id)
                        .map(|item| item.result)
                })
                .collect::<Vec<_>>();
            let failed_assessment_count = results
                .iter()
                .filter(|result| **result == Some(ObligationResult::Failed))
                .count();
            if failed_assessment_count < 2 {
                return None;
            }
            let consecutive_failed_assessments = results
                .iter()
                .rev()
                .take_while(|result| **result == Some(ObligationResult::Failed))
                .count();
            let latest_result = results.iter().rev().find_map(|result| *result)?;
            Some(RecurringObligationFailure {
                obligation_id,
                failed_assessment_count,
                observed_assessment_count: results.iter().filter(|item| item.is_some()).count(),
                consecutive_failed_assessments,
                latest_result,
            })
        })
        .collect::<Vec<_>>();
    failures.sort_by(|left, right| left.obligation_id.cmp(&right.obligation_id));
    failures
}

fn classify_pattern(transitions: &[TrendTransition]) -> TrendPattern {
    let improved = transitions
        .iter()
        .filter(|item| item.direction == OverallDirection::Improved)
        .count();
    let regressed = transitions
        .iter()
        .filter(|item| item.direction == OverallDirection::Regressed)
        .count();
    let mixed = transitions.iter().any(|item| {
        item.direction == OverallDirection::Mixed
            || item.direction == OverallDirection::Incomparable
    });
    if mixed || (improved > 0 && regressed > 0) {
        return TrendPattern::MixedOrVolatile;
    }
    if transitions.windows(2).any(|pair| {
        pair.iter()
            .all(|item| item.direction == OverallDirection::Improved)
    }) {
        return TrendPattern::SustainedImprovement;
    }
    if transitions.windows(2).any(|pair| {
        pair.iter()
            .all(|item| item.direction == OverallDirection::Regressed)
    }) {
        return TrendPattern::SustainedRegression;
    }
    if improved == 1 {
        return TrendPattern::TransientImprovement;
    }
    if regressed == 1 {
        return TrendPattern::TransientRegression;
    }
    TrendPattern::NoDirectionalChange
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        canonical::ContentDigest,
        comparison::AssessmentComparisonSnapshot,
        domain::{ProjectId, RevisionId},
        evaluator::{Assessment, GateDecision, GateState, ObligationAssessment, ReasonCode},
        policy::{GatePolicy, ObligationPolicy, Policy},
    };

    fn snapshot(assessment_id: &str, result: ObligationResult) -> AssessmentComparisonSnapshot {
        let project = ProjectId::parse("prj_018f1f2a-7b3c-7abc-8def-0123456789ab").unwrap();
        let revision = RevisionId::parse("rev_018f1f2a-7b3c-7abc-8def-0123456789ab").unwrap();
        let obligation_id = "req_018f1f2a-7b3c-7abc-8def-0123456789ab";
        let policy = Policy {
            id: "pol_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            gates: vec![GatePolicy {
                id: "gat_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
                obligations: vec![ObligationPolicy {
                    id: obligation_id.into(),
                    allowed_activity_ids: vec!["act_018f1f2a-7b3c-7abc-8def-0123456789ab".into()],
                    minimum_independence: IndependenceLevel::SelfCheck,
                    require_current_revision: true,
                }],
            }],
        };
        let assessment = Assessment {
            project_id: project,
            revision_id: revision,
            policy_id: policy.id.clone(),
            gates: vec![GateDecision {
                gate_id: policy.gates[0].id.clone(),
                state: match result {
                    ObligationResult::Satisfied => GateState::Pass,
                    ObligationResult::Failed => GateState::Fail,
                    ObligationResult::Inconclusive => GateState::Inconclusive,
                    ObligationResult::Blocked => GateState::Blocked,
                    ObligationResult::Exempted => GateState::Pass,
                },
                obligations: vec![ObligationAssessment {
                    obligation_id: obligation_id.into(),
                    result,
                    reasons: vec![ReasonCode {
                        code: "test".into(),
                        evidence_id: None,
                    }],
                    accepted_evidence_ids: vec![],
                }],
            }],
        };
        let digest = |ch: char| {
            ContentDigest::parse(format!("sha256:{}", ch.to_string().repeat(64))).unwrap()
        };
        AssessmentComparisonSnapshot {
            stored: crate::storage::StoredAssessment {
                id: assessment_id.into(),
                source_digest: None,
                materialization_digest: None,
                policy_digest: digest('a'),
                input_digest: digest('b'),
                output_digest: digest('c'),
                evaluator_contract: "aseqs-evaluator/v1".into(),
                assessment,
            },
            policy,
            evidence: vec![],
        }
    }

    #[test]
    fn distinguishes_a_single_improvement_from_a_sustained_pattern() {
        let snapshots = vec![
            snapshot("ast_one", ObligationResult::Failed),
            snapshot("ast_two", ObligationResult::Satisfied),
            snapshot("ast_three", ObligationResult::Satisfied),
        ];
        let trend = analyze_quality_trend(&snapshots).unwrap();
        assert_eq!(trend.pattern, TrendPattern::TransientImprovement);
        assert!(trend.recurring_failures.is_empty());
    }

    #[test]
    fn recognizes_two_consecutive_improvement_transitions_as_sustained() {
        let transition = TrendTransition {
            before_assessment_id: "ast_before".into(),
            after_assessment_id: "ast_after".into(),
            direction: OverallDirection::Improved,
            improved_obligations: 1,
            regressed_obligations: 0,
            incomparable_obligations: 0,
            policy_changed: false,
            evidence_changed: true,
            revision_changed: true,
            source_changed: true,
            materialization_changed: true,
            evaluator_contract_changed: false,
        };
        assert_eq!(
            classify_pattern(&[transition.clone(), transition]),
            TrendPattern::SustainedImprovement
        );
    }

    #[test]
    fn detects_recurring_failure_and_transient_improvement() {
        let snapshots = vec![
            snapshot("ast_one", ObligationResult::Failed),
            snapshot("ast_two", ObligationResult::Satisfied),
            snapshot("ast_three", ObligationResult::Failed),
        ];
        let trend = analyze_quality_trend(&snapshots).unwrap();
        assert_eq!(trend.pattern, TrendPattern::MixedOrVolatile);
        assert_eq!(trend.recurring_failures[0].failed_assessment_count, 2);
    }

    #[test]
    fn rejects_short_or_cross_project_history() {
        assert_eq!(
            analyze_quality_trend(&[]),
            Err(TrendError::InsufficientAssessments)
        );
        let mut other = snapshot("unused", "ast_two", ObligationResult::Satisfied);
        other.stored.assessment.project_id =
            ProjectId::parse("prj_018f1f2a-7b3c-7abc-8def-0123456789ac").unwrap();
        assert_eq!(
            analyze_quality_trend(&[
                snapshot("unused", "ast_one", ObligationResult::Failed),
                other,
            ]),
            Err(TrendError::ProjectMismatch)
        );
    }
}
