//! Deterministic, configurable alerts derived from a quality trend.
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    evaluator::ObligationResult,
    trend::{QualityTrend, TrendPattern},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityAlertPolicy {
    /// Minimum number of failed observations before an obligation alert is emitted.
    pub recurring_failure_threshold: usize,
    /// Minimum trailing consecutive failed observations for a critical alert.
    pub consecutive_failure_threshold: usize,
    /// Emit an alert when this many policy changes occur across the analyzed transitions.
    pub policy_change_threshold: usize,
    pub alert_on_sustained_regression: bool,
}

impl Default for QualityAlertPolicy {
    fn default() -> Self {
        Self {
            recurring_failure_threshold: 2,
            consecutive_failure_threshold: 3,
            policy_change_threshold: 3,
            alert_on_sustained_regression: true,
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum QualityAlertError {
    #[error("quality alert thresholds must be greater than zero")]
    InvalidThreshold,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityAlertSeverity {
    Warning,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QualityAlertKind {
    RecurringObligationFailure {
        obligation_id: String,
        failed_assessment_count: usize,
        observed_assessment_count: usize,
        consecutive_failed_assessments: usize,
        latest_result: ObligationResult,
    },
    SustainedRegression,
    PolicyChurn {
        policy_change_count: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityAlert {
    pub severity: QualityAlertSeverity,
    pub kind: QualityAlertKind,
}

/// Evaluate explicit alert rules over a previously integrity-checked trend.
///
/// This function is pure and deterministic. It does not infer causality,
/// access clocks or external systems, or change an assessment or gate result.
pub fn evaluate_quality_alerts(
    trend: &QualityTrend,
    policy: &QualityAlertPolicy,
) -> Result<Vec<QualityAlert>, QualityAlertError> {
    if policy.recurring_failure_threshold == 0
        || policy.consecutive_failure_threshold == 0
        || policy.policy_change_threshold == 0
    {
        return Err(QualityAlertError::InvalidThreshold);
    }

    let mut alerts = Vec::new();
    for failure in &trend.recurring_failures {
        if failure.failed_assessment_count < policy.recurring_failure_threshold {
            continue;
        }
        let severity = if failure.consecutive_failed_assessments
            >= policy.consecutive_failure_threshold
        {
            QualityAlertSeverity::Critical
        } else {
            QualityAlertSeverity::Warning
        };
        alerts.push(QualityAlert {
            severity,
            kind: QualityAlertKind::RecurringObligationFailure {
                obligation_id: failure.obligation_id.clone(),
                failed_assessment_count: failure.failed_assessment_count,
                observed_assessment_count: failure.observed_assessment_count,
                consecutive_failed_assessments: failure.consecutive_failed_assessments,
                latest_result: failure.latest_result,
            },
        });
    }

    if policy.alert_on_sustained_regression
        && trend.pattern == TrendPattern::SustainedRegression
    {
        alerts.push(QualityAlert {
            severity: QualityAlertSeverity::Critical,
            kind: QualityAlertKind::SustainedRegression,
        });
    }

    if trend.policy_change_count >= policy.policy_change_threshold {
        alerts.push(QualityAlert {
            severity: QualityAlertSeverity::Warning,
            kind: QualityAlertKind::PolicyChurn {
                policy_change_count: trend.policy_change_count,
            },
        });
    }

    alerts.sort_by(|left, right| {
        left.severity
            .cmp(&right.severity)
            .then_with(|| alert_sort_key(left).cmp(alert_sort_key(right)))
    });
    Ok(alerts)
}

fn alert_sort_key(alert: &QualityAlert) -> &str {
    match &alert.kind {
        QualityAlertKind::RecurringObligationFailure { obligation_id, .. } => obligation_id,
        QualityAlertKind::SustainedRegression => "sustained_regression",
        QualityAlertKind::PolicyChurn { .. } => "policy_churn",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::ProjectId,
        trend::{RecurringObligationFailure, TrendTransition},
    };

    fn trend() -> QualityTrend {
        QualityTrend {
            project_id: ProjectId::parse(
                "prj_018f1f2a-7b3c-7abc-8def-0123456789ab",
            )
            .unwrap(),
            observations: vec![],
            transitions: vec![TrendTransition {
                before_assessment_id: "ast_before".into(),
                after_assessment_id: "ast_after".into(),
                direction: crate::explanation::OverallDirection::Regressed,
                improved_obligations: 0,
                regressed_obligations: 1,
                incomparable_obligations: 0,
                policy_changed: true,
                evidence_changed: false,
                revision_changed: true,
                source_changed: true,
                materialization_changed: true,
                evaluator_contract_changed: false,
            }],
            pattern: TrendPattern::SustainedRegression,
            recurring_failures: vec![RecurringObligationFailure {
                obligation_id: "req_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
                failed_assessment_count: 3,
                observed_assessment_count: 4,
                consecutive_failed_assessments: 3,
                latest_result: ObligationResult::Failed,
            }],
            policy_change_count: 3,
            evidence_change_count: 1,
            limitations: vec![],
        }
    }

    #[test]
    fn emits_stable_sorted_alerts_with_severity() {
        let alerts = evaluate_quality_alerts(&trend(), &QualityAlertPolicy::default()).unwrap();
        assert_eq!(alerts.len(), 3);
        assert_eq!(alerts[0].severity, QualityAlertSeverity::Warning);
        assert_eq!(alerts[1].severity, QualityAlertSeverity::Critical);
        assert_eq!(alerts[2].severity, QualityAlertSeverity::Critical);
    }

    #[test]
    fn rejects_zero_thresholds() {
        let policy = QualityAlertPolicy {
            recurring_failure_threshold: 0,
            ..QualityAlertPolicy::default()
        };
        assert_eq!(
            evaluate_quality_alerts(&trend(), &policy),
            Err(QualityAlertError::InvalidThreshold)
        );
    }

    #[test]
    fn policy_can_disable_sustained_regression_alert() {
        let policy = QualityAlertPolicy {
            alert_on_sustained_regression: false,
            ..QualityAlertPolicy::default()
        };
        let alerts = evaluate_quality_alerts(&trend(), &policy).unwrap();
        assert!(alerts
            .iter()
            .all(|alert| !matches!(alert.kind, QualityAlertKind::SustainedRegression)));
    }
}
