//! Append-only incident event model and deterministic incident projection.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    alerts::{QualityAlert, QualityAlertKind},
    canonical::{CanonicalizationError, ContentDigest, canonical_digest},
    domain::{ProjectId, validate_prefixed_uuid},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    Open,
    Acknowledged,
    Resolved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum IncidentEventAction {
    Opened,
    Acknowledged { actor: String, note: String },
    Resolved { actor: String, resolution: String },
    Reopened { actor: String, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentEvent {
    pub event_id: String,
    pub incident_id: String,
    pub project_id: ProjectId,
    pub alert_fingerprint: ContentDigest,
    pub action: IncidentEventAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentProjection {
    pub incident_id: String,
    pub project_id: ProjectId,
    pub alert_fingerprint: ContentDigest,
    pub alert: QualityAlert,
    pub status: IncidentStatus,
    pub event_count: usize,
    pub reopen_count: usize,
    pub last_event_id: String,
}

#[derive(Debug, Error)]
pub enum IncidentError {
    #[error("invalid incident or event identifier")]
    InvalidIdentifier,
    #[error("incident event stream is empty")]
    EmptyStream,
    #[error("incident event identifiers must be unique")]
    DuplicateEvent,
    #[error("incident events have inconsistent identity or project")]
    IdentityMismatch,
    #[error("incident event sequence contains an invalid state transition")]
    InvalidTransition,
    #[error("incident actor, note, reason, or resolution must not be empty")]
    EmptyDescription,
    #[error(transparent)]
    Canonicalization(#[from] CanonicalizationError),
}

impl PartialEq for IncidentError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::InvalidIdentifier, Self::InvalidIdentifier)
            | (Self::EmptyStream, Self::EmptyStream)
            | (Self::DuplicateEvent, Self::DuplicateEvent)
            | (Self::IdentityMismatch, Self::IdentityMismatch)
            | (Self::InvalidTransition, Self::InvalidTransition)
            | (Self::EmptyDescription, Self::EmptyDescription) => true,
            (Self::Canonicalization(left), Self::Canonicalization(right)) => {
                left.to_string() == right.to_string()
            }
            _ => false,
        }
    }
}

impl Eq for IncidentError {}

/// Stable identity for an alert class. Mutable counts/severity are deliberately
/// excluded so recurring observations update one incident rather than opening
/// a new incident on every assessment.
pub fn alert_fingerprint(alert: &QualityAlert) -> Result<ContentDigest, IncidentError> {
    let identity = match &alert.kind {
        QualityAlertKind::RecurringObligationFailure { obligation_id, .. } => {
            serde_json::json!({
                "kind": "recurring_obligation_failure",
                "obligation_id": obligation_id
            })
        }
        QualityAlertKind::SustainedRegression => {
            serde_json::json!({"kind": "sustained_regression"})
        }
        QualityAlertKind::PolicyChurn { .. } => {
            serde_json::json!({"kind": "policy_churn"})
        }
    };
    Ok(canonical_digest(&identity)?)
}

/// Project an append-only event stream. The first event must open the incident;
/// later actions are validated in their supplied ledger order.
pub fn project_incident(
    events: &[IncidentEvent],
    alert: QualityAlert,
) -> Result<IncidentProjection, IncidentError> {
    let Some(first) = events.first() else {
        return Err(IncidentError::EmptyStream);
    };
    if validate_prefixed_uuid(&first.incident_id, "inc").is_err()
        || validate_prefixed_uuid(&first.event_id, "iev").is_err()
        || first.action != IncidentEventAction::Opened
    {
        return Err(IncidentError::InvalidIdentifier);
    }

    let mut seen = BTreeSet::new();
    let fingerprint = alert_fingerprint(&alert)?;
    if first.alert_fingerprint != fingerprint {
        return Err(IncidentError::IdentityMismatch);
    }
    let mut status = IncidentStatus::Open;
    let mut reopen_count = 0usize;
    for (index, event) in events.iter().enumerate() {
        if validate_prefixed_uuid(&event.event_id, "iev").is_err()
            || !seen.insert(event.event_id.as_str())
        {
            return Err(IncidentError::DuplicateEvent);
        }
        if event.incident_id != first.incident_id
            || event.project_id != first.project_id
            || event.alert_fingerprint != fingerprint
        {
            return Err(IncidentError::IdentityMismatch);
        }
        match (&event.action, status) {
            (IncidentEventAction::Opened, IncidentStatus::Open) if index == 0 => {}
            (IncidentEventAction::Acknowledged { actor, note }, IncidentStatus::Open) => {
                if actor.trim().is_empty() || note.trim().is_empty() {
                    return Err(IncidentError::EmptyDescription);
                }
                status = IncidentStatus::Acknowledged;
            }
            (
                IncidentEventAction::Resolved { actor, resolution },
                IncidentStatus::Open | IncidentStatus::Acknowledged,
            ) => {
                if actor.trim().is_empty() || resolution.trim().is_empty() {
                    return Err(IncidentError::EmptyDescription);
                }
                status = IncidentStatus::Resolved;
            }
            (IncidentEventAction::Reopened { actor, reason }, IncidentStatus::Resolved) => {
                if actor.trim().is_empty() || reason.trim().is_empty() {
                    return Err(IncidentError::EmptyDescription);
                }
                status = IncidentStatus::Open;
                reopen_count += 1;
            }
            _ => return Err(IncidentError::InvalidTransition),
        }
    }

    Ok(IncidentProjection {
        incident_id: first.incident_id.clone(),
        project_id: first.project_id.clone(),
        alert_fingerprint: fingerprint,
        alert,
        status,
        event_count: events.len(),
        reopen_count,
        last_event_id: events.last().expect("nonempty").event_id.clone(),
    })
}

/// Match current alerts to historical incidents by stable alert fingerprint.
/// Resolved incidents are returned too; callers can decide whether to append a
/// Reopened event. This function never mutates the event ledger.
pub fn match_alerts_to_incidents(
    alerts: &[QualityAlert],
    incidents: &[IncidentProjection],
) -> Result<Vec<(QualityAlert, Option<String>)>, IncidentError> {
    let mut by_fingerprint = BTreeMap::new();
    for incident in incidents {
        by_fingerprint.insert(
            incident.alert_fingerprint.as_str().to_owned(),
            incident.incident_id.clone(),
        );
    }
    alerts
        .iter()
        .map(|alert| {
            let fingerprint = alert_fingerprint(alert)?;
            Ok((
                alert.clone(),
                by_fingerprint.get(fingerprint.as_str()).cloned(),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::{QualityAlertKind, QualityAlertSeverity};

    fn alert() -> QualityAlert {
        QualityAlert {
            severity: QualityAlertSeverity::Warning,
            kind: QualityAlertKind::PolicyChurn {
                policy_change_count: 3,
            },
        }
    }

    fn event(id: &str, action: IncidentEventAction) -> IncidentEvent {
        IncidentEvent {
            event_id: format!("iev_{id}"),
            incident_id: "inc_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            project_id: ProjectId::parse("prj_018f1f2a-7b3c-7abc-8def-0123456789ab").unwrap(),
            alert_fingerprint: alert_fingerprint(&alert()).unwrap(),
            action,
        }
    }

    #[test]
    fn projects_open_acknowledge_resolve_and_reopen() {
        let events = vec![
            event(
                "018f1f2a-7b3c-7abc-8def-0123456789a1",
                IncidentEventAction::Opened,
            ),
            event(
                "018f1f2a-7b3c-7abc-8def-0123456789a2",
                IncidentEventAction::Acknowledged {
                    actor: "operator".into(),
                    note: "investigating".into(),
                },
            ),
            event(
                "018f1f2a-7b3c-7abc-8def-0123456789a3",
                IncidentEventAction::Resolved {
                    actor: "operator".into(),
                    resolution: "policy stabilized".into(),
                },
            ),
            event(
                "018f1f2a-7b3c-7abc-8def-0123456789a4",
                IncidentEventAction::Reopened {
                    actor: "monitor".into(),
                    reason: "alert recurred".into(),
                },
            ),
        ];
        let projected = project_incident(&events, alert()).unwrap();
        assert_eq!(projected.status, IncidentStatus::Open);
        assert_eq!(projected.reopen_count, 1);
        assert_eq!(projected.event_count, 4);
    }

    #[test]
    fn rejects_acknowledgement_after_resolution_without_reopen() {
        let events = vec![
            event(
                "018f1f2a-7b3c-7abc-8def-0123456789a1",
                IncidentEventAction::Opened,
            ),
            event(
                "018f1f2a-7b3c-7abc-8def-0123456789a2",
                IncidentEventAction::Resolved {
                    actor: "operator".into(),
                    resolution: "fixed".into(),
                },
            ),
            event(
                "018f1f2a-7b3c-7abc-8def-0123456789a3",
                IncidentEventAction::Acknowledged {
                    actor: "operator".into(),
                    note: "late".into(),
                },
            ),
        ];
        assert_eq!(
            project_incident(&events, alert()),
            Err(IncidentError::InvalidTransition)
        );
    }

    #[test]
    fn fingerprints_ignore_counts_and_severity() {
        let mut changed = alert();
        changed.severity = QualityAlertSeverity::Critical;
        changed.kind = QualityAlertKind::PolicyChurn {
            policy_change_count: 9,
        };
        assert_eq!(
            alert_fingerprint(&alert()).unwrap(),
            alert_fingerprint(&changed).unwrap()
        );
    }
}
