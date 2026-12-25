//! Deterministic notification routing and immutable delivery intent model.
//!
//! This module plans notifications from persisted alert observations. It does not
//! perform network I/O, read credentials, or affect quality assessments.
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    alert_observation::QualityAlertObservation,
    alerts::{QualityAlert, QualityAlertKind, QualityAlertSeverity},
    canonical::{CanonicalizationError, ContentDigest, canonical_digest},
};

pub const NOTIFICATION_ENVELOPE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationDestination {
    /// Stable caller-assigned destination identifier (not a secret).
    pub id: String,
    /// Provider-neutral channel identifier, e.g. "webhook", "email", or "slack".
    pub channel: String,
    /// Opaque reference to externally managed configuration/credentials.
    /// The referenced secret material must never be copied into ASEQS records.
    pub endpoint_ref: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationPolicy {
    pub enabled: bool,
    pub minimum_severity: QualityAlertSeverity,
    pub destinations: Vec<NotificationDestination>,
}

impl Default for NotificationPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            minimum_severity: QualityAlertSeverity::Critical,
            destinations: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationEnvelope {
    pub schema_version: u32,
    pub observation_id: String,
    pub alert_fingerprint: ContentDigest,
    pub alert: QualityAlert,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationIntent {
    /// Stable digest identity; repeated planning for the same observation and
    /// destination yields the same value.
    pub intent_id: ContentDigest,
    pub observation_id: String,
    pub destination_id: String,
    pub channel: String,
    pub endpoint_ref: String,
    pub alert_fingerprint: ContentDigest,
    pub envelope: NotificationEnvelope,
    pub envelope_digest: ContentDigest,
}

#[derive(Debug, Error)]
pub enum NotificationError {
    #[error("notification destination identifiers must be non-empty and unique")]
    InvalidDestination,
    #[error("notification channel must be a lowercase identifier")]
    InvalidChannel,
    #[error(transparent)]
    Canonicalization(#[from] CanonicalizationError),
}

/// Create deterministic, secret-free notification intents for one persisted
/// alert observation. The returned intents are plans only: callers must persist
/// them in an outbox before attempting delivery.
///
/// Severity ordering is Warning < Critical. A disabled policy or a below-
/// threshold observation produces no intents.
pub fn plan_notification_intents(
    observation: &QualityAlertObservation,
    policy: &NotificationPolicy,
) -> Result<Vec<NotificationIntent>, NotificationError> {
    if !policy.enabled || observation.alert.severity < policy.minimum_severity {
        return Ok(Vec::new());
    }

    let mut seen = BTreeSet::new();
    let mut destinations = policy
        .destinations
        .iter()
        .filter(|destination| destination.enabled)
        .collect::<Vec<_>>();
    destinations.sort_by(|left, right| left.id.cmp(&right.id));

    let envelope = NotificationEnvelope {
        schema_version: NOTIFICATION_ENVELOPE_VERSION,
        observation_id: observation.observation_id.clone(),
        alert_fingerprint: observation.alert_fingerprint.clone(),
        alert: observation.alert.clone(),
    };
    let envelope_digest = canonical_digest(&envelope)?;
    let mut intents = Vec::with_capacity(destinations.len());

    for destination in destinations {
        if destination.id.trim().is_empty()
            || destination.endpoint_ref.trim().is_empty()
            || !seen.insert(destination.id.as_str())
        {
            return Err(NotificationError::InvalidDestination);
        }
        if destination.channel.is_empty()
            || !destination
                .channel
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        {
            return Err(NotificationError::InvalidChannel);
        }

        let identity = serde_json::json!({
            "contract": "aseqs-notification-intent/v1",
            "observation_id": observation.observation_id,
            "destination_id": destination.id,
        });
        let intent_id = canonical_digest(&identity)?;
        intents.push(NotificationIntent {
            intent_id,
            observation_id: observation.observation_id.clone(),
            destination_id: destination.id.clone(),
            channel: destination.channel.clone(),
            endpoint_ref: destination.endpoint_ref.clone(),
            alert_fingerprint: observation.alert_fingerprint.clone(),
            envelope: envelope.clone(),
            envelope_digest: envelope_digest.clone(),
        });
    }
    Ok(intents)
}

/// Return a short human-readable summary without embedding provider credentials
/// or destination configuration.
pub fn notification_title(alert: &QualityAlert) -> &'static str {
    match &alert.kind {
        QualityAlertKind::RecurringObligationFailure { .. } => {
            "Recurring quality obligation failure"
        }
        QualityAlertKind::SustainedRegression => "Sustained quality regression",
        QualityAlertKind::PolicyChurn { .. } => "Frequent quality policy changes",
    }
}

/// Result of one delivery attempt. The provider adapter must use the stable
/// intent ID as its idempotency key whenever the provider supports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotificationDeliveryOutcome {
    Delivered { provider_receipt: Option<String> },
    RetryableFailure { message: String },
    PermanentFailure { message: String },
}

/// A leased outbox item. The lease token is an optimistic concurrency guard,
/// not a credential and not proof of worker identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationDeliveryClaim {
    pub claimed_at_unix_seconds: u64,
    pub intent: NotificationIntent,
    pub lease_token: String,
    pub lease_owner: String,
    pub lease_until_unix_seconds: u64,
    pub attempt_number: u32,
}

/// An audited operator action that requeues a dead-lettered notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationRequeueEvent {
    pub event_id: String,
    pub intent_id: ContentDigest,
    pub prior_attempt_count: u32,
    pub actor: String,
    pub reason: String,
    pub recorded_at_unix_seconds: u64,
}

/// A recorded operator assessment of one exact notification delivery attempt.
/// Decisions are advisory audit records and never mutate the outbox or trigger delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationReviewDecision {
    Investigating,
    Deferred,
    RetryApproved,
    Resolved,
}

/// Input for recording one operator review decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationReviewRequest {
    pub intent_id: ContentDigest,
    pub start_id: String,
    pub attempt_number: u32,
    pub event_id: String,
    pub decision: NotificationReviewDecision,
    pub actor: String,
    pub reason: String,
    pub recorded_at_unix_seconds: u64,
}

/// Append-only operator review event tied to an immutable delivery start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationReviewEvent {
    pub event_id: String,
    pub intent_id: ContentDigest,
    pub start_id: String,
    pub attempt_number: u32,
    pub decision: NotificationReviewDecision,
    pub actor: String,
    pub reason: String,
    pub recorded_at_unix_seconds: u64,
}

/// Immutable record that a worker claimed a delivery attempt. It is persisted
/// before the claim is returned, so process crashes remain visible in history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationDeliveryStart {
    pub start_id: String,
    pub intent_id: ContentDigest,
    pub attempt_number: u32,
    pub started_at_unix_seconds: u64,
    pub lease_owner: String,
    pub lease_until_unix_seconds: u64,
}

/// A delivery history row joins the immutable claim record with its optional
/// completion. A missing completion is an explicit unknown outcome, not a
/// successful or failed delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationDeliveryHistoryEntry {
    pub start: NotificationDeliveryStart,
    pub completion: Option<NotificationDeliveryAttempt>,
}

/// Current projection used to interpret an incomplete immutable delivery start.
/// This is deliberately a snapshot, not an additional source of truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotificationDeliveryProjection<'a> {
    pub status: &'a str,
    pub attempt_count: u32,
    pub next_attempt_at_unix_seconds: u64,
    pub lease_until_unix_seconds: Option<u64>,
}

/// Operational interpretation of one immutable delivery-history entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationDeliveryRecoveryState {
    Completed,
    ActiveLease,
    ExpiredLease,
    RetryScheduled,
    RetryDue,
    SupersededUnknown,
    ProjectionConflict,
}

/// One unresolved immutable delivery start interpreted against the current outbox projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationDeliveryRecoveryItem {
    pub history: NotificationDeliveryHistoryEntry,
    pub state: NotificationDeliveryRecoveryState,
    pub outbox_status: String,
    pub current_attempt_count: u32,
    pub next_attempt_at_unix_seconds: u64,
    pub lease_until_unix_seconds: Option<u64>,
}

/// Check whether a terminal delivery completion agrees with the mutable outbox projection.
pub fn notification_terminal_projection_matches(
    status: &str,
    delivered_at_unix_seconds: Option<u64>,
    next_attempt_at_unix_seconds: u64,
    completion: &NotificationDeliveryAttempt,
    matching_requeue_exists: bool,
) -> bool {
    match (status, &completion.outcome) {
        ("delivered", NotificationDeliveryOutcome::Delivered { .. }) => {
            delivered_at_unix_seconds == Some(completion.completed_at_unix_seconds)
        }
        ("dead_letter", NotificationDeliveryOutcome::PermanentFailure { .. }) => {
            completion.retry_at_unix_seconds.is_none()
        }
        ("pending", NotificationDeliveryOutcome::RetryableFailure { .. }) => {
            completion.retry_at_unix_seconds == Some(next_attempt_at_unix_seconds)
        }
        ("pending", NotificationDeliveryOutcome::PermanentFailure { .. }) => {
            matching_requeue_exists && completion.retry_at_unix_seconds.is_none()
        }
        _ => false,
    }
}

/// Validate one mutable outbox projection against its immutable delivery history.
pub fn notification_outbox_projection_has_conflicts(
    status: &str,
    attempt_count: u32,
    next_attempt_at_unix_seconds: u64,
    delivered_at_unix_seconds: Option<u64>,
    lease_until_unix_seconds: Option<u64>,
    history: &[NotificationDeliveryHistoryEntry],
    requeues: &[NotificationRequeueEvent],
) -> bool {
    if usize::try_from(attempt_count).ok() != Some(history.len()) {
        return true;
    }

    for entry in history.iter().filter(|entry| entry.completion.is_none()) {
        let state = classify_notification_delivery_history(
            entry,
            NotificationDeliveryProjection {
                status,
                attempt_count,
                next_attempt_at_unix_seconds,
                lease_until_unix_seconds,
            },
            next_attempt_at_unix_seconds,
        );
        if state == NotificationDeliveryRecoveryState::ProjectionConflict {
            return true;
        }
    }

    if history.is_empty() && matches!(status, "delivered" | "dead_letter") {
        return true;
    }

    if let Some(latest) = history.last() {
        if let Some(completion) = &latest.completion {
            let matching_requeue_exists = requeues.last().is_some_and(|event| {
                event.prior_attempt_count == attempt_count
                    && event.recorded_at_unix_seconds == next_attempt_at_unix_seconds
            });
            if !notification_terminal_projection_matches(
                status,
                delivered_at_unix_seconds,
                next_attempt_at_unix_seconds,
                completion,
                matching_requeue_exists,
            ) {
                return true;
            }
        } else if matches!(status, "delivered" | "dead_letter") {
            return true;
        }
    }

    match status {
        "delivered" => delivered_at_unix_seconds.is_none() || lease_until_unix_seconds.is_some(),
        "dead_letter" | "pending" => {
            delivered_at_unix_seconds.is_some() || lease_until_unix_seconds.is_some()
        }
        "leased" => {
            delivered_at_unix_seconds.is_some()
                || lease_until_unix_seconds.is_none()
                || history.last().is_none_or(|entry| {
                    entry.completion.is_some()
                        || Some(entry.start.lease_until_unix_seconds) != lease_until_unix_seconds
                })
        }
        _ => true,
    }
}

/// Decide whether an unresolved delivery record warrants operator review.
/// Age is measured from the immutable start timestamp; elapsed time alone does
/// not prove that a provider accepted or rejected a send.
pub fn notification_delivery_requires_attention(
    state: NotificationDeliveryRecoveryState,
    age_seconds: u64,
    stale_after_seconds: u64,
) -> bool {
    age_seconds >= stale_after_seconds
        && matches!(
            state,
            NotificationDeliveryRecoveryState::ExpiredLease
                | NotificationDeliveryRecoveryState::RetryDue
                | NotificationDeliveryRecoveryState::SupersededUnknown
                | NotificationDeliveryRecoveryState::ProjectionConflict
        )
}

/// Deterministic operator triage priority. This is a presentation aid, not an authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationRecoveryPriority {
    Critical,
    ActionRequired,
    Waiting,
}

/// Review-aware summary for one incomplete delivery start. Review decisions never
/// change the underlying delivery classification or suppress operational attention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationRecoveryTriage {
    pub priority: NotificationRecoveryPriority,
    pub review_decision: Option<NotificationReviewDecision>,
    pub requires_attention: bool,
    pub resolved_review_on_incomplete_delivery: bool,
}

/// Produce a stable triage projection using only explicit recovery state, age,
/// threshold, and the latest exact-target review annotation.
pub fn notification_recovery_triage(
    state: NotificationDeliveryRecoveryState,
    age_seconds: u64,
    stale_after_seconds: u64,
    latest_review: Option<NotificationReviewDecision>,
) -> NotificationRecoveryTriage {
    let requires_attention =
        notification_delivery_requires_attention(state, age_seconds, stale_after_seconds);
    let priority = match state {
        NotificationDeliveryRecoveryState::ProjectionConflict => {
            NotificationRecoveryPriority::Critical
        }
        NotificationDeliveryRecoveryState::ExpiredLease
        | NotificationDeliveryRecoveryState::RetryDue
        | NotificationDeliveryRecoveryState::SupersededUnknown
            if requires_attention =>
        {
            NotificationRecoveryPriority::ActionRequired
        }
        _ => NotificationRecoveryPriority::Waiting,
    };
    NotificationRecoveryTriage {
        priority,
        review_decision: latest_review,
        requires_attention,
        resolved_review_on_incomplete_delivery: latest_review
            == Some(NotificationReviewDecision::Resolved),
    }
}

/// Classify history without rewriting it or guessing whether an external side
/// effect occurred. A missing completion remains unknown even after a later
/// attempt supersedes it.
pub fn classify_notification_delivery_history(
    entry: &NotificationDeliveryHistoryEntry,
    projection: NotificationDeliveryProjection<'_>,
    now_unix_seconds: u64,
) -> NotificationDeliveryRecoveryState {
    if entry.completion.is_some() {
        return NotificationDeliveryRecoveryState::Completed;
    }

    if entry.start.attempt_number < projection.attempt_count {
        return NotificationDeliveryRecoveryState::SupersededUnknown;
    }
    if entry.start.attempt_number != projection.attempt_count {
        return NotificationDeliveryRecoveryState::ProjectionConflict;
    }

    match projection.status {
        "leased" => match projection.lease_until_unix_seconds {
            Some(until) if until > now_unix_seconds => {
                NotificationDeliveryRecoveryState::ActiveLease
            }
            Some(_) => NotificationDeliveryRecoveryState::ExpiredLease,
            None => NotificationDeliveryRecoveryState::ProjectionConflict,
        },
        "pending" => {
            if projection.lease_until_unix_seconds.is_some() {
                return NotificationDeliveryRecoveryState::ProjectionConflict;
            }
            if projection.next_attempt_at_unix_seconds > now_unix_seconds {
                NotificationDeliveryRecoveryState::RetryScheduled
            } else {
                NotificationDeliveryRecoveryState::RetryDue
            }
        }
        "delivered" | "dead_letter" => NotificationDeliveryRecoveryState::ProjectionConflict,
        _ => NotificationDeliveryRecoveryState::ProjectionConflict,
    }
}

/// Immutable record of a completed delivery attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationDeliveryAttempt {
    pub attempt_id: String,
    pub intent_id: ContentDigest,
    pub attempt_number: u32,
    pub started_at_unix_seconds: u64,
    pub completed_at_unix_seconds: u64,
    pub outcome: NotificationDeliveryOutcome,
    pub retry_at_unix_seconds: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        alert_observation::QualityAlertObservation,
        alerts::{QualityAlertKind, QualityAlertPolicy, QualityAlertSeverity},
        canonical::ContentDigest,
        domain::ProjectId,
    };

    fn observation() -> QualityAlertObservation {
        let fingerprint = ContentDigest::parse(format!("sha256:{}", "a".repeat(64))).unwrap();
        QualityAlertObservation {
            observation_id: "aob_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            project_id: ProjectId::parse("prj_018f1f2a-7b3c-7abc-8def-0123456789ab").unwrap(),
            alert_fingerprint: fingerprint.clone(),
            trend_digest: fingerprint,
            assessment_ids: vec!["ast_018f1f2a-7b3c-7abc-8def-0123456789ab".into()],
            alert_policy: QualityAlertPolicy::default(),
            observed_at_unix_seconds: 1,
            alert: QualityAlert {
                severity: QualityAlertSeverity::Critical,
                kind: QualityAlertKind::SustainedRegression,
            },
            incident_id: None,
        }
    }

    fn policy() -> NotificationPolicy {
        NotificationPolicy {
            enabled: true,
            minimum_severity: QualityAlertSeverity::Warning,
            destinations: vec![
                NotificationDestination {
                    id: "dst_b".into(),
                    channel: "webhook".into(),
                    endpoint_ref: "secret://notifications/b".into(),
                    enabled: true,
                },
                NotificationDestination {
                    id: "dst_a".into(),
                    channel: "email".into(),
                    endpoint_ref: "secret://notifications/a".into(),
                    enabled: true,
                },
            ],
        }
    }

    #[test]
    fn planning_is_deterministic_and_sorts_destinations() {
        let first = plan_notification_intents(&observation(), &policy()).unwrap();
        let second = plan_notification_intents(&observation(), &policy()).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].destination_id, "dst_a");
    }

    #[test]
    fn disabled_policy_and_below_threshold_suppress_intents() {
        let mut disabled = policy();
        disabled.enabled = false;
        assert!(
            plan_notification_intents(&observation(), &disabled)
                .unwrap()
                .is_empty()
        );

        let mut threshold = policy();
        threshold.minimum_severity = QualityAlertSeverity::Critical;
        let mut lower = observation();
        lower.alert.severity = QualityAlertSeverity::Warning;
        assert!(
            plan_notification_intents(&lower, &threshold)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn destination_configuration_change_keeps_logical_intent_identity() {
        let original = plan_notification_intents(&observation(), &policy()).unwrap();
        let mut changed_policy = policy();
        changed_policy.destinations[1].endpoint_ref = "secret://notifications/rotated".into();
        let changed = plan_notification_intents(&observation(), &changed_policy).unwrap();
        let original_a = original
            .iter()
            .find(|item| item.destination_id == "dst_a")
            .unwrap();
        let changed_a = changed
            .iter()
            .find(|item| item.destination_id == "dst_a")
            .unwrap();
        assert_eq!(original_a.intent_id, changed_a.intent_id);
    }

    #[test]
    fn duplicate_destination_ids_are_rejected() {
        let mut duplicate = policy();
        duplicate.destinations[1].id = duplicate.destinations[0].id.clone();
        assert!(matches!(
            plan_notification_intents(&observation(), &duplicate),
            Err(NotificationError::InvalidDestination)
        ));
    }

    #[test]
    fn channel_names_are_validated() {
        let mut invalid = policy();
        invalid.destinations[0].channel = "Webhook/V1".into();
        assert!(matches!(
            plan_notification_intents(&observation(), &invalid),
            Err(NotificationError::InvalidChannel)
        ));
    }

    fn incomplete_history_entry(attempt_number: u32) -> NotificationDeliveryHistoryEntry {
        NotificationDeliveryHistoryEntry {
            start: NotificationDeliveryStart {
                start_id: "nst_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
                intent_id: ContentDigest::parse(format!("sha256:{}", "b".repeat(64))).unwrap(),
                attempt_number,
                started_at_unix_seconds: 100,
                lease_owner: "worker-a".into(),
                lease_until_unix_seconds: 110,
            },
            completion: None,
        }
    }

    #[test]
    fn unresolved_delivery_classification_distinguishes_operational_states() {
        let entry = incomplete_history_entry(1);
        let classify = |status, attempt_count, next_attempt, lease_until, now| {
            classify_notification_delivery_history(
                &entry,
                NotificationDeliveryProjection {
                    status,
                    attempt_count,
                    next_attempt_at_unix_seconds: next_attempt,
                    lease_until_unix_seconds: lease_until,
                },
                now,
            )
        };

        assert_eq!(
            classify("leased", 1, 100, Some(110), 109),
            NotificationDeliveryRecoveryState::ActiveLease
        );
        assert_eq!(
            classify("leased", 1, 100, Some(110), 110),
            NotificationDeliveryRecoveryState::ExpiredLease
        );
        assert_eq!(
            classify("pending", 1, 120, None, 110),
            NotificationDeliveryRecoveryState::RetryScheduled
        );
        assert_eq!(
            classify("pending", 1, 110, None, 110),
            NotificationDeliveryRecoveryState::RetryDue
        );
        assert_eq!(
            classify("leased", 2, 100, Some(130), 110),
            NotificationDeliveryRecoveryState::SupersededUnknown
        );
        assert_eq!(
            classify("delivered", 1, 100, None, 110),
            NotificationDeliveryRecoveryState::ProjectionConflict
        );
    }

    fn completed_attempt(
        outcome: NotificationDeliveryOutcome,
        retry_at: Option<u64>,
    ) -> NotificationDeliveryAttempt {
        NotificationDeliveryAttempt {
            attempt_id: "nda_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            intent_id: ContentDigest::parse(format!("sha256:{}", "b".repeat(64))).unwrap(),
            attempt_number: 1,
            started_at_unix_seconds: 100,
            completed_at_unix_seconds: 105,
            outcome,
            retry_at_unix_seconds: retry_at,
        }
    }

    #[test]
    fn terminal_projection_matching_checks_outcome_and_timestamps() {
        let delivered = completed_attempt(
            NotificationDeliveryOutcome::Delivered {
                provider_receipt: None,
            },
            None,
        );
        assert!(notification_terminal_projection_matches(
            "delivered",
            Some(105),
            110,
            &delivered,
            false
        ));
        assert!(!notification_terminal_projection_matches(
            "delivered",
            Some(106),
            110,
            &delivered,
            false
        ));

        let retryable = completed_attempt(
            NotificationDeliveryOutcome::RetryableFailure {
                message: "busy".into(),
            },
            Some(120),
        );
        assert!(notification_terminal_projection_matches(
            "pending", None, 120, &retryable, false
        ));
        assert!(!notification_terminal_projection_matches(
            "pending", None, 121, &retryable, false
        ));

        let permanent = completed_attempt(
            NotificationDeliveryOutcome::PermanentFailure {
                message: "rejected".into(),
            },
            None,
        );
        assert!(notification_terminal_projection_matches(
            "dead_letter",
            None,
            110,
            &permanent,
            false
        ));
        let invalid_dead_letter = completed_attempt(
            NotificationDeliveryOutcome::PermanentFailure {
                message: "rejected".into(),
            },
            Some(120),
        );
        assert!(!notification_terminal_projection_matches(
            "dead_letter",
            None,
            110,
            &invalid_dead_letter,
            false,
        ));
        assert!(notification_terminal_projection_matches(
            "pending", None, 110, &permanent, true
        ));
        assert!(!notification_terminal_projection_matches(
            "pending", None, 110, &permanent, false
        ));
        assert!(!notification_terminal_projection_matches(
            "delivered",
            Some(105),
            110,
            &permanent,
            false
        ));
    }

    fn incomplete_history(lease_until: u64) -> NotificationDeliveryHistoryEntry {
        NotificationDeliveryHistoryEntry {
            start: NotificationDeliveryStart {
                start_id: "nst_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
                intent_id: ContentDigest::parse(format!("sha256:{}", "b".repeat(64))).unwrap(),
                attempt_number: 1,
                started_at_unix_seconds: 100,
                lease_owner: "worker".into(),
                lease_until_unix_seconds: lease_until,
            },
            completion: None,
        }
    }

    fn requeue(prior_attempt_count: u32, recorded_at: u64) -> NotificationRequeueEvent {
        NotificationRequeueEvent {
            event_id: "nre_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            intent_id: ContentDigest::parse(format!("sha256:{}", "b".repeat(64))).unwrap(),
            prior_attempt_count,
            actor: "operator".into(),
            reason: "reviewed".into(),
            recorded_at_unix_seconds: recorded_at,
        }
    }

    #[test]
    fn outbox_projection_audit_checks_status_history_and_requeue_boundaries() {
        let empty: [NotificationDeliveryHistoryEntry; 0] = [];
        let no_requeues: [NotificationRequeueEvent; 0] = [];
        assert!(!notification_outbox_projection_has_conflicts(
            "pending",
            0,
            100,
            None,
            None,
            &empty,
            &no_requeues
        ));
        assert!(notification_outbox_projection_has_conflicts(
            "mystery",
            0,
            100,
            None,
            None,
            &empty,
            &no_requeues
        ));
        assert!(notification_outbox_projection_has_conflicts(
            "pending",
            1,
            100,
            None,
            None,
            &empty,
            &no_requeues
        ));

        let leased = [incomplete_history(150)];
        assert!(!notification_outbox_projection_has_conflicts(
            "leased",
            1,
            100,
            None,
            Some(150),
            &leased,
            &no_requeues
        ));
        assert!(notification_outbox_projection_has_conflicts(
            "leased",
            1,
            100,
            None,
            Some(151),
            &leased,
            &no_requeues
        ));
        assert!(notification_outbox_projection_has_conflicts(
            "delivered",
            1,
            100,
            Some(150),
            None,
            &leased,
            &no_requeues
        ));

        let delivered = [NotificationDeliveryHistoryEntry {
            start: incomplete_history(150).start,
            completion: Some(completed_attempt(
                NotificationDeliveryOutcome::Delivered {
                    provider_receipt: None,
                },
                None,
            )),
        }];
        assert!(!notification_outbox_projection_has_conflicts(
            "delivered",
            1,
            100,
            Some(105),
            None,
            &delivered,
            &no_requeues
        ));
        assert!(notification_outbox_projection_has_conflicts(
            "delivered",
            1,
            100,
            Some(106),
            None,
            &delivered,
            &no_requeues
        ));

        let permanent = [NotificationDeliveryHistoryEntry {
            start: incomplete_history(150).start,
            completion: Some(completed_attempt(
                NotificationDeliveryOutcome::PermanentFailure {
                    message: "rejected".into(),
                },
                None,
            )),
        }];
        assert!(notification_outbox_projection_has_conflicts(
            "pending",
            1,
            110,
            None,
            None,
            &permanent,
            &no_requeues
        ));
        let matching_requeues = [requeue(1, 110)];
        assert!(!notification_outbox_projection_has_conflicts(
            "pending",
            1,
            110,
            None,
            None,
            &permanent,
            &matching_requeues
        ));
        let mismatched_requeues = [requeue(1, 111)];
        assert!(notification_outbox_projection_has_conflicts(
            "pending",
            1,
            110,
            None,
            None,
            &permanent,
            &mismatched_requeues
        ));
    }

    #[test]
    fn attention_requires_age_threshold_and_reviewable_state() {
        let threshold = 300;
        assert!(!notification_delivery_requires_attention(
            NotificationDeliveryRecoveryState::ExpiredLease,
            299,
            threshold
        ));
        assert!(notification_delivery_requires_attention(
            NotificationDeliveryRecoveryState::ExpiredLease,
            300,
            threshold
        ));
        assert!(notification_delivery_requires_attention(
            NotificationDeliveryRecoveryState::SupersededUnknown,
            900,
            threshold
        ));
        assert!(notification_delivery_requires_attention(
            NotificationDeliveryRecoveryState::ProjectionConflict,
            900,
            threshold
        ));
        assert!(!notification_delivery_requires_attention(
            NotificationDeliveryRecoveryState::ActiveLease,
            900,
            threshold
        ));
        assert!(!notification_delivery_requires_attention(
            NotificationDeliveryRecoveryState::RetryScheduled,
            900,
            threshold
        ));
    }

    #[test]
    fn recovery_triage_keeps_review_annotations_advisory() {
        let conflict = notification_recovery_triage(
            NotificationDeliveryRecoveryState::ProjectionConflict,
            10,
            300,
            Some(NotificationReviewDecision::Resolved),
        );
        assert_eq!(conflict.priority, NotificationRecoveryPriority::Critical);
        assert!(!conflict.requires_attention);
        assert!(conflict.resolved_review_on_incomplete_delivery);

        let approved = notification_recovery_triage(
            NotificationDeliveryRecoveryState::RetryDue,
            300,
            300,
            Some(NotificationReviewDecision::RetryApproved),
        );
        assert_eq!(
            approved.priority,
            NotificationRecoveryPriority::ActionRequired
        );
        assert!(approved.requires_attention);
        assert_eq!(
            approved.review_decision,
            Some(NotificationReviewDecision::RetryApproved)
        );

        let deferred = notification_recovery_triage(
            NotificationDeliveryRecoveryState::ExpiredLease,
            10,
            300,
            Some(NotificationReviewDecision::Deferred),
        );
        assert_eq!(deferred.priority, NotificationRecoveryPriority::Waiting);
        assert!(!deferred.requires_attention);
    }

    #[test]
    fn completed_history_is_not_reclassified_from_current_projection() {
        let mut entry = incomplete_history_entry(1);
        entry.completion = Some(NotificationDeliveryAttempt {
            attempt_id: "nda_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            intent_id: entry.start.intent_id.clone(),
            attempt_number: 1,
            started_at_unix_seconds: 100,
            completed_at_unix_seconds: 105,
            outcome: NotificationDeliveryOutcome::RetryableFailure {
                message: "provider_busy".into(),
            },
            retry_at_unix_seconds: Some(110),
        });
        assert_eq!(
            classify_notification_delivery_history(
                &entry,
                NotificationDeliveryProjection {
                    status: "delivered",
                    attempt_count: 2,
                    next_attempt_at_unix_seconds: 110,
                    lease_until_unix_seconds: None,
                },
                120,
            ),
            NotificationDeliveryRecoveryState::Completed
        );
    }
}
