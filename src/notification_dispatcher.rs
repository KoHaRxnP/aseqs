//! Outbox-backed notification dispatch worker.
//!
//! Dispatch is deliberately separate from assessment and policy evaluation.
//! The caller supplies time explicitly; this module never reads the wall clock.

use std::{collections::BTreeMap, time::Instant};

use thiserror::Error;

use crate::{
    notification::{NotificationDeliveryAttempt, NotificationDeliveryOutcome},
    notification_adapter_host::{
        NotificationAdapterHostError, NotificationAdapterProcessSpec,
        NotificationCredentialResolver, run_notification_adapter,
    },
    storage::{SqliteStore, StoreError},
};

pub const MAX_NOTIFICATION_DISPATCH_ATTEMPTS: u32 = 12;
pub const MAX_NOTIFICATION_RETRY_DELAY_SECONDS: u64 = 3_600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationDispatchPolicy {
    pub lease_seconds: u64,
    pub max_attempts: u32,
}

impl Default for NotificationDispatchPolicy {
    fn default() -> Self {
        Self {
            lease_seconds: 305,
            max_attempts: MAX_NOTIFICATION_DISPATCH_ATTEMPTS,
        }
    }
}

impl NotificationDispatchPolicy {
    pub fn validate(&self) -> Result<(), NotificationDispatchError> {
        if self.lease_seconds == 0
            || self.lease_seconds > 86_400
            || self.max_attempts == 0
            || self.max_attempts > MAX_NOTIFICATION_DISPATCH_ATTEMPTS
        {
            return Err(NotificationDispatchError::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationDispatchResult {
    Empty,
    Completed {
        intent_id: String,
        attempt: NotificationDeliveryAttempt,
    },
}

#[derive(Debug, Error)]
pub enum NotificationDispatchError {
    #[error("notification dispatch policy is invalid")]
    InvalidPolicy,
    #[error(transparent)]
    Storage(#[from] StoreError),
}

/// Claim and process at most one due outbox item.
///
/// The registry is keyed by channel. Each adapter process handles exactly one
/// claim. Adapter failures are converted to bounded machine-readable outcomes;
/// raw diagnostics and credentials are never copied into the outbox.
pub fn dispatch_one_notification(
    store: &mut SqliteStore,
    worker_id: &str,
    now_unix_seconds: u64,
    policy: &NotificationDispatchPolicy,
    adapters_by_channel: &BTreeMap<String, NotificationAdapterProcessSpec>,
    resolver: &dyn NotificationCredentialResolver,
) -> Result<NotificationDispatchResult, NotificationDispatchError> {
    policy.validate()?;
    for (channel, spec) in adapters_by_channel {
        if channel.is_empty()
            || !channel
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            || spec.validate().is_err()
            || policy.lease_seconds < spec.timeout_ms.div_ceil(1_000).saturating_add(5)
        {
            return Err(NotificationDispatchError::InvalidPolicy);
        }
    }
    let Some(claim) =
        store.claim_notification_delivery(worker_id, now_unix_seconds, policy.lease_seconds)?
    else {
        return Ok(NotificationDispatchResult::Empty);
    };

    let started = Instant::now();
    let correlation_id = format!("ncr_{}", uuid::Uuid::now_v7());
    let adapter_result = adapters_by_channel
        .get(&claim.intent.channel)
        .ok_or(NotificationAdapterHostError::InvalidSpecification)
        .and_then(|spec| {
            if spec.adapter_id.trim().is_empty() {
                return Err(NotificationAdapterHostError::InvalidSpecification);
            }
            run_notification_adapter(spec, &claim, &correlation_id, resolver)
        });

    let elapsed_seconds = started.elapsed().as_secs();
    let completed_at = now_unix_seconds.saturating_add(elapsed_seconds);
    let (mut outcome, retry_hint) = match adapter_result {
        Ok(result) => (result.outcome, result.retry_after_seconds),
        Err(error) => (failure_outcome(&error), None),
    };

    if let NotificationDeliveryOutcome::RetryableFailure { .. } = &outcome {
        if claim.attempt_number >= policy.max_attempts {
            outcome = NotificationDeliveryOutcome::PermanentFailure {
                message: "dispatch_retry_limit_exceeded".to_owned(),
            };
        }
    }

    let retry_at = match &outcome {
        NotificationDeliveryOutcome::RetryableFailure { .. } => {
            let delay = retry_hint.unwrap_or_else(|| retry_delay(claim.attempt_number));
            Some(completed_at.saturating_add(delay))
        }
        _ => None,
    };

    let intent_id = claim.intent.intent_id.to_string();
    let attempt = store.complete_notification_delivery(&claim, outcome, completed_at, retry_at)?;

    Ok(NotificationDispatchResult::Completed { intent_id, attempt })
}

fn retry_delay(attempt_number: u32) -> u64 {
    let exponent = attempt_number.saturating_sub(1).min(12);
    2_u64
        .saturating_pow(exponent)
        .clamp(1, MAX_NOTIFICATION_RETRY_DELAY_SECONDS)
}

fn failure_outcome(error: &NotificationAdapterHostError) -> NotificationDeliveryOutcome {
    let (retryable, code) = match error {
        NotificationAdapterHostError::InvalidSpecification
        | NotificationAdapterHostError::InvalidExecutableOrWorkingDirectory
        | NotificationAdapterHostError::CredentialResolution => (false, "configuration"),
        NotificationAdapterHostError::Protocol(_) => (false, "protocol"),
        NotificationAdapterHostError::InvalidFraming
        | NotificationAdapterHostError::InvalidUtf8
        | NotificationAdapterHostError::InvalidJson
        | NotificationAdapterHostError::OutputLimit => (false, "invalid_response"),
        NotificationAdapterHostError::CredentialBackendUnavailable => {
            (true, "credential_backend_unavailable")
        }
        NotificationAdapterHostError::CredentialBackendTimedOut => {
            (true, "credential_backend_timeout")
        }
        NotificationAdapterHostError::ProcessSpawn
        | NotificationAdapterHostError::ProcessIo
        | NotificationAdapterHostError::TimedOut
        | NotificationAdapterHostError::NonZeroExit => (true, "process_failure"),
    };
    if retryable {
        NotificationDeliveryOutcome::RetryableFailure {
            message: format!("dispatch_{code}"),
        }
    } else {
        NotificationDeliveryOutcome::PermanentFailure {
            message: format!("dispatch_{code}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_delay_is_bounded_and_exponential() {
        assert_eq!(retry_delay(1), 1);
        assert_eq!(retry_delay(2), 2);
        assert_eq!(retry_delay(3), 4);
        assert!(retry_delay(u32::MAX) <= MAX_NOTIFICATION_RETRY_DELAY_SECONDS);
    }

    #[test]
    fn failure_mapping_never_contains_provider_text() {
        let outcome = failure_outcome(&NotificationAdapterHostError::ProcessSpawn);
        assert_eq!(
            outcome,
            NotificationDeliveryOutcome::RetryableFailure {
                message: "dispatch_process_failure".into()
            }
        );
        let outcome = failure_outcome(&NotificationAdapterHostError::InvalidJson);
        assert_eq!(
            outcome,
            NotificationDeliveryOutcome::PermanentFailure {
                message: "dispatch_invalid_response".into()
            }
        );

        let outcome =
            failure_outcome(&NotificationAdapterHostError::CredentialBackendUnavailable);
        assert_eq!(
            outcome,
            NotificationDeliveryOutcome::RetryableFailure {
                message: "dispatch_credential_backend_unavailable".into()
            }
        );
        let outcome =
            failure_outcome(&NotificationAdapterHostError::CredentialBackendTimedOut);
        assert_eq!(
            outcome,
            NotificationDeliveryOutcome::RetryableFailure {
                message: "dispatch_credential_backend_timeout".into()
            }
        );
        let outcome = failure_outcome(&NotificationAdapterHostError::CredentialResolution);
        assert_eq!(
            outcome,
            NotificationDeliveryOutcome::PermanentFailure {
                message: "dispatch_configuration".into()
            }
        );
    }

    #[test]
    fn policy_rejects_unbounded_attempts_and_leases() {
        let excessive_attempts = NotificationDispatchPolicy {
            max_attempts: MAX_NOTIFICATION_DISPATCH_ATTEMPTS + 1,
            ..NotificationDispatchPolicy::default()
        };
        assert!(matches!(
            excessive_attempts.validate(),
            Err(NotificationDispatchError::InvalidPolicy)
        ));
        let excessive_lease = NotificationDispatchPolicy {
            lease_seconds: 86_401,
            ..NotificationDispatchPolicy::default()
        };
        assert!(matches!(
            excessive_lease.validate(),
            Err(NotificationDispatchError::InvalidPolicy)
        ));
    }
}
