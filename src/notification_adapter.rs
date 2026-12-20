//! Provider-neutral notification delivery adapter protocol contracts.
//!
//! This module validates adapter messages. It does not launch adapter processes,
//! resolve credentials, or perform network I/O. Secret resolution and process
//! isolation belong to a future explicitly configured host runner.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    canonical::ContentDigest,
    notification::{NotificationDeliveryOutcome, NotificationIntent},
};

pub const NOTIFICATION_ADAPTER_PROTOCOL: &str = "aseqs.notification";
pub const NOTIFICATION_ADAPTER_PROTOCOL_VERSION: u32 = 1;
pub const MAX_NOTIFICATION_RETRY_HINT_SECONDS: u64 = 86_400;
pub const MAX_PROVIDER_RECEIPT_BYTES: usize = 256;

/// Runtime-only request. credentials contains resolved secret material and
/// must never be persisted, logged, included in diagnostics, or added to argv
/// or environment variables. Serialize it only to the adapter's private stdin.
#[derive(Serialize)]
pub struct NotificationAdapterRequest {
    pub protocol: String,
    pub protocol_version: u32,
    pub message_type: String,
    pub correlation_id: String,
    pub adapter_id: String,
    pub intent_id: ContentDigest,
    pub idempotency_key: String,
    pub attempt_number: u32,
    pub channel: String,
    pub destination_id: String,
    pub endpoint_ref: String,
    pub envelope_digest: ContentDigest,
    pub envelope: crate::notification::NotificationEnvelope,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub credentials: BTreeMap<String, String>,
}

impl NotificationAdapterRequest {
    pub fn new(
        correlation_id: String,
        adapter_id: String,
        claim: &crate::notification::NotificationDeliveryClaim,
        credentials: BTreeMap<String, String>,
    ) -> Self {
        let intent = &claim.intent;
        Self {
            protocol: NOTIFICATION_ADAPTER_PROTOCOL.to_owned(),
            protocol_version: NOTIFICATION_ADAPTER_PROTOCOL_VERSION,
            message_type: "deliver".to_owned(),
            correlation_id,
            adapter_id,
            intent_id: intent.intent_id.clone(),
            idempotency_key: intent.intent_id.to_string(),
            attempt_number: claim.attempt_number,
            channel: intent.channel.clone(),
            destination_id: intent.destination_id.clone(),
            endpoint_ref: intent.endpoint_ref.clone(),
            envelope_digest: intent.envelope_digest.clone(),
            envelope: intent.envelope.clone(),
            credentials,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationAdapterResponse {
    pub protocol: String,
    pub protocol_version: u32,
    pub message_type: String,
    pub correlation_id: String,
    pub adapter_id: String,
    pub adapter_version: String,
    pub intent_id: ContentDigest,
    pub idempotency_key: String,
    pub channel: String,
    #[serde(flatten)]
    pub result: NotificationAdapterResult,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum NotificationAdapterResult {
    Delivered {
        provider_receipt: Option<String>,
    },
    RetryableFailure {
        code: String,
        retry_after_seconds: u64,
    },
    PermanentFailure {
        code: String,
    },
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum NotificationAdapterError {
    #[error("notification adapter response protocol is unsupported")]
    ProtocolMismatch,
    #[error("notification adapter response does not match its request")]
    CorrelationMismatch,
    #[error("notification adapter identity does not match configured adapter")]
    AdapterIdentityMismatch,
    #[error("notification adapter returned an invalid result")]
    InvalidResult,
}

pub fn validate_notification_adapter_response(
    response: &NotificationAdapterResponse,
    expected_adapter_id: &str,
    expected_adapter_version: &str,
    correlation_id: &str,
    intent: &NotificationIntent,
) -> Result<(), NotificationAdapterError> {
    if response.protocol != NOTIFICATION_ADAPTER_PROTOCOL
        || response.protocol_version != NOTIFICATION_ADAPTER_PROTOCOL_VERSION
        || response.message_type != "result"
    {
        return Err(NotificationAdapterError::ProtocolMismatch);
    }
    if response.correlation_id != correlation_id
        || response.intent_id != intent.intent_id
        || response.idempotency_key != intent.intent_id.to_string()
        || response.channel != intent.channel
    {
        return Err(NotificationAdapterError::CorrelationMismatch);
    }
    if response.adapter_id != expected_adapter_id
        || response.adapter_version != expected_adapter_version
        || expected_adapter_id.trim().is_empty()
        || expected_adapter_version.trim().is_empty()
    {
        return Err(NotificationAdapterError::AdapterIdentityMismatch);
    }
    match &response.result {
        NotificationAdapterResult::Delivered { provider_receipt } => {
            if provider_receipt.as_ref().is_some_and(|receipt| {
                receipt.is_empty()
                    || receipt.len() > MAX_PROVIDER_RECEIPT_BYTES
                    || !receipt.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-')
                    })
            }) {
                return Err(NotificationAdapterError::InvalidResult);
            }
        }
        NotificationAdapterResult::RetryableFailure {
            code,
            retry_after_seconds,
        } => {
            if !valid_error_code(code)
                || !(1..=MAX_NOTIFICATION_RETRY_HINT_SECONDS).contains(retry_after_seconds)
            {
                return Err(NotificationAdapterError::InvalidResult);
            }
        }
        NotificationAdapterResult::PermanentFailure { code } => {
            if !valid_error_code(code) {
                return Err(NotificationAdapterError::InvalidResult);
            }
        }
    }
    Ok(())
}

pub fn notification_adapter_outcome(
    response: &NotificationAdapterResponse,
    expected_adapter_id: &str,
    expected_adapter_version: &str,
    correlation_id: &str,
    intent: &NotificationIntent,
) -> Result<(NotificationDeliveryOutcome, Option<u64>), NotificationAdapterError> {
    validate_notification_adapter_response(
        response,
        expected_adapter_id,
        expected_adapter_version,
        correlation_id,
        intent,
    )?;
    let outcome = match &response.result {
        NotificationAdapterResult::Delivered { provider_receipt } => (
            NotificationDeliveryOutcome::Delivered {
                provider_receipt: provider_receipt.clone(),
            },
            None,
        ),
        NotificationAdapterResult::RetryableFailure {
            code,
            retry_after_seconds,
        } => (
            NotificationDeliveryOutcome::RetryableFailure {
                message: format!("adapter_retryable:{}", code),
            },
            Some(*retry_after_seconds),
        ),
        NotificationAdapterResult::PermanentFailure { code } => (
            NotificationDeliveryOutcome::PermanentFailure {
                message: format!("adapter_permanent:{}", code),
            },
            None,
        ),
    };
    Ok(outcome)
}

fn valid_error_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 64
        && code.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        alerts::{QualityAlert, QualityAlertKind, QualityAlertSeverity},
        canonical::ContentDigest,
        notification::{NotificationEnvelope, NotificationIntent},
    };

    fn digest() -> ContentDigest {
        ContentDigest::parse(format!("sha256:{}", "a".repeat(64))).unwrap()
    }

    fn intent() -> NotificationIntent {
        let digest = digest();
        NotificationIntent {
            intent_id: digest.clone(),
            observation_id: "aob_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            destination_id: "dst_ops".into(),
            channel: "webhook".into(),
            endpoint_ref: "secret://notifications/ops".into(),
            alert_fingerprint: digest.clone(),
            envelope: NotificationEnvelope {
                schema_version: 1,
                observation_id: "aob_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
                alert_fingerprint: digest.clone(),
                alert: QualityAlert {
                    severity: QualityAlertSeverity::Critical,
                    kind: QualityAlertKind::SustainedRegression,
                },
            },
            envelope_digest: digest,
        }
    }

    fn response(result: NotificationAdapterResult) -> NotificationAdapterResponse {
        NotificationAdapterResponse {
            protocol: NOTIFICATION_ADAPTER_PROTOCOL.into(),
            protocol_version: NOTIFICATION_ADAPTER_PROTOCOL_VERSION,
            message_type: "result".into(),
            correlation_id: "corr_01".into(),
            adapter_id: "example.webhook".into(),
            adapter_version: "1.2.3".into(),
            intent_id: intent().intent_id,
            idempotency_key: intent().intent_id.to_string(),
            channel: "webhook".into(),
            result,
        }
    }

    #[test]
    fn accepts_matching_delivery_response() {
        let result = response(NotificationAdapterResult::Delivered {
            provider_receipt: Some("receipt_123".into()),
        });
        assert!(
            validate_notification_adapter_response(
                &result,
                "example.webhook",
                "1.2.3",
                "corr_01",
                &intent()
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_response_for_different_intent() {
        let mut result = response(NotificationAdapterResult::Delivered {
            provider_receipt: None,
        });
        result.idempotency_key = "other".into();
        assert_eq!(
            validate_notification_adapter_response(
                &result,
                "example.webhook",
                "1.2.3",
                "corr_01",
                &intent()
            ),
            Err(NotificationAdapterError::CorrelationMismatch)
        );
    }

    #[test]
    fn rejects_unbounded_retry_hint_and_free_form_error_text() {
        let retry = response(NotificationAdapterResult::RetryableFailure {
            code: "temporary".into(),
            retry_after_seconds: MAX_NOTIFICATION_RETRY_HINT_SECONDS + 1,
        });
        assert_eq!(
            validate_notification_adapter_response(
                &retry,
                "example.webhook",
                "1.2.3",
                "corr_01",
                &intent()
            ),
            Err(NotificationAdapterError::InvalidResult)
        );
        let permanent = response(NotificationAdapterResult::PermanentFailure {
            code: "provider rejected secret-value".into(),
        });
        assert_eq!(
            validate_notification_adapter_response(
                &permanent,
                "example.webhook",
                "1.2.3",
                "corr_01",
                &intent()
            ),
            Err(NotificationAdapterError::InvalidResult)
        );
    }

    #[test]
    fn response_json_round_trips_with_flattened_result() {
        let response = response(NotificationAdapterResult::RetryableFailure {
            code: "rate_limited".into(),
            retry_after_seconds: 45,
        });
        let encoded = serde_json::to_vec(&response).unwrap();
        let decoded: NotificationAdapterResponse = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, response);
    }

    #[test]
    fn maps_only_machine_codes_into_durable_failure_text() {
        let retry = response(NotificationAdapterResult::RetryableFailure {
            code: "rate_limited".into(),
            retry_after_seconds: 30,
        });
        let (outcome, delay) = notification_adapter_outcome(
            &retry,
            "example.webhook",
            "1.2.3",
            "corr_01",
            &intent(),
        )
        .unwrap();
        assert_eq!(delay, Some(30));
        assert_eq!(
            outcome,
            NotificationDeliveryOutcome::RetryableFailure {
                message: "adapter_retryable:rate_limited".into()
            }
        );
    }
}
