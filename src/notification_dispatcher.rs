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

        let outcome = failure_outcome(&NotificationAdapterHostError::CredentialBackendUnavailable);
        assert_eq!(
            outcome,
            NotificationDeliveryOutcome::RetryableFailure {
                message: "dispatch_credential_backend_unavailable".into()
            }
        );
        let outcome = failure_outcome(&NotificationAdapterHostError::CredentialBackendTimedOut);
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

    #[cfg(unix)]
    mod credential_dispatch_integration {
        use super::*;
        use crate::{
            alert_observation::QualityAlertObservation,
            alerts::{QualityAlert, QualityAlertKind, QualityAlertPolicy, QualityAlertSeverity},
            canonical::canonical_digest,
            domain::ProjectId,
            notification::{
                NotificationDeliveryOutcome, NotificationDestination, NotificationPolicy,
                plan_notification_intents,
            },
            notification_adapter_host::{
                NotificationCredentialError, NotificationCredentialRequest,
            },
            storage::SqliteStore,
        };
        use std::{
            path::PathBuf,
            sync::atomic::{AtomicUsize, Ordering},
        };

        const TEST_SECRET: &str = "credential-test-secret-must-not-persist";

        struct TestResolver {
            calls: AtomicUsize,
            result: Result<BTreeMap<String, String>, NotificationCredentialError>,
        }

        impl NotificationCredentialResolver for TestResolver {
            fn resolve(
                &self,
                request: &NotificationCredentialRequest,
            ) -> Result<BTreeMap<String, String>, NotificationCredentialError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                assert_eq!(request.endpoint_ref, "provider-account");
                assert_eq!(request.channel, "webhook");
                assert_eq!(request.destination_id, "team-a");
                assert_eq!(request.adapter_id, "example.webhook");
                self.result.clone()
            }
        }

        fn enqueue_test_intent(
            store: &mut SqliteStore,
        ) -> (ProjectId, crate::notification::NotificationIntent) {
            let project = ProjectId::parse(format!("prj_{}", uuid::Uuid::now_v7())).unwrap();
            store.create_project(&project).unwrap();
            let alert = QualityAlert {
                severity: QualityAlertSeverity::Critical,
                kind: QualityAlertKind::SustainedRegression,
            };
            let alert_policy = QualityAlertPolicy::default();
            let assessment_ids: Vec<String> = Vec::new();
            let observation = QualityAlertObservation {
                observation_id: format!("aob_{}", uuid::Uuid::now_v7()),
                project_id: project.clone(),
                alert_fingerprint: crate::incident::alert_fingerprint(&alert).unwrap(),
                trend_digest: canonical_digest(&serde_json::json!({
                    "assessment_ids": assessment_ids,
                    "alert_policy": alert_policy
                }))
                .unwrap(),
                assessment_ids,
                alert_policy,
                observed_at_unix_seconds: 100,
                alert,
                incident_id: None,
            };
            store.record_alert_observation(&observation).unwrap();

            let policy = NotificationPolicy {
                enabled: true,
                minimum_severity: QualityAlertSeverity::Critical,
                destinations: vec![NotificationDestination {
                    id: "team-a".into(),
                    channel: "webhook".into(),
                    endpoint_ref: "provider-account".into(),
                    enabled: true,
                }],
            };
            let intents = plan_notification_intents(&observation, &policy).unwrap();
            assert_eq!(
                store.enqueue_notification_intents(&intents, 100).unwrap(),
                1
            );
            (project, intents.into_iter().next().unwrap())
        }

        fn adapter_spec(
            directory: &std::path::Path,
            script: String,
        ) -> NotificationAdapterProcessSpec {
            NotificationAdapterProcessSpec {
                adapter_id: "example.webhook".into(),
                adapter_version: "1.0.0".into(),
                executable: PathBuf::from("/bin/sh"),
                arguments: vec!["-c".into(), script],
                environment: BTreeMap::new(),
                working_directory: directory.to_path_buf(),
                timeout_ms: 2_000,
                max_stdout_bytes: 4096,
                max_stderr_bytes: 4096,
            }
        }

        #[test]
        fn dispatch_passes_credentials_to_adapter_but_never_persists_them() {
            let directory = tempfile::tempdir().unwrap();
            let capture_path = directory.path().join("adapter-input.json");
            let script = format!("cat > '{}' ; exit 7", capture_path.display());
            let spec = adapter_spec(directory.path(), script);
            let mut store = SqliteStore::open_in_memory().unwrap();
            let (project, intent) = enqueue_test_intent(&mut store);
            let resolver = TestResolver {
                calls: AtomicUsize::new(0),
                result: Ok(BTreeMap::from([("token".into(), TEST_SECRET.into())])),
            };
            let adapters = BTreeMap::from([("webhook".into(), spec)]);

            let result = dispatch_one_notification(
                &mut store,
                "integration-worker",
                100,
                &NotificationDispatchPolicy::default(),
                &adapters,
                &resolver,
            )
            .unwrap();

            assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
            let adapter_input = std::fs::read_to_string(capture_path).unwrap();
            assert!(adapter_input.contains(TEST_SECRET));
            let attempt = match result {
                NotificationDispatchResult::Completed { attempt, .. } => attempt,
                NotificationDispatchResult::Empty => panic!("expected one claimed notification"),
            };
            assert_eq!(
                attempt.outcome,
                NotificationDeliveryOutcome::RetryableFailure {
                    message: "dispatch_process_failure".into()
                }
            );

            let outbox = store.list_notification_outbox(&project, 10).unwrap();
            let attempts = store
                .list_notification_delivery_attempts(&intent.intent_id)
                .unwrap();
            let persisted = serde_json::to_string(&(&outbox, &attempts)).unwrap();
            assert!(!persisted.contains(TEST_SECRET));
            assert_eq!(outbox[0].status, "pending");
            assert_eq!(outbox[0].attempt_count, 1);
            assert_eq!(attempts.len(), 1);
            assert_eq!(attempts[0].outcome, attempt.outcome);
        }

        #[test]
        fn credential_access_denial_dead_letters_without_starting_adapter() {
            let directory = tempfile::tempdir().unwrap();
            let marker_path = directory.path().join("adapter-started");
            let script = format!("touch '{}'; exit 0", marker_path.display());
            let spec = adapter_spec(directory.path(), script);
            let mut store = SqliteStore::open_in_memory().unwrap();
            let (project, intent) = enqueue_test_intent(&mut store);
            let resolver = TestResolver {
                calls: AtomicUsize::new(0),
                result: Err(NotificationCredentialError::AccessDenied),
            };
            let adapters = BTreeMap::from([("webhook".into(), spec)]);

            let result = dispatch_one_notification(
                &mut store,
                "integration-worker",
                100,
                &NotificationDispatchPolicy::default(),
                &adapters,
                &resolver,
            )
            .unwrap();

            assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
            assert!(!marker_path.exists());
            let attempt = match result {
                NotificationDispatchResult::Completed { attempt, .. } => attempt,
                NotificationDispatchResult::Empty => panic!("expected one claimed notification"),
            };
            assert_eq!(
                attempt.outcome,
                NotificationDeliveryOutcome::PermanentFailure {
                    message: "dispatch_configuration".into()
                }
            );
            let outbox = store.list_notification_outbox(&project, 10).unwrap();
            let attempts = store
                .list_notification_delivery_attempts(&intent.intent_id)
                .unwrap();
            let persisted = serde_json::to_string(&(&outbox, &attempts)).unwrap();
            assert!(!persisted.contains(TEST_SECRET));
            assert_eq!(outbox[0].status, "dead_letter");
            assert_eq!(outbox[0].attempt_count, 1);
        }

        #[test]
        fn credential_backend_failure_is_recorded_without_starting_adapter() {
            let directory = tempfile::tempdir().unwrap();
            let marker_path = directory.path().join("adapter-started");
            let script = format!("touch '{}'; exit 0", marker_path.display());
            let spec = adapter_spec(directory.path(), script);
            let mut store = SqliteStore::open_in_memory().unwrap();
            let (project, intent) = enqueue_test_intent(&mut store);
            let resolver = TestResolver {
                calls: AtomicUsize::new(0),
                result: Err(NotificationCredentialError::BackendUnavailable),
            };
            let adapters = BTreeMap::from([("webhook".into(), spec)]);

            let result = dispatch_one_notification(
                &mut store,
                "integration-worker",
                100,
                &NotificationDispatchPolicy::default(),
                &adapters,
                &resolver,
            )
            .unwrap();

            assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
            assert!(!marker_path.exists());
            let attempt = match result {
                NotificationDispatchResult::Completed { attempt, .. } => attempt,
                NotificationDispatchResult::Empty => panic!("expected one claimed notification"),
            };
            assert_eq!(
                attempt.outcome,
                NotificationDeliveryOutcome::RetryableFailure {
                    message: "dispatch_credential_backend_unavailable".into()
                }
            );
            let outbox = store.list_notification_outbox(&project, 10).unwrap();
            let attempts = store
                .list_notification_delivery_attempts(&intent.intent_id)
                .unwrap();
            let persisted = serde_json::to_string(&(&outbox, &attempts)).unwrap();
            assert!(!persisted.contains(TEST_SECRET));
            assert_eq!(outbox[0].status, "pending");
            assert_eq!(outbox[0].attempt_count, 1);
        }
        fn python_adapter_spec(
            directory: &std::path::Path,
            result_fields: &str,
            timeout_ms: u64,
        ) -> NotificationAdapterProcessSpec {
            let script = format!(
                "import json,sys; r=json.loads(sys.stdin.readline()); print(json.dumps({{'protocol':'aseqs.notification','protocol_version':1,'message_type':'result','correlation_id':r['correlation_id'],'adapter_id':r['adapter_id'],'adapter_version':'1.0.0','intent_id':r['intent_id'],'idempotency_key':r['idempotency_key'],'channel':r['channel'],{result_fields}}}))"
            );
            NotificationAdapterProcessSpec {
                adapter_id: "example.webhook".into(),
                adapter_version: "1.0.0".into(),
                executable: PathBuf::from("/usr/bin/python3"),
                arguments: vec!["-c".into(), script],
                environment: BTreeMap::new(),
                working_directory: directory.to_path_buf(),
                timeout_ms,
                max_stdout_bytes: 4096,
                max_stderr_bytes: 4096,
            }
        }

        #[test]
        fn successful_delivery_is_terminal_and_not_dispatched_twice() {
            let directory = tempfile::tempdir().unwrap();
            let spec = python_adapter_spec(
                directory.path(),
                "'outcome':'delivered','provider_receipt':'receipt_test'",
                2_000,
            );
            let mut store = SqliteStore::open_in_memory().unwrap();
            let (project, intent) = enqueue_test_intent(&mut store);
            let resolver = TestResolver {
                calls: AtomicUsize::new(0),
                result: Ok(BTreeMap::from([("token".into(), TEST_SECRET.into())])),
            };
            let adapters = BTreeMap::from([("webhook".into(), spec)]);
            let policy = NotificationDispatchPolicy::default();

            let first = dispatch_one_notification(
                &mut store,
                "integration-worker",
                100,
                &policy,
                &adapters,
                &resolver,
            )
            .unwrap();
            let attempt = match first {
                NotificationDispatchResult::Completed { attempt, .. } => attempt,
                NotificationDispatchResult::Empty => panic!("expected successful delivery"),
            };
            assert_eq!(
                attempt.outcome,
                NotificationDeliveryOutcome::Delivered {
                    provider_receipt: Some("receipt_test".into())
                }
            );

            let second = dispatch_one_notification(
                &mut store,
                "integration-worker",
                101,
                &policy,
                &adapters,
                &resolver,
            )
            .unwrap();
            assert_eq!(second, NotificationDispatchResult::Empty);
            assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);

            let outbox = store.list_notification_outbox(&project, 10).unwrap();
            let attempts = store
                .list_notification_delivery_attempts(&intent.intent_id)
                .unwrap();
            assert_eq!(outbox[0].status, "delivered");
            assert_eq!(outbox[0].attempt_count, 1);
            assert_eq!(attempts.len(), 1);
            let persisted = serde_json::to_string(&(&outbox, &attempts)).unwrap();
            assert!(!persisted.contains(TEST_SECRET));
        }

        #[test]
        fn retryable_adapter_result_waits_until_retry_time() {
            let directory = tempfile::tempdir().unwrap();
            let spec = python_adapter_spec(
                directory.path(),
                "'outcome':'retryable_failure','code':'provider_busy','retry_after_seconds':5",
                2_000,
            );
            let mut store = SqliteStore::open_in_memory().unwrap();
            let (project, intent) = enqueue_test_intent(&mut store);
            let resolver = TestResolver {
                calls: AtomicUsize::new(0),
                result: Ok(BTreeMap::new()),
            };
            let adapters = BTreeMap::from([("webhook".into(), spec)]);
            let policy = NotificationDispatchPolicy::default();

            let first = dispatch_one_notification(
                &mut store,
                "integration-worker",
                100,
                &policy,
                &adapters,
                &resolver,
            )
            .unwrap();
            let attempt = match first {
                NotificationDispatchResult::Completed { attempt, .. } => attempt,
                NotificationDispatchResult::Empty => panic!("expected retryable attempt"),
            };
            assert_eq!(
                attempt.outcome,
                NotificationDeliveryOutcome::RetryableFailure {
                    message: "adapter_retryable:provider_busy".into()
                }
            );
            assert_eq!(attempt.retry_at_unix_seconds, Some(105));

            assert_eq!(
                dispatch_one_notification(
                    &mut store,
                    "integration-worker",
                    104,
                    &policy,
                    &adapters,
                    &resolver,
                )
                .unwrap(),
                NotificationDispatchResult::Empty
            );
            let second = dispatch_one_notification(
                &mut store,
                "integration-worker",
                105,
                &policy,
                &adapters,
                &resolver,
            )
            .unwrap();
            let second_attempt = match second {
                NotificationDispatchResult::Completed { attempt, .. } => attempt,
                NotificationDispatchResult::Empty => {
                    panic!("expected item to be due at retry time")
                }
            };
            assert_eq!(second_attempt.attempt_number, 2);
            assert_eq!(resolver.calls.load(Ordering::SeqCst), 2);

            let outbox = store.list_notification_outbox(&project, 10).unwrap();
            let attempts = store
                .list_notification_delivery_attempts(&intent.intent_id)
                .unwrap();
            assert_eq!(outbox[0].status, "pending");
            assert_eq!(outbox[0].attempt_count, 2);
            assert_eq!(attempts.len(), 2);
            assert_eq!(attempts[0].retry_at_unix_seconds, Some(105));
        }

        #[test]
        fn timed_out_adapter_is_retryable_and_does_not_persist_credentials() {
            let directory = tempfile::tempdir().unwrap();
            let spec = adapter_spec(directory.path(), "sleep 2".into());
            let mut spec = spec;
            spec.timeout_ms = 25;
            let mut store = SqliteStore::open_in_memory().unwrap();
            let (project, intent) = enqueue_test_intent(&mut store);
            let resolver = TestResolver {
                calls: AtomicUsize::new(0),
                result: Ok(BTreeMap::from([("token".into(), TEST_SECRET.into())])),
            };
            let adapters = BTreeMap::from([("webhook".into(), spec)]);

            let result = dispatch_one_notification(
                &mut store,
                "integration-worker",
                100,
                &NotificationDispatchPolicy::default(),
                &adapters,
                &resolver,
            )
            .unwrap();
            let attempt = match result {
                NotificationDispatchResult::Completed { attempt, .. } => attempt,
                NotificationDispatchResult::Empty => panic!("expected timed-out attempt"),
            };
            assert_eq!(
                attempt.outcome,
                NotificationDeliveryOutcome::RetryableFailure {
                    message: "dispatch_process_failure".into()
                }
            );
            assert_eq!(attempt.retry_at_unix_seconds, Some(101));

            let outbox = store.list_notification_outbox(&project, 10).unwrap();
            let attempts = store
                .list_notification_delivery_attempts(&intent.intent_id)
                .unwrap();
            let persisted = serde_json::to_string(&(&outbox, &attempts)).unwrap();
            assert!(!persisted.contains(TEST_SECRET));
            assert_eq!(outbox[0].status, "pending");
            assert_eq!(attempts.len(), 1);
        }

        #[test]
        fn expired_delivery_lease_can_be_reclaimed_after_worker_crash() {
            let mut store = SqliteStore::open_in_memory().unwrap();
            let (project, intent) = enqueue_test_intent(&mut store);

            let first = store
                .claim_notification_delivery("crashed-worker", 100, 10)
                .unwrap()
                .expect("first worker claims item");
            assert_eq!(first.attempt_number, 1);
            assert!(
                store
                    .claim_notification_delivery("replacement-worker", 109, 10)
                    .unwrap()
                    .is_none()
            );

            let reclaimed = store
                .claim_notification_delivery("replacement-worker", 110, 10)
                .unwrap()
                .expect("expired lease is reclaimable");
            assert_eq!(reclaimed.attempt_number, 2);
            assert_eq!(reclaimed.lease_owner, "replacement-worker");
            assert_ne!(first.lease_token, reclaimed.lease_token);

            let outbox = store.list_notification_outbox(&project, 10).unwrap();
            let history = store
                .list_notification_delivery_history(&intent.intent_id)
                .unwrap();
            assert_eq!(outbox[0].status, "leased");
            assert_eq!(outbox[0].attempt_count, 2);
            assert_eq!(history.len(), 2);
            assert!(history.iter().all(|entry| entry.completion.is_none()));
        }

        #[test]
        fn retry_after_external_acceptance_reuses_stable_idempotency_key() {
            let directory = tempfile::tempdir().unwrap();
            let calls_path = directory.path().join("adapter-calls.txt");
            let effects_path = directory.path().join("provider-effects.txt");
            let calls_literal = serde_json::to_string(calls_path.to_str().unwrap()).unwrap();
            let effects_literal = serde_json::to_string(effects_path.to_str().unwrap()).unwrap();
            let script = format!(
                r#"import json,sys,pathlib
r=json.loads(sys.stdin.readline())
calls=pathlib.Path({calls})
effects=pathlib.Path({effects})
key=r["idempotency_key"]
with calls.open("a") as f:
    f.write(key+chr(10))
seen=effects.read_text().splitlines() if effects.exists() else []
if key not in seen:
    with effects.open("a") as f:
        f.write(key+chr(10))
if r["attempt_number"] == 1:
    sys.exit(7)
print(json.dumps({{
    "protocol":"aseqs.notification",
    "protocol_version":1,
    "message_type":"result",
    "correlation_id":r["correlation_id"],
    "adapter_id":r["adapter_id"],
    "adapter_version":"1.0.0",
    "intent_id":r["intent_id"],
    "idempotency_key":key,
    "channel":r["channel"],
    "outcome":"delivered",
    "provider_receipt":"provider-accepted"
}}))
"#,
                calls = calls_literal,
                effects = effects_literal,
            );
            let spec = NotificationAdapterProcessSpec {
                adapter_id: "example.webhook".into(),
                adapter_version: "1.0.0".into(),
                executable: PathBuf::from("/usr/bin/python3"),
                arguments: vec!["-c".into(), script],
                environment: BTreeMap::new(),
                working_directory: directory.path().to_path_buf(),
                timeout_ms: 2_000,
                max_stdout_bytes: 4096,
                max_stderr_bytes: 4096,
            };
            let mut store = SqliteStore::open_in_memory().unwrap();
            let (project, intent) = enqueue_test_intent(&mut store);
            let resolver = TestResolver {
                calls: AtomicUsize::new(0),
                result: Ok(BTreeMap::new()),
            };
            let adapters = BTreeMap::from([("webhook".into(), spec)]);
            let policy = NotificationDispatchPolicy::default();

            let first = dispatch_one_notification(
                &mut store,
                "integration-worker",
                100,
                &policy,
                &adapters,
                &resolver,
            )
            .unwrap();
            let first_attempt = match first {
                NotificationDispatchResult::Completed { attempt, .. } => attempt,
                NotificationDispatchResult::Empty => panic!("expected ambiguous first attempt"),
            };
            assert_eq!(
                first_attempt.outcome,
                NotificationDeliveryOutcome::RetryableFailure {
                    message: "dispatch_process_failure".into()
                }
            );
            assert_eq!(first_attempt.retry_at_unix_seconds, Some(101));

            let second = dispatch_one_notification(
                &mut store,
                "replacement-worker",
                101,
                &policy,
                &adapters,
                &resolver,
            )
            .unwrap();
            let second_attempt = match second {
                NotificationDispatchResult::Completed { attempt, .. } => attempt,
                NotificationDispatchResult::Empty => {
                    panic!("expected retry after ambiguous result")
                }
            };
            assert_eq!(
                second_attempt.outcome,
                NotificationDeliveryOutcome::Delivered {
                    provider_receipt: Some("provider-accepted".into())
                }
            );

            let calls = std::fs::read_to_string(calls_path).unwrap();
            let call_keys: Vec<_> = calls.lines().collect();
            assert_eq!(call_keys.len(), 2);
            assert_eq!(call_keys[0], intent.intent_id.as_str());
            assert_eq!(call_keys[1], intent.intent_id.as_str());

            let effects = std::fs::read_to_string(effects_path).unwrap();
            let effect_keys: Vec<_> = effects.lines().collect();
            assert_eq!(effect_keys, vec![intent.intent_id.as_str()]);

            let outbox = store.list_notification_outbox(&project, 10).unwrap();
            let attempts = store
                .list_notification_delivery_attempts(&intent.intent_id)
                .unwrap();
            assert_eq!(outbox[0].status, "delivered");
            assert_eq!(outbox[0].attempt_count, 2);
            assert_eq!(attempts.len(), 2);
            assert_eq!(resolver.calls.load(Ordering::SeqCst), 2);
        }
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
