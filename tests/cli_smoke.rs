use std::{fs, process::Command};

use serde_json::{Value, json};

fn run_cli(directory: &std::path::Path, arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_aseqs"))
        .args(arguments)
        .current_dir(directory)
        .output()
        .expect("ASEQS CLI process should start")
}

#[test]
fn cli_initializes_revision_assesses_and_loads_report() {
    let directory = std::env::temp_dir().join(format!("aseqs-cli-{}", uuid::Uuid::now_v7()));
    fs::create_dir_all(&directory).expect("temporary project directory should be created");

    let git = |arguments: &[&str]| {
        let output = Command::new("git")
            .args(arguments)
            .current_dir(&directory)
            .output()
            .expect("Git should be available in CI");
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            arguments,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "ASEQS CLI Test"]);
    git(&["config", "user.email", "aseqs-cli-test@example.invalid"]);
    fs::write(directory.join("tracked.txt"), "initial\n").expect("tracked file should be written");
    git(&["add", "tracked.txt"]);
    git(&["commit", "-qm", "initial"]);

    let initialized = run_cli(&directory, &["init"]);
    assert!(
        initialized.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    let project: Value =
        serde_json::from_slice(&initialized.stdout).expect("init should emit project JSON");
    let project_id = project["project_id"]
        .as_str()
        .expect("project id should be emitted");

    let incidents = run_cli(&directory, &["incident", "list"]);
    assert!(
        incidents.status.success(),
        "incident list failed: {}",
        String::from_utf8_lossy(&incidents.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&incidents.stdout).unwrap(),
        json!([])
    );

    let observations = run_cli(&directory, &["incident", "observations"]);
    assert!(
        observations.status.success(),
        "incident observations failed: {}",
        String::from_utf8_lossy(&observations.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&observations.stdout).unwrap(),
        json!([])
    );
    let initial_revision = project["initial_revision_id"]
        .as_str()
        .expect("initial revision should be emitted");

    let added_revision = run_cli(&directory, &["revision", "add"]);
    assert!(
        added_revision.status.success(),
        "revision add failed: {}",
        String::from_utf8_lossy(&added_revision.stderr)
    );
    let revision: Value = serde_json::from_slice(&added_revision.stdout)
        .expect("revision add should emit revision JSON");
    let opaque_revision_id = revision.as_str().expect("revision id should be a string");
    assert_ne!(opaque_revision_id, initial_revision);

    let policy_id = format!("pol_{}", uuid::Uuid::now_v7());
    let gate_id = format!("gat_{}", uuid::Uuid::now_v7());
    let obligation_id = format!("req_{}", uuid::Uuid::now_v7());
    let activity_id = format!("act_{}", uuid::Uuid::now_v7());
    let policy_path = directory.join("policy.json");
    let evidence_path = directory.join("evidence.json");
    fs::write(
        &policy_path,
        serde_json::to_vec(&json!({
            "id": policy_id,
            "gates": [{
                "id": gate_id,
                "obligations": [{
                    "id": obligation_id,
                    "allowed_activity_ids": [activity_id],
                    "minimum_independence": "self_check",
                    "require_current_revision": true
                }]
            }]
        }))
        .expect("policy should serialize"),
    )
    .expect("policy file should be written");
    fs::write(&evidence_path, b"[]").expect("empty evidence list should be written");

    let unbound_assessment = run_cli(
        &directory,
        &[
            "assess",
            "--revision",
            opaque_revision_id,
            "--policy",
            policy_path.to_str().expect("policy path should be UTF-8"),
            "--evidence",
            evidence_path
                .to_str()
                .expect("evidence path should be UTF-8"),
        ],
    );
    assert!(
        !unbound_assessment.status.success(),
        "assessment must reject an opaque revision without captured source identity"
    );

    let captured = run_cli(&directory, &["revision", "capture"]);
    assert!(
        captured.status.success(),
        "revision capture failed: {}",
        String::from_utf8_lossy(&captured.stderr)
    );
    let captured_json: Value =
        serde_json::from_slice(&captured.stdout).expect("capture should emit JSON");
    let revision_id = captured_json["revision_id"]
        .as_str()
        .expect("captured revision ID should be emitted");

    let assessment = run_cli(
        &directory,
        &[
            "assess",
            "--revision",
            revision_id,
            "--policy",
            policy_path.to_str().expect("policy path should be UTF-8"),
            "--evidence",
            evidence_path
                .to_str()
                .expect("evidence path should be UTF-8"),
        ],
    );
    assert!(
        assessment.status.success(),
        "assess failed: {}",
        String::from_utf8_lossy(&assessment.stderr)
    );
    let assessment_json: Value =
        serde_json::from_slice(&assessment.stdout).expect("assessment should emit JSON");
    let assessment_id = assessment_json["id"]
        .as_str()
        .expect("assessment id should be emitted");
    assert_eq!(assessment_json["assessment"]["project_id"], project_id);
    assert_eq!(assessment_json["assessment"]["revision_id"], revision_id);
    assert_eq!(
        assessment_json["source_digest"],
        captured_json["payload_digest"]
    );

    let loaded = run_cli(&directory, &["report", assessment_id]);
    assert!(
        loaded.status.success(),
        "report failed: {}",
        String::from_utf8_lossy(&loaded.stderr)
    );
    let loaded_json: Value =
        serde_json::from_slice(&loaded.stdout).expect("report should emit JSON");
    assert_eq!(loaded_json["id"], assessment_id);
    assert_eq!(
        loaded_json["output_digest"],
        assessment_json["output_digest"]
    );
    assert_eq!(
        loaded_json["source_digest"],
        assessment_json["source_digest"]
    );

    let duplicate_init = run_cli(&directory, &["init"]);
    assert!(!duplicate_init.status.success());

    fs::remove_dir_all(directory).expect("temporary project directory should be removed");
}

#[test]
fn cli_captures_and_persists_git_worktree_revision() {
    let directory = std::env::temp_dir().join(format!("aseqs-cli-git-{}", uuid::Uuid::now_v7()));
    fs::create_dir_all(&directory).expect("temporary project directory should be created");

    let git = |arguments: &[&str]| {
        let output = Command::new("git")
            .args(arguments)
            .current_dir(&directory)
            .output()
            .expect("Git should be available in CI");
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            arguments,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "ASEQS CLI Test"]);
    git(&["config", "user.email", "aseqs-cli-test@example.invalid"]);
    fs::write(directory.join("tracked.txt"), "initial\n").expect("tracked file should be written");
    git(&["add", "tracked.txt"]);
    git(&["commit", "-qm", "initial"]);

    let initialized = run_cli(&directory, &["init"]);
    assert!(
        initialized.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&initialized.stderr)
    );

    let captured = run_cli(&directory, &["revision", "capture"]);
    assert!(
        captured.status.success(),
        "revision capture failed: {}",
        String::from_utf8_lossy(&captured.stderr)
    );
    let record: Value = serde_json::from_slice(&captured.stdout).expect("capture should emit JSON");
    assert!(record["revision_id"].as_str().unwrap().starts_with("rev_"));
    assert!(
        record["materialization_digest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
    assert!(record["source"]["head_commit"].as_str().is_some());
    assert!(
        record["source"]["workspace_digest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );

    // The reader must reconstruct from CAS, not from the current worktree.
    fs::remove_file(directory.join("tracked.txt"))
        .expect("original source file should be removed before reconstruction");
    let destination = directory.join("reconstructed-source");
    let materialized = run_cli(
        &directory,
        &[
            "revision",
            "materialize",
            "--revision",
            record["revision_id"].as_str().unwrap(),
            "--destination",
            destination.to_str().expect("destination should be UTF-8"),
        ],
    );
    assert!(
        materialized.status.success(),
        "revision materialize failed: {}",
        String::from_utf8_lossy(&materialized.stderr)
    );
    let materialized_json: Value =
        serde_json::from_slice(&materialized.stdout).expect("materialize should emit JSON");
    assert_eq!(
        materialized_json["materialization_digest"],
        record["materialization_digest"]
    );
    assert_eq!(
        fs::read(destination.join("tracked.txt")).unwrap(),
        b"initial\n"
    );

    fs::remove_dir_all(directory).expect("temporary project directory should be removed");
}

#[cfg(unix)]
#[test]
fn cli_runs_verifier_against_captured_materialization() {
    let directory =
        std::env::temp_dir().join(format!("aseqs-cli-verifier-{}", uuid::Uuid::now_v7()));
    fs::create_dir_all(&directory).expect("temporary project directory should be created");

    let git = |arguments: &[&str]| {
        let output = Command::new("git")
            .args(arguments)
            .current_dir(&directory)
            .output()
            .expect("Git should be available in CI");
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            arguments,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "ASEQS CLI Test"]);
    git(&["config", "user.email", "aseqs-cli-test@example.invalid"]);
    fs::write(directory.join("tracked.txt"), "captured source\n")
        .expect("tracked source should be written");
    git(&["add", "tracked.txt"]);
    git(&["commit", "-qm", "initial"]);

    let initialized = run_cli(&directory, &["init"]);
    assert!(initialized.status.success());
    let spec_path = directory.join("verifier.json");
    fs::write(
        &spec_path,
        serde_json::to_vec(&json!({
            "id": "test.cli",
            "version": "1.0.0",
            "executable": "/bin/sh",
            "arguments": ["-c", "test -f tracked.txt"],
            "environment": {},
            "timeout_ms": 5000,
            "max_stdout_bytes": 1024,
            "max_stderr_bytes": 1024,
            "scope": "confirm captured source contains tracked.txt",
            "limitations": ["CLI integration test only"]
        }))
        .unwrap(),
    )
    .expect("verifier spec should be written");

    let captured = run_cli(&directory, &["revision", "capture"]);
    assert!(
        captured.status.success(),
        "revision capture failed: {}",
        String::from_utf8_lossy(&captured.stderr)
    );
    let captured_json: Value = serde_json::from_slice(&captured.stdout).unwrap();
    let revision_id = captured_json["revision_id"].as_str().unwrap();
    // Remove the current worktree input after capture. A successful verifier
    // must therefore read the CAS-reconstructed revision, not the live checkout.
    fs::remove_file(directory.join("tracked.txt"))
        .expect("live worktree source should be removed after capture");
    let activity_id = format!("act_{}", uuid::Uuid::now_v7());
    let obligation_id = format!("req_{}", uuid::Uuid::now_v7());
    let verifier = run_cli(
        &directory,
        &[
            "verifier",
            "run",
            "--revision",
            revision_id,
            "--spec",
            spec_path.to_str().unwrap(),
            "--activity",
            &activity_id,
            "--obligation",
            &obligation_id,
        ],
    );
    assert!(
        verifier.status.success(),
        "verifier run failed: {}",
        String::from_utf8_lossy(&verifier.stderr)
    );
    let result: Value = serde_json::from_slice(&verifier.stdout).unwrap();
    assert_eq!(result["execution"]["outcome"], "passed");
    assert_eq!(result["execution"]["activity_id"], activity_id);
    assert_eq!(result["execution"]["obligation_ids"][0], obligation_id);
    assert!(result["evidence_id"].as_str().unwrap().starts_with("evd_"));

    let make_invocation = || {
        json!({
            "id": format!("vin_{}", uuid::Uuid::now_v7()),
            "spec": {
                "id": "test.cli.plan",
                "version": "1.0.0",
                "executable": "/bin/sh",
                "arguments": ["-c", "test -f tracked.txt"],
                "environment": {},
                "timeout_ms": 5000,
                "max_stdout_bytes": 1024,
                "max_stderr_bytes": 1024,
                "scope": "confirm reconstructed source contains tracked.txt",
                "limitations": ["CLI coordinator integration test"]
            },
            "activity_id": format!("act_{}", uuid::Uuid::now_v7()),
            "obligation_ids": [format!("req_{}", uuid::Uuid::now_v7())],
            "supersedes": null,
            "supersession_reason": null
        })
    };
    let plan_path = directory.join("verifier-plan.json");
    fs::write(
        &plan_path,
        serde_json::to_vec(&json!({
            "id": format!("vpl_{}", uuid::Uuid::now_v7()),
            "invocations": [make_invocation(), make_invocation()],
            "stop_on_non_pass": true
        }))
        .unwrap(),
    )
    .expect("verifier plan should be written");
    let coordinated = run_cli(
        &directory,
        &[
            "verifier",
            "plan",
            "--revision",
            revision_id,
            "--plan",
            plan_path.to_str().unwrap(),
        ],
    );
    assert!(
        coordinated.status.success(),
        "verifier plan failed: {}",
        String::from_utf8_lossy(&coordinated.stderr)
    );
    let plan_report: Value = serde_json::from_slice(&coordinated.stdout).unwrap();
    assert_eq!(plan_report["all_passed"], true);
    assert_eq!(plan_report["reports"].as_array().unwrap().len(), 2);
    assert_eq!(plan_report["reports"][0]["state"]["state"], "completed");
    assert_eq!(plan_report["reports"][1]["state"]["state"], "completed");
    assert!(
        plan_report["reports"][0]["state"]["workflow"]["evidence_id"]
            .as_str()
            .unwrap()
            .starts_with("evd_")
    );
    assert!(
        plan_report["reports"][1]["state"]["workflow"]["evidence_id"]
            .as_str()
            .unwrap()
            .starts_with("evd_")
    );
    let run_id = plan_report["run_id"].as_str().unwrap();
    assert!(run_id.starts_with("vpr_"));
    let history = run_cli(&directory, &["verifier", "history", "--run", run_id]);
    assert!(
        history.status.success(),
        "verifier history failed: {}",
        String::from_utf8_lossy(&history.stderr)
    );
    let stored_history: Value = serde_json::from_slice(&history.stdout).unwrap();
    assert_eq!(stored_history["status"], "finalized");
    assert_eq!(stored_history["run"]["run_id"], run_id);
    assert_eq!(stored_history["run"]["finalized"], true);
    assert_eq!(stored_history["run"]["events"].as_array().unwrap().len(), 4);
    assert_eq!(
        stored_history["diagnostics"]["declared_invocation_count"],
        2
    );
    assert_eq!(
        stored_history["diagnostics"]["terminal_invocation_count"],
        2
    );
    assert_eq!(stored_history["diagnostics"]["completed_count"], 2);
    assert_eq!(stored_history["diagnostics"]["outcome_counts"]["passed"], 2);
    assert_eq!(stored_history["diagnostics"]["outcome_counts"]["failed"], 0);
    assert_eq!(
        stored_history["diagnostics"]["outcome_counts"]["timed_out"],
        0
    );
    assert_eq!(
        stored_history["diagnostics"]["outcome_counts"]["spawn_error"],
        0
    );
    assert_eq!(stored_history["diagnostics"]["workflow_error_count"], 0);
    assert_eq!(stored_history["diagnostics"]["not_run_count"], 0);
    assert_eq!(
        stored_history["diagnostics"]["pending_started_invocations"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert!(stored_history["diagnostics"]["recovery"].is_null());

    fs::remove_dir_all(directory).expect("temporary project directory should be removed");
}

#[test]
fn notification_audit_verifies_an_empty_project_wide_ledger() {
    let directory =
        std::env::temp_dir().join(format!("aseqs-notification-audit-{}", uuid::Uuid::now_v7()));
    fs::create_dir_all(&directory).expect("temporary project directory should be created");

    let initialized = run_cli(&directory, &["init"]);
    assert!(
        initialized.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&initialized.stderr)
    );

    let audit = run_cli(&directory, &["notification", "audit"]);
    assert!(
        audit.status.success(),
        "notification audit failed: {}",
        String::from_utf8_lossy(&audit.stderr)
    );
    let report: Value = serde_json::from_slice(&audit.stdout).expect("audit should emit JSON");
    assert_eq!(report["integrity"]["status"], "verified");
    assert_eq!(
        report["integrity"]["scope"],
        "all_outbox_intents_for_project"
    );
    assert_eq!(report["integrity"]["outbox_projection"], "consistent");
    assert_eq!(report["summary"]["intent_count"], 0);
    assert_eq!(report["summary"]["delivery_start_count"], 0);
    assert_eq!(report["summary"]["delivery_completion_count"], 0);
    assert_eq!(report["summary"]["incomplete_delivery_count"], 0);
    assert_eq!(report["summary"]["projection_conflict_count"], 0);
    assert_eq!(report["summary"]["review_event_count"], 0);
    assert_eq!(report["summary"]["requeue_event_count"], 0);

    let invalid_arguments = run_cli(&directory, &["notification", "audit", "--limit", "10"]);
    assert!(
        !invalid_arguments.status.success(),
        "project-wide audit must reject a misleading limit argument"
    );

    fs::remove_dir_all(directory).expect("temporary project directory should be removed");
}

#[test]
fn notification_audit_keeps_multiple_intent_ledgers_correlated() {
    let directory = std::env::temp_dir().join(format!(
        "aseqs-notification-audit-multi-{}",
        uuid::Uuid::now_v7()
    ));
    fs::create_dir_all(&directory).expect("temporary project directory should be created");

    let initialized = run_cli(&directory, &["init"]);
    assert!(
        initialized.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    let initialized_json: Value =
        serde_json::from_slice(&initialized.stdout).expect("init should emit JSON");
    let project_id = aseqs::ProjectId::parse(
        initialized_json["project_id"]
            .as_str()
            .expect("project id should be emitted"),
    )
    .expect("project id should parse");

    let mut store = aseqs::SqliteStore::open(directory.join(".aseqs").join("state.sqlite"))
        .expect("initialized database should open");
    let alert = aseqs::QualityAlert {
        severity: aseqs::QualityAlertSeverity::Critical,
        kind: aseqs::alerts::QualityAlertKind::SustainedRegression,
    };
    let alert_policy = aseqs::QualityAlertPolicy::default();
    let observation = aseqs::QualityAlertObservation {
        observation_id: format!("aob_{}", uuid::Uuid::now_v7()),
        project_id,
        alert_fingerprint: aseqs::alert_fingerprint(&alert).unwrap(),
        trend_digest: aseqs::canonical_digest(&json!({
            "assessment_ids": [],
            "alert_policy": alert_policy
        }))
        .unwrap(),
        assessment_ids: Vec::new(),
        alert_policy,
        observed_at_unix_seconds: 10,
        alert,
        incident_id: None,
    };
    store.record_alert_observation(&observation).unwrap();

    let policy = aseqs::NotificationPolicy {
        enabled: true,
        minimum_severity: aseqs::QualityAlertSeverity::Warning,
        destinations: vec![
            aseqs::NotificationDestination {
                id: "dst_a".into(),
                channel: "webhook".into(),
                endpoint_ref: "secret://audit/a".into(),
                enabled: true,
            },
            aseqs::NotificationDestination {
                id: "dst_b".into(),
                channel: "webhook".into(),
                endpoint_ref: "secret://audit/b".into(),
                enabled: true,
            },
        ],
    };
    let intents = aseqs::plan_notification_intents(&observation, &policy).unwrap();
    assert_eq!(intents.len(), 2);
    assert_eq!(store.enqueue_notification_intents(&intents, 10).unwrap(), 2);

    let first = store
        .claim_notification_delivery("audit-worker-a", 10, 5)
        .unwrap()
        .expect("first intent should be claimed");
    let second = store
        .claim_notification_delivery("audit-worker-b", 10, 5)
        .unwrap()
        .expect("second intent should be claimed");
    assert_ne!(first.intent.intent_id, second.intent.intent_id);

    store
        .complete_notification_delivery(
            &first,
            aseqs::NotificationDeliveryOutcome::PermanentFailure {
                message: "provider_rejected".into(),
            },
            11,
            None,
        )
        .unwrap();
    store
        .requeue_dead_letter_notification(
            &first.intent.intent_id,
            &format!("nre_{}", uuid::Uuid::now_v7()),
            "operator-a",
            "Reviewed and approved for another attempt",
            12,
        )
        .unwrap();

    let first_start = store
        .list_notification_delivery_history(&first.intent.intent_id)
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .start;
    let second_start = store
        .list_notification_delivery_history(&second.intent.intent_id)
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .start;
    let first_start_id = first_start.start_id.clone();
    let second_start_id = second_start.start_id.clone();
    for (intent_id, start, decision, actor) in [
        (
            first.intent.intent_id.clone(),
            first_start,
            aseqs::notification::NotificationReviewDecision::RetryApproved,
            "operator-a",
        ),
        (
            second.intent.intent_id.clone(),
            second_start,
            aseqs::notification::NotificationReviewDecision::Investigating,
            "operator-b",
        ),
    ] {
        store
            .record_notification_review_event(aseqs::notification::NotificationReviewRequest {
                intent_id,
                start_id: start.start_id,
                attempt_number: start.attempt_number,
                event_id: format!("nrv_{}", uuid::Uuid::now_v7()),
                decision,
                actor: actor.into(),
                reason: "Review exact delivery attempt".into(),
                recorded_at_unix_seconds: 13,
            })
            .unwrap();
    }

    drop(store);
    let audit = run_cli(&directory, &["notification", "audit"]);
    assert!(
        audit.status.success(),
        "notification audit failed: {}",
        String::from_utf8_lossy(&audit.stderr)
    );
    let report: Value = serde_json::from_slice(&audit.stdout).expect("audit should emit JSON");
    assert_eq!(report["integrity"]["status"], "verified");
    assert_eq!(report["integrity"]["outbox_projection"], "consistent");
    assert_eq!(report["integrity"]["intent_count"], 2);
    assert_eq!(report["summary"]["intent_count"], 2);
    assert_eq!(report["summary"]["outbox_status_counts"]["pending"], 1);
    assert_eq!(report["summary"]["outbox_status_counts"]["leased"], 1);
    assert_eq!(report["summary"]["delivery_start_count"], 2);
    assert_eq!(report["summary"]["delivery_completion_count"], 1);
    assert_eq!(report["summary"]["incomplete_delivery_count"], 1);
    assert_eq!(report["summary"]["projection_conflict_count"], 0);
    assert_eq!(report["summary"]["review_event_count"], 2);
    assert_eq!(
        report["summary"]["review_decision_counts"]["retry_approved"],
        1
    );
    assert_eq!(
        report["summary"]["review_decision_counts"]["investigating"],
        1
    );
    assert_eq!(report["summary"]["requeue_event_count"], 1);

    // Simulate corruption of the mutable projection while preserving the
    // append-only delivery history. The audit must report the mismatch.
    let database = directory.join(".aseqs").join("state.sqlite");
    let connection = rusqlite::Connection::open(&database)
        .expect("audit database should open for corruption fixture");
    connection
        .execute(
            "UPDATE notification_outbox
             SET attempt_count = attempt_count + 1
             WHERE intent_id = ?1",
            [first.intent.intent_id.as_str()],
        )
        .expect("test should be able to corrupt the mutable outbox projection");
    drop(connection);

    let corrupted_audit = run_cli(&directory, &["notification", "audit"]);
    assert!(
        corrupted_audit.status.success(),
        "audit should report integrity findings without aborting: {}",
        String::from_utf8_lossy(&corrupted_audit.stderr)
    );
    let corrupted_report: Value =
        serde_json::from_slice(&corrupted_audit.stdout).expect("corrupted audit should emit JSON");
    assert_eq!(corrupted_report["integrity"]["status"], "issues_found");
    assert_eq!(
        corrupted_report["integrity"]["outbox_projection"],
        "conflicts_found"
    );
    assert_eq!(
        corrupted_report["integrity"]["delivery_history"],
        "verified"
    );
    assert_eq!(corrupted_report["summary"]["projection_conflict_count"], 1);

    // Requeue events are immutable evidence too. Corrupt one digest and
    // verify that the project-wide audit refuses to produce a report.
    let connection = rusqlite::Connection::open(&database)
        .expect("audit database should reopen for requeue-history corruption");
    let original_requeue_digest: String = connection
        .query_row(
            "SELECT payload_digest FROM notification_requeue_events
             WHERE intent_id = ?1",
            [first.intent.intent_id.as_str()],
            |row| row.get(0),
        )
        .expect("first requeue digest should exist");
    connection
        .execute_batch("DROP TRIGGER notification_requeue_events_no_update")
        .expect("test should disable the requeue append-only trigger");
    connection
        .execute(
            "UPDATE notification_requeue_events
             SET payload_digest = 'sha256:tampered'
             WHERE intent_id = ?1",
            [first.intent.intent_id.as_str()],
        )
        .expect("test should be able to corrupt immutable requeue evidence");
    drop(connection);

    let invalid_requeue_audit = run_cli(&directory, &["notification", "audit"]);
    assert!(
        !invalid_requeue_audit.status.success(),
        "audit must fail closed when requeue history is corrupt"
    );
    let requeue_stderr = String::from_utf8_lossy(&invalid_requeue_audit.stderr);
    assert!(
        requeue_stderr.contains("notification requeue integrity check failed"),
        "audit should identify the corrupted requeue event, got: {requeue_stderr}"
    );

    // Restore the fixture so review and delivery-history corruption checks
    // independently exercise their own fail-closed validation paths.
    let connection = rusqlite::Connection::open(&database)
        .expect("audit database should reopen to restore requeue fixture");
    connection
        .execute(
            "UPDATE notification_requeue_events SET payload_digest = ?1
             WHERE intent_id = ?2",
            rusqlite::params![original_requeue_digest, first.intent.intent_id.as_str()],
        )
        .expect("test should restore the original requeue digest");
    drop(connection);

    // A valid payload digest is not enough if duplicated SQL columns
    // diverge from the canonical event payload.
    let connection = rusqlite::Connection::open(&database)
        .expect("audit database should reopen for requeue-column corruption");
    connection
        .execute(
            "UPDATE notification_requeue_events SET actor = 'tampered-actor'
             WHERE intent_id = ?1",
            [first.intent.intent_id.as_str()],
        )
        .expect("test should be able to corrupt a requeue projection column");
    drop(connection);

    let invalid_requeue_columns = run_cli(&directory, &["notification", "audit"]);
    assert!(
        !invalid_requeue_columns.status.success(),
        "audit must fail closed when requeue columns disagree with the payload"
    );
    let requeue_column_stderr = String::from_utf8_lossy(&invalid_requeue_columns.stderr);
    assert!(
        requeue_column_stderr.contains("notification requeue integrity check failed"),
        "audit should identify the requeue column mismatch, got: {requeue_column_stderr}"
    );

    let connection = rusqlite::Connection::open(&database)
        .expect("audit database should reopen to restore requeue columns");
    connection
        .execute(
            "UPDATE notification_requeue_events SET actor = 'operator-a'
             WHERE intent_id = ?1",
            [first.intent.intent_id.as_str()],
        )
        .expect("test should restore the requeue actor column");
    drop(connection);

    // Review events are immutable evidence too. Corrupt one digest and
    // verify that the project-wide audit refuses to produce a report.
    let connection = rusqlite::Connection::open(&database)
        .expect("audit database should reopen for review-history corruption");
    let original_review_digest: String = connection
        .query_row(
            "SELECT payload_digest FROM notification_review_events
             WHERE intent_id = ?1 AND start_id = ?2",
            rusqlite::params![second.intent.intent_id.as_str(), second_start_id],
            |row| row.get(0),
        )
        .expect("second review digest should exist");
    connection
        .execute_batch("DROP TRIGGER notification_review_events_no_update")
        .expect("test should disable the review append-only trigger");
    connection
        .execute(
            "UPDATE notification_review_events
             SET payload_digest = 'sha256:tampered'
             WHERE intent_id = ?1 AND start_id = ?2",
            rusqlite::params![second.intent.intent_id.as_str(), second_start_id],
        )
        .expect("test should be able to corrupt immutable review evidence");
    drop(connection);

    let invalid_review_audit = run_cli(&directory, &["notification", "audit"]);
    assert!(
        !invalid_review_audit.status.success(),
        "audit must fail closed when review history is corrupt"
    );
    let review_stderr = String::from_utf8_lossy(&invalid_review_audit.stderr);
    assert!(
        review_stderr.contains("notification review integrity check failed"),
        "audit should identify the corrupted review event, got: {review_stderr}"
    );

    // Restore the test fixture so the subsequent delivery-history corruption
    // independently exercises its own fail-closed validation path.
    let connection = rusqlite::Connection::open(&database)
        .expect("audit database should reopen to restore review fixture");
    connection
        .execute(
            "UPDATE notification_review_events SET payload_digest = ?1
             WHERE intent_id = ?2 AND start_id = ?3",
            rusqlite::params![
                original_review_digest,
                second.intent.intent_id.as_str(),
                second_start_id
            ],
        )
        .expect("test should restore the original review digest");
    drop(connection);

    // Review SQL columns must remain bound to the canonical payload,
    // including the attempt number used for exact delivery-start correlation.
    let connection = rusqlite::Connection::open(&database)
        .expect("audit database should reopen for review-column corruption");
    connection
        .execute(
            "UPDATE notification_review_events SET attempt_number = attempt_number + 1
             WHERE intent_id = ?1 AND start_id = ?2",
            rusqlite::params![second.intent.intent_id.as_str(), second_start_id],
        )
        .expect("test should be able to corrupt a review projection column");
    drop(connection);

    let invalid_review_columns = run_cli(&directory, &["notification", "audit"]);
    assert!(
        !invalid_review_columns.status.success(),
        "audit must fail closed when review columns disagree with the payload"
    );
    let review_column_stderr = String::from_utf8_lossy(&invalid_review_columns.stderr);
    assert!(
        review_column_stderr.contains("notification review integrity check failed"),
        "audit should identify the review column mismatch, got: {review_column_stderr}"
    );

    let connection = rusqlite::Connection::open(&database)
        .expect("audit database should reopen to restore review columns");
    connection
        .execute(
            "UPDATE notification_review_events SET attempt_number = 1
             WHERE intent_id = ?1 AND start_id = ?2",
            rusqlite::params![second.intent.intent_id.as_str(), second_start_id],
        )
        .expect("test should restore the review attempt number");
    drop(connection);

    // Immutable delivery evidence corruption is not a reportable projection
    // mismatch: loading the ledger must fail closed before emitting an audit.
    let connection = rusqlite::Connection::open(&database)
        .expect("audit database should reopen for immutable-history corruption");
    let original_start_digest: String = connection
        .query_row(
            "SELECT payload_digest FROM notification_delivery_starts WHERE start_id = ?1",
            [&first_start_id],
            |row| row.get(0),
        )
        .expect("delivery start digest should exist");
    connection
        .execute_batch("DROP TRIGGER notification_delivery_starts_no_update")
        .expect("test should disable the append-only trigger for corruption setup");
    connection
        .execute(
            "UPDATE notification_delivery_starts
             SET payload_digest = 'sha256:tampered'
             WHERE start_id = ?1",
            [&first_start_id],
        )
        .expect("test should be able to corrupt immutable delivery evidence");
    drop(connection);

    let invalid_history_audit = run_cli(&directory, &["notification", "audit"]);
    assert!(
        !invalid_history_audit.status.success(),
        "audit must fail closed when immutable delivery history is corrupt"
    );
    let stderr = String::from_utf8_lossy(&invalid_history_audit.stderr);
    assert!(
        stderr.contains("notification delivery start integrity check failed"),
        "audit should identify the corrupted delivery start, got: {stderr}"
    );

    let connection = rusqlite::Connection::open(&database)
        .expect("audit database should reopen to restore delivery-start fixture");
    connection
        .execute(
            "UPDATE notification_delivery_starts SET payload_digest = ?1 WHERE start_id = ?2",
            rusqlite::params![original_start_digest, first_start_id],
        )
        .expect("test should restore the original delivery-start digest");
    drop(connection);

    // The immutable intent payload is stored alongside the mutable outbox
    // projection. A digest mismatch must fail closed before any audit report.
    let connection = rusqlite::Connection::open(&database)
        .expect("audit database should reopen for outbox-payload corruption");
    connection
        .execute(
            "UPDATE notification_outbox
             SET payload_digest = 'sha256:tampered'
             WHERE intent_id = ?1",
            [second.intent.intent_id.as_str()],
        )
        .expect("test should be able to corrupt the immutable intent digest");
    drop(connection);

    let invalid_outbox_audit = run_cli(&directory, &["notification", "audit"]);
    assert!(
        !invalid_outbox_audit.status.success(),
        "audit must fail closed when an outbox intent payload is corrupt"
    );
    let outbox_stderr = String::from_utf8_lossy(&invalid_outbox_audit.stderr);
    assert!(
        outbox_stderr.contains("notification outbox payload integrity check failed"),
        "audit should identify the corrupted outbox intent, got: {outbox_stderr}"
    );

    fs::remove_dir_all(directory).expect("temporary project directory should be removed");
}
