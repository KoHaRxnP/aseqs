use std::{
    env,
    error::Error,
    fs,
    path::Path,
    process,
    time::{SystemTime, UNIX_EPOCH},
};

use aseqs::{
    ArtifactStore, ContentDigest, Evidence, IncidentEvent, IncidentEventAction, IncidentStatus,
    NotificationRuntimeConfig, Policy, ProjectId, QualityAlertObservation, QualityAlertPolicy,
    RevisionId, SqliteStore, StoredRevisionSource, VerifierPlan, VerifierSpec, alert_fingerprint,
    analyze_quality_trend, canonical_digest, capture_source, capture_source_materialized,
    domain::validate_prefixed_uuid,
    evaluate_quality_alerts, execute_verifier_for_revision, execute_verifier_plan,
    explain_assessment_change, load_verified_materialization, match_alerts_to_incidents,
    notification::{
        NotificationDeliveryProjection, NotificationDeliveryRecoveryState,
        NotificationReviewDecision, NotificationReviewRequest,
        classify_notification_delivery_history, notification_delivery_requires_attention,
    },
    reconstruct_source_materialization, recover_interrupted_verifier_plan_run,
    validate_evidence_set,
};
use serde::{Deserialize, Serialize};

const STATE_DIR: &str = ".aseqs";
const DATABASE_FILE: &str = "state.sqlite";
const ARTIFACT_DIR: &str = "artifacts";
const PROJECT_FILE: &str = "project.json";

#[derive(Debug, Serialize)]
struct CapturedRevisionOutput {
    #[serde(flatten)]
    stored: StoredRevisionSource,
    materialization_digest: ContentDigest,
}

#[derive(Debug, Serialize, Deserialize)]
struct ProjectConfig {
    schema_version: u32,
    project_id: ProjectId,
    initial_revision_id: RevisionId,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("aseqs: {error}");
        process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        print_help();
        return Ok(());
    };

    match command.as_str() {
        "init" => initialize_project(),
        "revision" => {
            let Some(action) = args.next() else {
                return Err("usage: aseqs revision <add|capture|materialize>".into());
            };
            match action.as_str() {
                "add" | "capture" => {
                    if args.next().is_some() {
                        return Err("unexpected argument; run 'aseqs help' for usage".into());
                    }
                    if action == "add" {
                        add_revision()
                    } else {
                        capture_revision()
                    }
                }
                "materialize" => {
                    let revision = required_option(&mut args, "--revision")?;
                    let destination = required_option(&mut args, "--destination")?;
                    if args.next().is_some() {
                        return Err("unexpected argument; run 'aseqs help' for usage".into());
                    }
                    materialize_revision(&revision, &destination)
                }
                _ => Err("usage: aseqs revision <add|capture|materialize>".into()),
            }
        }
        "verifier" => {
            let Some(action) = args.next() else {
                return Err("usage: aseqs verifier run --revision <revision-id> --spec <verifier.json> --activity <activity-id> --obligation <obligation-id>...".into());
            };
            match action.as_str() {
                "run" => verifier_run(&mut args),
                "plan" => verifier_plan(&mut args),
                "history" => verifier_history(&mut args),
                "recover" => verifier_recover(&mut args),
                _ => Err("usage: aseqs verifier <run|plan|history|recover> ...".into()),
            }
        }
        "assess" => {
            let revision = required_option(&mut args, "--revision")?;
            let policy_path = required_option(&mut args, "--policy")?;
            let evidence_path = required_option(&mut args, "--evidence")?;
            let output_path = optional_option(&mut args, "--out")?;
            if args.next().is_some() {
                return Err("unexpected argument; run 'aseqs help' for usage".into());
            }
            assess(
                &revision,
                &policy_path,
                &evidence_path,
                output_path.as_deref(),
            )
        }
        "trend" => {
            let arguments = args.collect::<Vec<_>>();
            if arguments
                .first()
                .is_some_and(|argument| argument == "--history")
            {
                let limit = match arguments.as_slice() {
                    [_] => 20,
                    [_, option, value] if option == "--limit" => value.parse::<usize>()?,
                    _ => {
                        return Err("usage: aseqs trend --history [--limit <2..1000>]".into());
                    }
                };
                trend_history(limit)
            } else {
                if arguments.len() < 2 {
                    return Err(
                        "usage: aseqs trend <assessment-id> <assessment-id>... | --history [--limit <2..1000>]".into(),
                    );
                }
                trend(&arguments)
            }
        }
        "notification" => {
            let Some(action) = args.next() else {
                return Err("usage: aseqs notification <outbox|recovery|audit|history|requeue|requeue-history|validate-config> ...".into());
            };
            match action.as_str() {
                "validate-config" => notification_validate_config(&mut args),
                "outbox" => notification_outbox(&mut args),
                "recovery" => notification_recovery(&mut args),
                "audit" => {
                    if args.next().is_some() {
                        return Err("usage: aseqs notification audit".into());
                    }
                    notification_audit()
                }
                "history" => notification_history(&mut args),
                "requeue" => notification_requeue(&mut args),
                "requeue-history" => notification_requeue_history(&mut args),
                "review" => notification_review(&mut args),
                "review-history" => notification_review_history(&mut args),
                _ => Err(
                    "usage: aseqs notification <outbox|recovery|audit|history|requeue|requeue-history|review|review-history|validate-config> ...".into(),
                ),
            }
        }
        "incident" => {
            let Some(action) = args.next() else {
                return Err(
                    "usage: aseqs incident <list|history|acknowledge|resolve|reopen|sync|observations> ..."
                        .into(),
                );
            };
            match action.as_str() {
                "list" => {
                    if args.next().is_some() {
                        return Err("usage: aseqs incident list".into());
                    }
                    incident_list()
                }
                "history" => incident_history(&mut args),
                "acknowledge" => incident_transition(&mut args, IncidentTransition::Acknowledge),
                "resolve" => incident_transition(&mut args, IncidentTransition::Resolve),
                "reopen" => incident_transition(&mut args, IncidentTransition::Reopen),
                "sync" => incident_sync(&mut args),
                "observations" => incident_observations(&mut args),
                _ => Err(
                    "usage: aseqs incident <list|history|acknowledge|resolve|reopen|sync> ..."
                        .into(),
                ),
            }
        }
        "compare" => {
            let before_id = args
                .next()
                .ok_or("usage: aseqs compare <before-assessment-id> <after-assessment-id>")?;
            let after_id = args
                .next()
                .ok_or("usage: aseqs compare <before-assessment-id> <after-assessment-id>")?;
            if args.next().is_some() {
                return Err(
                    "usage: aseqs compare <before-assessment-id> <after-assessment-id>".into(),
                );
            }
            compare(&before_id, &after_id)
        }
        "report" => {
            let Some(assessment_id) = args.next() else {
                return Err("usage: aseqs report <assessment-id>".into());
            };
            if args.next().is_some() {
                return Err("usage: aseqs report <assessment-id>".into());
            }
            report(&assessment_id)
        }
        "help" | "--help" | "-h" => {
            print_help();
            Ok(())
        }
        other => Err(format!("unknown command '{other}'; run 'aseqs help'").into()),
    }
}

fn required_option(
    args: &mut impl Iterator<Item = String>,
    expected: &str,
) -> Result<String, Box<dyn Error>> {
    let Some(option) = args.next() else {
        return Err(format!("missing {expected}").into());
    };
    if option != expected {
        return Err(format!("expected {expected}, received {option}").into());
    }
    args.next()
        .ok_or_else(|| format!("missing value for {expected}").into())
}

fn optional_option(
    args: &mut impl Iterator<Item = String>,
    expected: &str,
) -> Result<Option<String>, Box<dyn Error>> {
    let Some(option) = args.next() else {
        return Ok(None);
    };
    if option != expected {
        return Err(format!("expected {expected}, received {option}").into());
    }
    args.next()
        .map(Some)
        .ok_or_else(|| format!("missing value for {expected}").into())
}

fn initialize_project() -> Result<(), Box<dyn Error>> {
    let state_dir = Path::new(STATE_DIR);
    let config_path = state_dir.join(PROJECT_FILE);
    if config_path.exists() {
        return Err(format!(
            "project already initialized ({} exists)",
            config_path.display()
        )
        .into());
    }

    fs::create_dir_all(state_dir)?;
    let project_id = ProjectId::parse(format!("prj_{}", uuid::Uuid::now_v7()))?;
    let revision_id = RevisionId::parse(format!("rev_{}", uuid::Uuid::now_v7()))?;

    let mut store = SqliteStore::open(state_dir.join(DATABASE_FILE))?;
    store.create_project(&project_id)?;
    store.register_revision(&project_id, &revision_id)?;
    ArtifactStore::open(state_dir.join(ARTIFACT_DIR))?;

    let config = ProjectConfig {
        schema_version: 1,
        project_id,
        initial_revision_id: revision_id,
    };
    write_json(&config_path, &config)?;
    print_json(&config)?;
    Ok(())
}

fn add_revision() -> Result<(), Box<dyn Error>> {
    let config = load_project_config()?;
    let revision_id = RevisionId::parse(format!("rev_{}", uuid::Uuid::now_v7()))?;
    let mut store = open_store()?;
    store.register_revision(&config.project_id, &revision_id)?;
    print_json(&revision_id)?;
    Ok(())
}

fn capture_revision() -> Result<(), Box<dyn Error>> {
    let config = load_project_config()?;
    let working_directory = env::current_dir()?.canonicalize()?;
    let initial_source = capture_source(&working_directory)?;
    let working_directory_text = working_directory.to_string_lossy().into_owned();
    if initial_source.git_root != working_directory_text {
        return Err(format!(
            "run 'aseqs revision capture' from the Git repository root (detected {})",
            initial_source.git_root
        )
        .into());
    }
    let artifacts = ArtifactStore::open(
        Path::new(&initial_source.git_root)
            .join(STATE_DIR)
            .join(ARTIFACT_DIR),
    )?;
    let (source, manifest_digest) = capture_source_materialized(&working_directory, &artifacts)?;

    let revision_id = RevisionId::parse(format!("rev_{}", uuid::Uuid::now_v7()))?;
    let mut store = open_store()?;
    let stored = store.register_captured_revision_materialized(
        &artifacts,
        &config.project_id,
        &revision_id,
        &source,
        &manifest_digest,
    )?;
    print_json(&CapturedRevisionOutput {
        stored,
        materialization_digest: manifest_digest,
    })?;
    Ok(())
}

fn materialize_revision(revision_value: &str, destination: &str) -> Result<(), Box<dyn Error>> {
    let config = load_project_config()?;
    let revision_id = RevisionId::parse(revision_value.to_owned())?;
    let store = open_store()?;
    let source = store
        .load_revision_source(&config.project_id, &revision_id)?
        .ok_or_else(|| {
            format!(
                "revision {} has no captured source identity",
                revision_id.as_str()
            )
        })?;
    let manifest_digest = store
        .load_revision_materialization_digest(&config.project_id, &revision_id)?
        .ok_or_else(|| {
            format!(
                "revision {} has no immutable source materialization",
                revision_id.as_str()
            )
        })?;

    let artifacts = ArtifactStore::open(Path::new(STATE_DIR).join(ARTIFACT_DIR))?;
    let report =
        reconstruct_source_materialization(&artifacts, &manifest_digest, Path::new(destination))?;
    print_json(&serde_json::json!({
        "project_id": config.project_id,
        "revision_id": revision_id,
        "source_payload_digest": source.payload_digest,
        "materialization_digest": report.manifest_digest,
        "destination": report.destination,
        "regular_file_count": report.regular_file_count,
        "symlink_count": report.symlink_count,
        "unresolved_lfs_pointer_count": report.unresolved_lfs_pointer_count,
        "gitlink_count": report.gitlink_count
    }))?;
    Ok(())
}

fn verifier_history(args: &mut impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let run_id = required_option(args, "--run")?;
    validate_prefixed_uuid(&run_id, "vpr")?;
    if args.next().is_some() {
        return Err("unexpected argument; run 'aseqs help' for usage".into());
    }
    let store = open_store()?;
    let run = store
        .load_verifier_plan_run(&run_id)?
        .ok_or_else(|| format!("verifier plan run not found: {run_id}"))?;
    let invocation_events = run
        .events
        .iter()
        .filter(|event| {
            matches!(
                &event.event_type,
                aseqs::storage::VerifierPlanRunEventType::Completed
                    | aseqs::storage::VerifierPlanRunEventType::WorkflowError
                    | aseqs::storage::VerifierPlanRunEventType::NotRun
            )
        })
        .collect::<Vec<_>>();
    let terminal_ordinals = invocation_events
        .iter()
        .filter_map(|event| event.ordinal)
        .collect::<std::collections::BTreeSet<_>>();
    let pending_started = run
        .invocation_starts
        .iter()
        .filter(|start| !terminal_ordinals.contains(&start.ordinal))
        .map(|start| {
            serde_json::json!({
                "ordinal": start.ordinal,
                "invocation_id": start.invocation_id
            })
        })
        .collect::<Vec<_>>();
    let completed = invocation_events
        .iter()
        .filter(|event| event.event_type == aseqs::storage::VerifierPlanRunEventType::Completed)
        .count();
    let workflow_errors = invocation_events
        .iter()
        .filter(|event| event.event_type == aseqs::storage::VerifierPlanRunEventType::WorkflowError)
        .count();
    let not_run = invocation_events
        .iter()
        .filter(|event| event.event_type == aseqs::storage::VerifierPlanRunEventType::NotRun)
        .count();
    let outcome_count = |expected: &str| {
        invocation_events
            .iter()
            .filter(|event| {
                event.event_type == aseqs::storage::VerifierPlanRunEventType::Completed
                    && event
                        .payload
                        .get("workflow")
                        .and_then(|workflow| workflow.get("execution"))
                        .and_then(|execution| execution.get("outcome"))
                        .and_then(serde_json::Value::as_str)
                        == Some(expected)
            })
            .count()
    };
    let status = if run.finalized {
        "finalized"
    } else if run.recovery.is_some() {
        "recovered_incomplete"
    } else {
        "incomplete"
    };
    print_json(&serde_json::json!({
        "status": status,
        "diagnostics": {
            "declared_invocation_count": run.plan
                .get("invocations")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len),
            "terminal_invocation_count": invocation_events.len(),
            "completed_count": completed,
            "outcome_counts": {
                "passed": outcome_count("passed"),
                "failed": outcome_count("failed"),
                "timed_out": outcome_count("timed_out"),
                "spawn_error": outcome_count("spawn_error")
            },
            "workflow_error_count": workflow_errors,
            "not_run_count": not_run,
            "pending_started_invocations": pending_started,
            "recovery": run.recovery.as_ref().map(|recovery| serde_json::json!({
                "next_ordinal": recovery.next_ordinal,
                "next_invocation_id": recovery.next_invocation_id,
                "next_invocation_started": recovery.next_invocation_started,
                "completed_invocation_count": recovery.completed_invocation_count,
                "automatic_resume": false
            }))
        },
        "run": run
    }))?;
    Ok(())
}

fn verifier_recover(args: &mut impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let run_id = required_option(args, "--run")?;
    validate_prefixed_uuid(&run_id, "vpr")?;
    let reason = required_option(args, "--reason")?;
    if reason.trim().is_empty() {
        return Err("--reason must not be empty".into());
    }
    if args.next().is_some() {
        return Err("unexpected argument; run 'aseqs help' for usage".into());
    }
    let mut store = open_store()?;
    let report = recover_interrupted_verifier_plan_run(&mut store, &run_id, &reason)?;
    print_json(&report)?;
    Ok(())
}

fn verifier_plan(args: &mut impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let revision_value = required_option(args, "--revision")?;
    let plan_path = required_option(args, "--plan")?;
    if args.next().is_some() {
        return Err("unexpected argument; run 'aseqs help' for usage".into());
    }

    let config = load_project_config()?;
    let revision_id = RevisionId::parse(revision_value)?;
    let plan: VerifierPlan = read_json(&plan_path)?;
    plan.validate()?;
    let mut store = open_store()?;
    let artifacts = ArtifactStore::open(Path::new(STATE_DIR).join(ARTIFACT_DIR))?;
    let report = execute_verifier_plan(
        &mut store,
        &artifacts,
        &plan,
        &config.project_id,
        &revision_id,
    )?;
    print_json(&report)?;
    Ok(())
}

fn verifier_run(args: &mut impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let revision_value = required_option(args, "--revision")?;
    let spec_path = required_option(args, "--spec")?;
    let activity_id = required_option(args, "--activity")?;

    validate_prefixed_uuid(&activity_id, "act")?;
    let mut obligation_ids = Vec::new();
    let mut supersedes = None;
    let mut supersession_reason = None;
    while let Some(option) = args.next() {
        match option.as_str() {
            "--obligation" => {
                let value = args.next().ok_or("missing value for --obligation")?;
                if !["req", "cst", "asm"]
                    .iter()
                    .any(|prefix| validate_prefixed_uuid(&value, prefix).is_ok())
                {
                    return Err(format!("invalid obligation identifier: {value}").into());
                }
                if obligation_ids.contains(&value) {
                    return Err(format!("duplicate obligation identifier: {value}").into());
                }
                obligation_ids.push(value);
            }
            "--supersedes" if supersedes.is_none() => {
                let value = args.next().ok_or("missing value for --supersedes")?;
                validate_prefixed_uuid(&value, "evd")?;
                supersedes = Some(value);
            }
            "--supersession-reason" if supersession_reason.is_none() => {
                let value = args
                    .next()
                    .ok_or("missing value for --supersession-reason")?;
                if value.trim().is_empty() {
                    return Err("supersession reason must not be empty".into());
                }
                supersession_reason = Some(value);
            }
            _ => return Err(format!("unexpected or duplicate option: {option}").into()),
        }
    }
    if obligation_ids.is_empty() {
        return Err("at least one --obligation is required".into());
    }
    if supersedes.is_some() != supersession_reason.is_some() {
        return Err("--supersedes and --supersession-reason must be provided together".into());
    }

    let config = load_project_config()?;
    let revision_id = RevisionId::parse(revision_value)?;
    let spec: VerifierSpec = read_json(&spec_path)?;
    spec.validate()?;
    let mut store = open_store()?;
    let artifacts = ArtifactStore::open(Path::new(STATE_DIR).join(ARTIFACT_DIR))?;
    let result = execute_verifier_for_revision(
        &mut store,
        &artifacts,
        &spec,
        &config.project_id,
        &revision_id,
        activity_id,
        obligation_ids,
        supersedes,
        supersession_reason,
    )?;
    print_json(&result)?;
    Ok(())
}

#[derive(Clone, Copy)]
enum IncidentTransition {
    Acknowledge,
    Resolve,
    Reopen,
}

fn notification_validate_config(
    args: &mut impl Iterator<Item = String>,
) -> Result<(), Box<dyn Error>> {
    let path = required_option(args, "--config")?;
    if args.next().is_some() {
        return Err(
            "usage: aseqs notification validate-config --config <notification-runtime.json>".into(),
        );
    }
    let config: NotificationRuntimeConfig = read_json(&path)?;
    config
        .validate()
        .map_err(|error| format!("invalid notification runtime config: {error}"))?;
    print_json(&serde_json::json!({
        "valid": true,
        "summary": config.summary(),
        "delivery_enabled": false,
        "note": "Validation only; this command does not start workers or contact providers."
    }))?;
    Ok(())
}

fn notification_outbox(args: &mut impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let mut limit = 100usize;
    if let Some(option) = args.next() {
        if option != "--limit" {
            return Err("usage: aseqs notification outbox [--limit <1..1000>]".into());
        }
        limit = args.next().ok_or("missing value for --limit")?.parse()?;
        if args.next().is_some() {
            return Err("unexpected argument; run 'aseqs help' for usage".into());
        }
    }
    if !(1..=1_000).contains(&limit) {
        return Err("notification outbox limit must be between 1 and 1000".into());
    }
    let config = load_project_config()?;
    let store = open_store()?;
    let entries = store.list_notification_outbox(&config.project_id, limit)?;
    print_json(&serde_json::json!({
        "count": entries.len(),
        "entries": entries
    }))?;
    Ok(())
}

fn notification_recovery(args: &mut impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let mut now = None;
    let mut limit = 100usize;
    let mut limit_seen = false;
    let mut stale_after_seconds = 300u64;
    let mut stale_seen = false;
    while let Some(option) = args.next() {
        match option.as_str() {
            "--at" if now.is_none() => {
                now = Some(
                    args.next()
                        .ok_or("missing value for --at")?
                        .parse::<u64>()?,
                );
            }
            "--limit" if !limit_seen => {
                limit_seen = true;
                limit = args.next().ok_or("missing value for --limit")?.parse()?;
            }
            "--stale-after-seconds" if !stale_seen => {
                stale_seen = true;
                stale_after_seconds = args
                    .next()
                    .ok_or("missing value for --stale-after-seconds")?
                    .parse()?;
            }
            _ => return Err(format!("unexpected or duplicate option: {option}").into()),
        }
    }
    let now = now.ok_or("notification recovery requires --at <unix-seconds>")?;
    if now > i64::MAX as u64 || !(1..=1_000).contains(&limit) {
        return Err("notification recovery timestamp or limit is invalid".into());
    }
    let config = load_project_config()?;
    let store = open_store()?;
    let entries = store.list_notification_delivery_recovery(&config.project_id, now, limit)?;
    let mut review_events_by_intent: std::collections::HashMap<
        String,
        Vec<aseqs::notification::NotificationReviewEvent>,
    > = std::collections::HashMap::new();
    for entry in &entries {
        let intent_key = entry.history.start.intent_id.as_str().to_owned();
        if let std::collections::hash_map::Entry::Vacant(slot) =
            review_events_by_intent.entry(intent_key)
        {
            let events = store.list_notification_review_events(&entry.history.start.intent_id)?;
            slot.insert(events);
        }
    }
    let with_reviews = |entry: &aseqs::notification::NotificationDeliveryRecoveryItem| {
        let intent_key = entry.history.start.intent_id.as_str();
        let reviews = review_events_by_intent
            .get(intent_key)
            .into_iter()
            .flatten()
            .filter(|event| {
                event.start_id == entry.history.start.start_id
                    && event.attempt_number == entry.history.start.attempt_number
            })
            .collect::<Vec<_>>();
        let latest_review = reviews.last();
        let age_seconds = now.saturating_sub(entry.history.start.started_at_unix_seconds);
        let triage = aseqs::notification::notification_recovery_triage(
            entry.state,
            age_seconds,
            stale_after_seconds,
            latest_review.map(|event| event.decision),
        );
        serde_json::json!({
            "recovery": entry,
            "reviews": reviews,
            "latest_review": latest_review,
            "age_seconds": age_seconds,
            "triage": triage
        })
    };
    let mut attention = entries
        .iter()
        .filter(|entry| {
            notification_delivery_requires_attention(
                entry.state,
                now.saturating_sub(entry.history.start.started_at_unix_seconds),
                stale_after_seconds,
            )
        })
        .collect::<Vec<_>>();
    attention.sort_by(|left, right| {
        let left_age = now.saturating_sub(left.history.start.started_at_unix_seconds);
        let right_age = now.saturating_sub(right.history.start.started_at_unix_seconds);
        let left_triage = aseqs::notification::notification_recovery_triage(
            left.state,
            left_age,
            stale_after_seconds,
            None,
        );
        let right_triage = aseqs::notification::notification_recovery_triage(
            right.state,
            right_age,
            stale_after_seconds,
            None,
        );
        left_triage
            .priority
            .cmp(&right_triage.priority)
            .then_with(|| right_age.cmp(&left_age))
            .then_with(|| {
                left.history
                    .start
                    .start_id
                    .cmp(&right.history.start.start_id)
            })
    });
    let attention_with_reviews = attention
        .iter()
        .copied()
        .map(with_reviews)
        .collect::<Vec<_>>();
    let entries_with_reviews = entries.iter().map(with_reviews).collect::<Vec<_>>();

    let mut critical_count = 0usize;
    let mut action_required_count = 0usize;
    let mut waiting_count = 0usize;
    let mut unreviewed_count = 0usize;
    let mut resolved_review_on_incomplete_delivery_count = 0usize;
    let mut latest_review_decision_counts = std::collections::BTreeMap::<String, usize>::new();

    for entry in &entries {
        let intent_key = entry.history.start.intent_id.as_str();
        let latest_review = review_events_by_intent
            .get(intent_key)
            .into_iter()
            .flatten()
            .rfind(|event| {
                event.start_id == entry.history.start.start_id
                    && event.attempt_number == entry.history.start.attempt_number
            })
            .map(|event| event.decision);
        let age_seconds = now.saturating_sub(entry.history.start.started_at_unix_seconds);
        let triage = aseqs::notification::notification_recovery_triage(
            entry.state,
            age_seconds,
            stale_after_seconds,
            latest_review,
        );
        match triage.priority {
            aseqs::notification::NotificationRecoveryPriority::Critical => critical_count += 1,
            aseqs::notification::NotificationRecoveryPriority::ActionRequired => {
                action_required_count += 1;
            }
            aseqs::notification::NotificationRecoveryPriority::Waiting => waiting_count += 1,
        }
        if let Some(review_decision) = triage.review_decision {
            let decision = match review_decision {
                NotificationReviewDecision::Investigating => "investigating",
                NotificationReviewDecision::Deferred => "deferred",
                NotificationReviewDecision::RetryApproved => "retry_approved",
                NotificationReviewDecision::Resolved => "resolved",
            };
            *latest_review_decision_counts
                .entry(decision.to_owned())
                .or_default() += 1;
        } else {
            unreviewed_count += 1;
        }
        if triage.resolved_review_on_incomplete_delivery {
            resolved_review_on_incomplete_delivery_count += 1;
        }
    }

    let summary = serde_json::json!({
        "total_entries": entries.len(),
        "attention_count": attention.len(),
        "critical_count": critical_count,
        "action_required_count": action_required_count,
        "waiting_count": waiting_count,
        "unreviewed_count": unreviewed_count,
        "latest_review_decision_counts": latest_review_decision_counts,
        "resolved_review_on_incomplete_delivery_count":
            resolved_review_on_incomplete_delivery_count
    });
    let review_history_integrity = serde_json::json!({
        "status": "verified_for_loaded_intents",
        "checked_intent_count": review_events_by_intent.len(),
        "scope": "unique_intents_referenced_by_returned_recovery_entries"
    });

    print_json(&serde_json::json!({
        "evaluated_at_unix_seconds": now,
        "stale_after_seconds": stale_after_seconds,
        "ordering": "priority_ascending_then_age_descending_then_start_id",
        "count": entries.len(),
        "attention_count": attention.len(),
        "summary": summary,
        "review_history_integrity": review_history_integrity,
        "attention": attention_with_reviews,
        "entries": entries_with_reviews
    }))?;
    Ok(())
}

fn notification_audit() -> Result<(), Box<dyn Error>> {
    let config = load_project_config()?;
    let store = open_store()?;
    let intents = store.list_notification_outbox_all(&config.project_id)?;

    let mut delivery_start_count = 0usize;
    let mut delivery_completion_count = 0usize;
    let mut incomplete_delivery_count = 0usize;
    let mut review_event_count = 0usize;
    let mut requeue_event_count = 0usize;
    let mut projection_conflict_count = 0usize;
    let mut outbox_status_counts = std::collections::BTreeMap::<String, usize>::new();
    let mut review_decision_counts = std::collections::BTreeMap::<String, usize>::new();

    for intent in &intents {
        *outbox_status_counts
            .entry(intent.status.clone())
            .or_default() += 1;

        let history = store.list_notification_delivery_history(&intent.intent_id)?;
        let starts = history
            .iter()
            .map(|entry| (entry.start.start_id.as_str(), entry.start.attempt_number))
            .collect::<std::collections::HashSet<_>>();
        delivery_start_count += history.len();
        if usize::try_from(intent.attempt_count).ok() != Some(history.len()) {
            projection_conflict_count += 1;
        }
        for entry in &history {
            if entry.completion.is_some() {
                delivery_completion_count += 1;
            } else {
                incomplete_delivery_count += 1;
                let state = classify_notification_delivery_history(
                    entry,
                    NotificationDeliveryProjection {
                        status: &intent.status,
                        attempt_count: intent.attempt_count,
                        next_attempt_at_unix_seconds: intent.next_attempt_at_unix_seconds,
                        lease_until_unix_seconds: intent.lease_until_unix_seconds,
                    },
                    intent.next_attempt_at_unix_seconds,
                );
                if state == NotificationDeliveryRecoveryState::ProjectionConflict {
                    projection_conflict_count += 1;
                }
            }
        }
        let requeues = store.list_notification_requeue_events(&intent.intent_id)?;
        if let Some(latest) = history.last() {
            if let Some(completion) = &latest.completion {
                let terminal_status_matches = match (&intent.status[..], &completion.outcome) {
                    (
                        "delivered",
                        aseqs::notification::NotificationDeliveryOutcome::Delivered { .. },
                    ) => {
                        intent.delivered_at_unix_seconds
                            == Some(completion.completed_at_unix_seconds)
                    }
                    (
                        "dead_letter",
                        aseqs::notification::NotificationDeliveryOutcome::PermanentFailure {
                            ..
                        },
                    ) => true,
                    (
                        "pending",
                        aseqs::notification::NotificationDeliveryOutcome::RetryableFailure {
                            ..
                        },
                    ) => {
                        completion.retry_at_unix_seconds
                            == Some(intent.next_attempt_at_unix_seconds)
                    }
                    (
                        "pending",
                        aseqs::notification::NotificationDeliveryOutcome::PermanentFailure {
                            ..
                        },
                    ) => requeues.last().is_some_and(|event| {
                        event.prior_attempt_count == intent.attempt_count
                            && event.recorded_at_unix_seconds == intent.next_attempt_at_unix_seconds
                    }),
                    _ => false,
                };
                if !terminal_status_matches {
                    projection_conflict_count += 1;
                }
            } else if matches!(intent.status.as_str(), "delivered" | "dead_letter") {
                projection_conflict_count += 1;
            }
        }
        match intent.status.as_str() {
            "delivered"
                if intent.delivered_at_unix_seconds.is_none()
                    || intent.lease_until_unix_seconds.is_some() =>
            {
                projection_conflict_count += 1;
            }
            "dead_letter" | "pending"
                if intent.delivered_at_unix_seconds.is_some()
                    || intent.lease_until_unix_seconds.is_some() =>
            {
                projection_conflict_count += 1;
            }
            "leased"
                if intent.delivered_at_unix_seconds.is_some()
                    || intent.lease_until_unix_seconds.is_none()
                    || history.last().is_none_or(|entry| {
                        entry.completion.is_some()
                            || Some(entry.start.lease_until_unix_seconds)
                                != intent.lease_until_unix_seconds
                    }) =>
            {
                projection_conflict_count += 1;
            }
            "pending" | "leased" | "delivered" | "dead_letter" => {}
            _ => projection_conflict_count += 1,
        }

        let reviews = store.list_notification_review_events(&intent.intent_id)?;
        for review in &reviews {
            if !starts.contains(&(review.start_id.as_str(), review.attempt_number)) {
                return Err(format!(
                    "notification review target integrity check failed for event {}",
                    review.event_id
                )
                .into());
            }
            let decision = match review.decision {
                NotificationReviewDecision::Investigating => "investigating",
                NotificationReviewDecision::Deferred => "deferred",
                NotificationReviewDecision::RetryApproved => "retry_approved",
                NotificationReviewDecision::Resolved => "resolved",
            };
            *review_decision_counts
                .entry(decision.to_owned())
                .or_default() += 1;
        }
        review_event_count += reviews.len();

        requeue_event_count += requeues.len();
    }

    print_json(&serde_json::json!({
        "project_id": config.project_id,
        "integrity": {
            "status": if projection_conflict_count == 0 { "verified" } else { "issues_found" },
            "scope": "all_outbox_intents_for_project",
            "intent_count": intents.len(),
            "delivery_history": "verified",
            "review_history": "verified",
            "review_targets": "verified",
            "requeue_history": "verified",
            "outbox_projection": if projection_conflict_count == 0 { "consistent" } else { "conflicts_found" }
        },
        "summary": {
            "intent_count": intents.len(),
            "outbox_status_counts": outbox_status_counts,
            "delivery_start_count": delivery_start_count,
            "delivery_completion_count": delivery_completion_count,
            "incomplete_delivery_count": incomplete_delivery_count,
            "projection_conflict_count": projection_conflict_count,
            "review_event_count": review_event_count,
            "review_decision_counts": review_decision_counts,
            "requeue_event_count": requeue_event_count
        }
    }))?;
    Ok(())
}

fn notification_history(args: &mut impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let intent_value = required_option(args, "--intent")?;
    if args.next().is_some() {
        return Err("usage: aseqs notification history --intent <intent-id>".into());
    }
    let intent_id = ContentDigest::parse(intent_value)?;
    let store = open_store()?;
    let entries = store.list_notification_delivery_history(&intent_id)?;
    print_json(&serde_json::json!({
        "intent_id": intent_id,
        "attempt_count": entries.len(),
        "entries": entries
    }))?;
    Ok(())
}

fn notification_requeue(args: &mut impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let intent_id = ContentDigest::parse(required_option(args, "--intent")?)?;
    let event_id = required_option(args, "--event")?;
    let actor = required_option(args, "--actor")?;
    let reason = required_option(args, "--reason")?;
    let recorded_at = required_option(args, "--at")?.parse::<u64>()?;
    if args.next().is_some() {
        return Err("usage: aseqs notification requeue --intent <intent-id> --event <nre_uuid> --actor <label> --reason <text> --at <unix-seconds>".into());
    }
    let mut store = open_store()?;
    let event = store.requeue_dead_letter_notification(
        &intent_id,
        &event_id,
        &actor,
        &reason,
        recorded_at,
    )?;
    print_json(&event)?;
    Ok(())
}

fn notification_requeue_history(
    args: &mut impl Iterator<Item = String>,
) -> Result<(), Box<dyn Error>> {
    let intent_id = ContentDigest::parse(required_option(args, "--intent")?)?;
    if args.next().is_some() {
        return Err("usage: aseqs notification requeue-history --intent <intent-id>".into());
    }
    let events = open_store()?.list_notification_requeue_events(&intent_id)?;
    print_json(&serde_json::json!({ "intent_id": intent_id, "events": events }))?;
    Ok(())
}

fn notification_review(args: &mut impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let intent_id = ContentDigest::parse(required_option(args, "--intent")?)?;
    let start_id = required_option(args, "--start")?;
    let attempt_number = required_option(args, "--attempt")?.parse::<u32>()?;
    if attempt_number == 0 {
        return Err("--attempt must be a positive integer".into());
    }
    let event_id = required_option(args, "--event")?;
    let decision_value = required_option(args, "--decision")?;
    let decision = match decision_value.as_str() {
        "investigating" => NotificationReviewDecision::Investigating,
        "deferred" => NotificationReviewDecision::Deferred,
        "retry_approved" => NotificationReviewDecision::RetryApproved,
        "resolved" => NotificationReviewDecision::Resolved,
        _ => {
            return Err(
                "--decision must be investigating, deferred, retry_approved, or resolved".into(),
            );
        }
    };
    let actor = required_option(args, "--actor")?;
    let reason = required_option(args, "--reason")?;
    let recorded_at_unix_seconds = required_option(args, "--at")?.parse::<u64>()?;
    if args.next().is_some() {
        return Err("usage: aseqs notification review --intent <digest> --start <nst_uuid> --attempt <positive-integer> --event <nrv_uuid> --decision <investigating|deferred|retry_approved|resolved> --actor <label> --reason <text> --at <unix-seconds>".into());
    }

    let request = NotificationReviewRequest {
        intent_id,
        start_id,
        attempt_number,
        event_id,
        decision,
        actor,
        reason,
        recorded_at_unix_seconds,
    };
    let event = open_store()?.record_notification_review_event(request)?;
    print_json(&event)?;
    Ok(())
}

fn notification_review_history(
    args: &mut impl Iterator<Item = String>,
) -> Result<(), Box<dyn Error>> {
    let intent_id = ContentDigest::parse(required_option(args, "--intent")?)?;
    if args.next().is_some() {
        return Err("usage: aseqs notification review-history --intent <intent-id>".into());
    }
    let events = open_store()?.list_notification_review_events(&intent_id)?;
    print_json(&serde_json::json!({
        "intent_id": intent_id,
        "event_count": events.len(),
        "events": events
    }))?;
    Ok(())
}

fn incident_list() -> Result<(), Box<dyn Error>> {
    let config = load_project_config()?;
    let store = open_store()?;
    print_json(&store.list_incidents(&config.project_id)?)?;
    Ok(())
}

fn incident_history(args: &mut impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let incident_id = required_option(args, "--incident")?;
    if args.next().is_some() {
        return Err("usage: aseqs incident history --incident <incident-id>".into());
    }
    validate_prefixed_uuid(&incident_id, "inc")?;
    let store = open_store()?;
    let projection = store
        .load_incident(&incident_id)?
        .ok_or_else(|| format!("incident not found: {incident_id}"))?;
    let events = store.load_incident_events(&incident_id)?;
    print_json(&serde_json::json!({
        "projection": projection,
        "events": events
    }))?;
    Ok(())
}

fn incident_transition(
    args: &mut impl Iterator<Item = String>,
    transition: IncidentTransition,
) -> Result<(), Box<dyn Error>> {
    let incident_id = required_option(args, "--incident")?;
    validate_prefixed_uuid(&incident_id, "inc")?;
    let actor = required_option(args, "--actor")?;
    if actor.trim().is_empty() {
        return Err("--actor must not be empty".into());
    }
    let action = match transition {
        IncidentTransition::Acknowledge => {
            let note = required_option(args, "--note")?;
            if note.trim().is_empty() {
                return Err("--note must not be empty".into());
            }
            IncidentEventAction::Acknowledged { actor, note }
        }
        IncidentTransition::Resolve => {
            let resolution = required_option(args, "--resolution")?;
            if resolution.trim().is_empty() {
                return Err("--resolution must not be empty".into());
            }
            IncidentEventAction::Resolved { actor, resolution }
        }
        IncidentTransition::Reopen => {
            let reason = required_option(args, "--reason")?;
            if reason.trim().is_empty() {
                return Err("--reason must not be empty".into());
            }
            IncidentEventAction::Reopened { actor, reason }
        }
    };
    if args.next().is_some() {
        return Err("unexpected argument; run 'aseqs help' for usage".into());
    }

    let mut store = open_store()?;
    let projection = store
        .load_incident(&incident_id)?
        .ok_or_else(|| format!("incident not found: {incident_id}"))?;
    let event = IncidentEvent {
        event_id: format!("iev_{}", uuid::Uuid::now_v7()),
        incident_id,
        project_id: projection.project_id.clone(),
        alert_fingerprint: projection.alert_fingerprint.clone(),
        action,
    };
    let updated = store.append_incident_event(&event, &projection.alert)?;
    print_json(&updated)?;
    Ok(())
}

fn incident_sync(args: &mut impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let mut limit = 20usize;
    let mut limit_seen = false;
    let mut history_seen = false;
    let mut policy_path = None;
    while let Some(option) = args.next() {
        match option.as_str() {
            "--history" if !history_seen => history_seen = true,
            "--limit" if !limit_seen => {
                limit_seen = true;
                limit = args.next().ok_or("missing value for --limit")?.parse()?;
            }
            "--policy" if policy_path.is_none() => {
                policy_path = Some(args.next().ok_or("missing value for --policy")?);
            }
            _ => return Err(format!("unexpected or duplicate option: {option}").into()),
        }
    }
    if !history_seen {
        return Err("usage: aseqs incident sync --history [--limit <2..1000>] [--policy <alert-policy.json>]".into());
    }
    if !(2..=1000).contains(&limit) {
        return Err("assessment history limit must be between 2 and 1000".into());
    }

    let config = load_project_config()?;
    let mut store = open_store()?;
    let assessment_ids = store.list_assessment_ids(&config.project_id, limit)?;
    if assessment_ids.len() < 2 {
        return Err(format!(
            "project history contains only {} assessment(s); at least two are required",
            assessment_ids.len()
        )
        .into());
    }
    let snapshots = assessment_ids
        .iter()
        .map(|id| store.load_assessment_comparison_snapshot(id))
        .collect::<Result<Vec<_>, _>>()?;
    let trend = analyze_quality_trend(&snapshots)?;
    let policy = match policy_path {
        Some(path) => read_json::<QualityAlertPolicy>(path)?,
        None => QualityAlertPolicy::default(),
    };
    let alerts = evaluate_quality_alerts(&trend, &policy)?;
    let incidents = store.list_incidents(&config.project_id)?;
    let matches = match_alerts_to_incidents(&alerts, &incidents)?;
    let by_id = incidents
        .iter()
        .map(|incident| (incident.incident_id.as_str(), incident))
        .collect::<std::collections::BTreeMap<_, _>>();
    let trend_digest = canonical_digest(&serde_json::json!({
        "assessment_ids": assessment_ids,
        "alert_policy": policy
    }))?;
    let observed_at_unix_seconds = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

    let mut opened = Vec::new();
    let mut reopened = Vec::new();
    let mut already_active = Vec::new();
    let mut new_observations = Vec::new();
    let mut duplicate_observations = Vec::new();
    for (alert, matched_id) in matches {
        let (incident_id, action) = match matched_id {
            None => (
                format!("inc_{}", uuid::Uuid::now_v7()),
                Some(IncidentEventAction::Opened),
            ),
            Some(incident_id) => {
                let existing = by_id
                    .get(incident_id.as_str())
                    .ok_or("matched incident disappeared from the loaded snapshot")?;
                if existing.status == IncidentStatus::Resolved {
                    (
                        incident_id,
                        Some(IncidentEventAction::Reopened {
                            actor: "aseqs-cli".to_owned(),
                            reason: "alert observed again during incident synchronization"
                                .to_owned(),
                        }),
                    )
                } else {
                    already_active.push(incident_id.clone());
                    (incident_id, None)
                }
            }
        };

        if let Some(action) = action {
            let event = IncidentEvent {
                event_id: format!("iev_{}", uuid::Uuid::now_v7()),
                incident_id: incident_id.clone(),
                project_id: config.project_id.clone(),
                alert_fingerprint: alert_fingerprint(&alert)?,
                action,
            };
            store.append_incident_event(&event, &alert)?;
            if event.action == IncidentEventAction::Opened {
                opened.push(incident_id.clone());
            } else {
                reopened.push(incident_id.clone());
            }
        }

        let observation = QualityAlertObservation {
            observation_id: format!("aob_{}", uuid::Uuid::now_v7()),
            project_id: config.project_id.clone(),
            alert_fingerprint: alert_fingerprint(&alert)?,
            trend_digest: trend_digest.clone(),
            assessment_ids: assessment_ids.clone(),
            alert_policy: policy.clone(),
            observed_at_unix_seconds,
            alert,
            incident_id: Some(incident_id),
        };
        let (stored, created) = store.record_alert_observation(&observation)?;
        if created {
            new_observations.push(stored.observation_id);
        } else {
            duplicate_observations.push(stored.observation_id);
        }
    }

    print_json(&serde_json::json!({
        "assessment_ids": assessment_ids,
        "alert_count": alerts.len(),
        "alerts": alerts,
        "opened_incidents": opened,
        "reopened_incidents": reopened,
        "already_active_incidents": already_active,
        "new_observations": new_observations,
        "duplicate_observations": duplicate_observations
    }))?;
    Ok(())
}

fn incident_observations(args: &mut impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let mut limit = 50usize;
    let mut limit_seen = false;
    while let Some(option) = args.next() {
        match option.as_str() {
            "--limit" if !limit_seen => {
                limit_seen = true;
                limit = args.next().ok_or("missing value for --limit")?.parse()?;
            }
            _ => return Err(format!("unexpected or duplicate option: {option}").into()),
        }
    }
    let config = load_project_config()?;
    let store = open_store()?;
    print_json(&store.list_alert_observations(&config.project_id, limit)?)?;
    Ok(())
}

fn assess(
    revision_value: &str,
    policy_path: &str,
    evidence_path: &str,
    output_path: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    let config = load_project_config()?;
    let revision_id = RevisionId::parse(revision_value.to_owned())?;
    let policy: Policy = read_json(policy_path)?;
    policy.validate()?;
    let evidence: Vec<Evidence> = read_json(evidence_path)?;

    let mut store = open_store()?;
    if !store.has_revision(&config.project_id, &revision_id)? {
        return Err(format!(
            "revision {} is not registered for this project",
            revision_id.as_str()
        )
        .into());
    }
    let source = store
        .load_revision_source(&config.project_id, &revision_id)?
        .ok_or_else(|| {
            format!(
                "revision {} has no captured source identity; run 'aseqs revision capture'",
                revision_id.as_str()
            )
        })?;
    let materialization_digest = store
        .load_revision_materialization_digest(&config.project_id, &revision_id)?
        .ok_or_else(|| {
            format!(
                "revision {} has no immutable source materialization; recapture it",
                revision_id.as_str()
            )
        })?;
    let artifacts = ArtifactStore::open(Path::new(STATE_DIR).join(ARTIFACT_DIR))?;
    let manifest = load_verified_materialization(&artifacts, &materialization_digest)?;
    if manifest.head_commit != source.source.head_commit
        || manifest.workspace_digest != source.source.workspace_digest
    {
        return Err("revision materialization does not match its captured source identity".into());
    }
    let mut combined_evidence = store.load_evidence(&config.project_id)?;
    for item in &evidence {
        if item.project_id != config.project_id {
            return Err(format!("evidence {} belongs to a different project", item.id).into());
        }
        combined_evidence.push(item.clone());
    }
    validate_evidence_set(&combined_evidence)?;

    for item in &evidence {
        store.append_evidence(item)?;
    }

    let project_evidence = store.load_evidence(&config.project_id)?;
    let assessment_id = format!("ast_{}", uuid::Uuid::now_v7());
    let stored = store.assess_and_store_materialized(
        &assessment_id,
        &policy,
        &config.project_id,
        &revision_id,
        &materialization_digest,
        &project_evidence,
    )?;

    if let Some(path) = output_path {
        write_json(Path::new(path), &stored)?;
    } else {
        print_json(&stored)?;
    }
    Ok(())
}

fn compare(before_id: &str, after_id: &str) -> Result<(), Box<dyn Error>> {
    let store = open_store()?;
    let before = store.load_assessment_comparison_snapshot(before_id)?;
    let after = store.load_assessment_comparison_snapshot(after_id)?;
    let explanation = explain_assessment_change(&before, &after);
    print_json(&explanation)?;
    Ok(())
}

fn trend(assessment_ids: &[String]) -> Result<(), Box<dyn Error>> {
    let store = open_store()?;
    let snapshots = assessment_ids
        .iter()
        .map(|id| store.load_assessment_comparison_snapshot(id))
        .collect::<Result<Vec<_>, _>>()?;
    let trend = analyze_quality_trend(&snapshots)?;
    print_json(&trend)?;
    Ok(())
}

fn trend_history(limit: usize) -> Result<(), Box<dyn Error>> {
    if !(2..=1000).contains(&limit) {
        return Err("assessment history limit must be between 2 and 1000".into());
    }
    let config = load_project_config()?;
    let store = open_store()?;
    let assessment_ids = store.list_assessment_ids(&config.project_id, limit)?;
    if assessment_ids.len() < 2 {
        return Err(format!(
            "project history contains only {} assessment(s); at least two are required",
            assessment_ids.len()
        )
        .into());
    }
    trend(&assessment_ids)
}

fn report(assessment_id: &str) -> Result<(), Box<dyn Error>> {
    let stored = open_store()?.load_assessment(assessment_id)?;
    print_json(&stored)?;
    Ok(())
}

fn load_project_config() -> Result<ProjectConfig, Box<dyn Error>> {
    let config: ProjectConfig = read_json(Path::new(STATE_DIR).join(PROJECT_FILE))?;
    if config.schema_version != 1 {
        return Err(format!(
            "unsupported project config schema version {}",
            config.schema_version
        )
        .into());
    }
    Ok(config)
}

fn open_store() -> Result<SqliteStore, Box<dyn Error>> {
    Ok(SqliteStore::open(Path::new(STATE_DIR).join(DATABASE_FILE))?)
}

fn read_json<T: for<'de> Deserialize<'de>>(path: impl AsRef<Path>) -> Result<T, Box<dyn Error>> {
    let bytes = fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<(), Box<dyn Error>> {
    let bytes = serde_json::to_vec_pretty(value)?;
    fs::write(path, bytes)?;
    Ok(())
}

fn print_json(value: &impl Serialize) -> Result<(), Box<dyn Error>> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn print_help() {
    println!(
        r#"ASEQS — evidence-backed software quality assessment

USAGE:
  aseqs init
  aseqs revision add
  aseqs revision capture
  aseqs revision materialize --revision <revision-id> --destination <new-directory>
  aseqs verifier run --revision <revision-id> --spec <verifier.json> --activity <activity-id> --obligation <obligation-id>...
  aseqs verifier plan --revision <revision-id> --plan <plan.json>
  aseqs verifier history --run <plan-run-id>
  aseqs verifier recover --run <plan-run-id> --reason <reason>
  aseqs assess --revision <revision-id> --policy <policy.json> --evidence <evidence.json> [--out <report.json>]
  aseqs report <assessment-id>
  aseqs compare <before-assessment-id> <after-assessment-id>
  aseqs trend <assessment-id> <assessment-id>...\n  aseqs trend --history [--limit <2..1000>]
  aseqs incident list
  aseqs incident history --incident <incident-id>
  aseqs incident acknowledge --incident <id> --actor <label> --note <text>
  aseqs incident resolve --incident <id> --actor <label> --resolution <text>
  aseqs incident reopen --incident <id> --actor <label> --reason <text>
  aseqs incident sync --history [--limit <2..1000>] [--policy <alert-policy.json>]
  aseqs incident observations [--limit <1..1000>]
  aseqs notification validate-config --config <notification-runtime.json>\n  aseqs notification outbox [--limit <1..1000>]
  aseqs notification recovery --at <unix-seconds> [--limit <1..1000>] [--stale-after-seconds <seconds>]
  aseqs notification history --intent <intent-id>
  aseqs notification requeue --intent <intent-id> --event <nre_uuid> --actor <label> --reason <text> --at <unix-seconds>
  aseqs notification requeue-history --intent <intent-id>
  aseqs help

The project database and artifact store are created under .aseqs/.
revision capture requires a Git repository root and records a workspace snapshot.
verifier run and verifier plan execute only against the revision's CAS-reconstructed source materialization.
verifier history displays the append-only ledger for a plan run.
verifier recover records an interruption checkpoint; it never resumes or replays verifiers.\nnotification outbox lists secret-free delivery state and verifies persisted intent digests.\nnotification recovery classifies unresolved delivery starts against the current outbox projection; --at supplies the evaluation time explicitly. --stale-after-seconds (default 300) marks old expired leases, due retries, superseded unknowns, and projection conflicts for operator review. Expired leases are not proof of delivery failure.\nnotification requeue is an explicit, audited dead-letter recovery action; --at is caller-supplied Unix time and --event makes retries idempotent.\nnotification requeue-history displays the append-only operator requeue audit.
compare reports policy, evidence, gate, obligation, and source changes between two persisted assessments.
trend analyzes an explicitly ordered history of persisted assessments; --history selects the latest project assessments automatically.
incident sync derives alerts from persisted assessment history, opens or reopens matching incidents, and records idempotent alert observations; actor labels are not authenticated.
incident observations lists the append-only observation history.
Incident event history is append-only and status is derived from validated events.
Verifier specs and plans are JSON files; verifier processes are not OS-sandboxed."#
    );
}
