use std::{fs, process::Command};

use aseqs::{
    GatePolicy, IndependenceLevel, ObligationPolicy, Policy, ProjectId, RevisionId, SqliteStore,
    StoreError, assessment_input_digest_with_source, canonical_digest, capture_source,
};

fn git(directory: &std::path::Path, args: &[&str]) {
    let output = Command::new("git")
        .args(args)
        .current_dir(directory)
        .output()
        .expect("Git should be available in CI");
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn initialized_repository() -> std::path::PathBuf {
    let directory = std::env::temp_dir().join(format!("aseqs-source-{}", uuid::Uuid::now_v7()));
    fs::create_dir_all(&directory).expect("temporary repository should be created");
    git(&directory, &["init", "-q"]);
    git(&directory, &["config", "user.name", "ASEQS Test"]);
    git(
        &directory,
        &["config", "user.email", "aseqs-test@example.invalid"],
    );
    fs::write(directory.join(".gitignore"), "ignored.txt\n").expect("gitignore should be written");
    fs::write(directory.join("tracked.txt"), "initial\n").expect("tracked file should be written");
    git(&directory, &["add", ".gitignore", "tracked.txt"]);
    git(&directory, &["commit", "-qm", "initial"]);
    directory
}

#[test]
fn snapshot_is_stable_and_tracks_worktree_content() {
    let directory = initialized_repository();

    let first = capture_source(&directory).expect("clean repository should be captured");
    let repeated = capture_source(&directory).expect("same repository should be recaptured");
    assert_eq!(first.workspace_digest, repeated.workspace_digest);
    assert!(!first.dirty);
    assert_eq!(first.entry_count, 2);

    fs::write(directory.join("ignored.txt"), "ignored data\n")
        .expect("ignored file should be written");
    let with_ignored = capture_source(&directory).expect("ignored files should be excluded");
    assert_eq!(first.workspace_digest, with_ignored.workspace_digest);
    assert!(!with_ignored.dirty);

    fs::write(directory.join("tracked.txt"), "modified\n")
        .expect("tracked file should be modified");
    let modified = capture_source(&directory).expect("modified worktree should be captured");
    assert!(modified.dirty);
    assert_ne!(first.workspace_digest, modified.workspace_digest);

    fs::remove_dir_all(directory).expect("temporary repository should be removed");
}

#[test]
fn snapshot_includes_non_ignored_untracked_files() {
    let directory = initialized_repository();
    let clean = capture_source(&directory).expect("clean repository should be captured");

    fs::write(directory.join("new.txt"), "untracked content\n")
        .expect("untracked file should be written");
    let with_untracked = capture_source(&directory).expect("untracked file should be captured");

    assert!(with_untracked.dirty);
    assert_eq!(with_untracked.entry_count, clean.entry_count + 1);
    assert_ne!(with_untracked.workspace_digest, clean.workspace_digest);

    fs::remove_dir_all(directory).expect("temporary repository should be removed");
}

#[test]
fn captured_source_is_persisted_immutably_per_revision() {
    let directory = initialized_repository();
    let source = capture_source(&directory).expect("repository should be captured");
    let project_id = ProjectId::parse(format!("prj_{}", uuid::Uuid::now_v7())).unwrap();
    let revision_id = RevisionId::parse(format!("rev_{}", uuid::Uuid::now_v7())).unwrap();
    let mut store = SqliteStore::open_in_memory().expect("store should open");
    store
        .create_project(&project_id)
        .expect("project should be created");

    let stored = store
        .register_captured_revision(&project_id, &revision_id, &source)
        .expect("captured revision should be registered");
    assert_eq!(stored.source, source);
    let loaded = store
        .load_revision_source(&project_id, &revision_id)
        .expect("source should load")
        .expect("source record should exist");
    assert_eq!(loaded.payload_digest, stored.payload_digest);

    fs::write(directory.join("tracked.txt"), "changed after capture\n")
        .expect("tracked file should change");
    let changed = capture_source(&directory).expect("changed repository should be captured");
    let conflict = store.register_revision_source(&project_id, &revision_id, &changed);
    assert!(matches!(
        conflict,
        Err(StoreError::RevisionSourceConflict(_))
    ));

    fs::remove_dir_all(directory).expect("temporary repository should be removed");
}

#[test]
fn assessments_are_bound_to_the_exact_captured_source_digest() {
    let directory = initialized_repository();
    let source = capture_source(&directory).expect("repository should be captured");
    let project_id = ProjectId::parse(format!("prj_{}", uuid::Uuid::now_v7())).unwrap();
    let revision_id = RevisionId::parse(format!("rev_{}", uuid::Uuid::now_v7())).unwrap();
    let policy = Policy {
        id: format!("pol_{}", uuid::Uuid::now_v7()),
        gates: vec![GatePolicy {
            id: format!("gat_{}", uuid::Uuid::now_v7()),
            obligations: vec![ObligationPolicy {
                id: format!("req_{}", uuid::Uuid::now_v7()),
                allowed_activity_ids: vec![format!("act_{}", uuid::Uuid::now_v7())],
                minimum_independence: IndependenceLevel::SelfCheck,
                require_current_revision: true,
            }],
        }],
    };
    let assessment_id = format!("ast_{}", uuid::Uuid::now_v7());
    let mut store = SqliteStore::open_in_memory().expect("store should open");
    store.create_project(&project_id).expect("project should be created");
    store
        .register_captured_revision(&project_id, &revision_id, &source)
        .expect("captured revision should be registered");

    let stored = store.assess_and_store_bound(
        &assessment_id,
        &policy,
        &project_id,
        &revision_id,
        &[],
    )
        .expect("assessment should persist with source binding");
    let source_digest = store
        .load_revision_source(&project_id, &revision_id)
        .unwrap()
        .unwrap()
        .payload_digest;
    assert_eq!(stored.source_digest.as_ref(), Some(&source_digest));

    let loaded = store
        .load_assessment(&assessment_id)
        .expect("source-bound assessment should load");
    assert_eq!(loaded.source_digest, stored.source_digest);
    assert_eq!(loaded.input_digest, stored.input_digest);

    fs::write(directory.join("tracked.txt"), "changed after assessment\n")
        .expect("tracked file should change");
    let changed_source = capture_source(&directory).expect("changed source should be captured");
    let changed_source_digest = canonical_digest(&changed_source).unwrap();
    let changed_input_digest = assessment_input_digest_with_source(
        &policy,
        &project_id,
        &revision_id,
        &changed_source_digest,
        &[],
    )
    .unwrap();
    assert_ne!(changed_input_digest, stored.input_digest);

    fs::remove_dir_all(directory).expect("temporary repository should be removed");
}
