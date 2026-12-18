use aseqs::{ArtifactRetirementState, ArtifactStore, SqliteStore};
use uuid::Uuid;

#[test]
fn ledger_gc_execution_rejects_approval_at_exact_expiry_boundary() {
    let root = std::env::temp_dir().join(format!("aseqs-expiry-boundary-{}", Uuid::now_v7()));
    let artifacts = ArtifactStore::open(&root).unwrap();
    let mut store = SqliteStore::open_in_memory().unwrap();

    let digest = artifacts.put(b"expiry boundary candidate").unwrap();
    let lifecycle = artifacts.lock_shared().unwrap();
    let cutoff = artifacts
        .modified_unix_seconds_with_lock(&lifecycle, &digest)
        .unwrap();
    drop(lifecycle);

    let plan = store.plan_artifact_gc(&artifacts, cutoff).unwrap();
    let approval = store
        .approve_artifact_gc_candidate(
            &artifacts,
            &plan,
            &digest,
            "test-operator",
            "verify expiry boundary",
            10,
            Some(100),
        )
        .unwrap();

    let result = store.execute_artifact_gc_approval(
        &artifacts,
        &approval.approval_id,
        100,
        101,
        "must not execute at expiry",
    );

    assert!(result.is_err(), "expiry is exclusive at the exact boundary");
    assert!(
        artifacts.object_path(&digest).unwrap().is_file(),
        "expired approval must not remove the CAS object"
    );
    assert!(
        store.load_artifact_retirement_events(&digest).unwrap().is_empty(),
        "rejected execution must not persist retirement intent"
    );
    assert_eq!(
        store
            .validate_artifact_gc_approval(&artifacts, &approval.approval_id, 99)
            .unwrap()
            .action,
        aseqs::ArtifactGcApprovalAction::Approved
    );
    assert_eq!(
        store
            .load_artifact_retirement_events(&digest)
            .unwrap()
            .last()
            .map(|event| event.state),
        None::<ArtifactRetirementState>
    );

    std::fs::remove_dir_all(root).unwrap();
}
