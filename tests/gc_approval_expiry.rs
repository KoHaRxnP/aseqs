use aseqs::{ArtifactGcApprovalAction, ArtifactStore, SqliteStore};
use uuid::Uuid;

#[test]
fn ledger_gc_execution_rejects_approval_at_exact_expiry_boundary() {
    let root = std::env::temp_dir().join(format!("aseqs-expiry-boundary-{}", Uuid::now_v7()));
    let artifacts = ArtifactStore::open(&root).unwrap();
    let mut store = SqliteStore::open_in_memory().unwrap();

    let digest = artifacts.put(b"expiry boundary candidate").unwrap();
    let plan = store.plan_artifact_gc(&artifacts, 2_000_000_000).unwrap();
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
        store
            .load_artifact_retirement_events(&digest)
            .unwrap()
            .is_empty(),
        "rejected execution must not persist retirement intent"
    );
    assert_eq!(
        store
            .validate_artifact_gc_approval(&artifacts, &approval.approval_id, 99)
            .unwrap()
            .action,
        ArtifactGcApprovalAction::Approved
    );

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn ledger_gc_execution_rejects_revoked_approval_without_retirement_intent() {
    let root = std::env::temp_dir().join(format!("aseqs-revoked-approval-{}", Uuid::now_v7()));
    let artifacts = ArtifactStore::open(&root).unwrap();
    let mut store = SqliteStore::open_in_memory().unwrap();

    let digest = artifacts.put(b"revoked approval candidate").unwrap();
    let plan = store.plan_artifact_gc(&artifacts, 2_000_000_000).unwrap();
    let approval = store
        .approve_artifact_gc_candidate(
            &artifacts,
            &plan,
            &digest,
            "test-operator",
            "approve before cancellation",
            10,
            None,
        )
        .unwrap();
    store
        .revoke_artifact_gc_approval(
            &approval.approval_id,
            "test-operator",
            "cancel before execution",
            20,
        )
        .unwrap();

    let result = store.execute_artifact_gc_approval(
        &artifacts,
        &approval.approval_id,
        30,
        31,
        "must not execute revoked approval",
    );

    assert!(
        result.is_err(),
        "revoked approval must not authorize deletion"
    );
    assert!(
        artifacts.object_path(&digest).unwrap().is_file(),
        "revocation must leave the CAS object intact"
    );
    assert!(
        store
            .load_artifact_retirement_events(&digest)
            .unwrap()
            .is_empty(),
        "rejected execution must not create retirement intent"
    );

    let history = store
        .load_artifact_gc_approval_events(&approval.approval_id)
        .unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].action, ArtifactGcApprovalAction::Approved);
    assert_eq!(history[1].action, ArtifactGcApprovalAction::Revoked);

    std::fs::remove_dir_all(root).unwrap();
}
