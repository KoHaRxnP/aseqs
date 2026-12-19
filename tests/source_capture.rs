use std::{fs, process::Command};

use aseqs::{
    ArtifactStore, GatePolicy, IndependenceLevel, ObligationPolicy, Policy, ProjectId, RevisionId,
    SqliteStore, StoreError, assessment_input_digest_with_source, canonical_digest, capture_source,
    capture_source_materialized, load_verified_materialization,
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
    store
        .create_project(&project_id)
        .expect("project should be created");
    store
        .register_captured_revision(&project_id, &revision_id, &source)
        .expect("captured revision should be registered");

    let stored = store
        .assess_and_store_bound(&assessment_id, &policy, &project_id, &revision_id, &[])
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

#[test]
fn materialized_capture_persists_exact_file_bytes_and_verifies_from_cas() {
    let directory = initialized_repository();
    fs::write(directory.join("tracked.txt"), b"exact source bytes\0\xff")
        .expect("binary source file should be written");
    let artifacts_path = directory.with_extension("aseqs-test-artifacts");
    let artifacts = ArtifactStore::open(&artifacts_path).unwrap();

    let (snapshot, manifest_digest) =
        capture_source_materialized(&directory, &artifacts).expect("source should materialize");
    let manifest = load_verified_materialization(&artifacts, &manifest_digest)
        .expect("manifest and all content objects should verify");
    assert_eq!(snapshot.workspace_digest, manifest.workspace_digest);
    assert_eq!(snapshot.head_commit, manifest.head_commit);

    let entry = manifest
        .entries
        .iter()
        .find(|entry| entry.path == "tracked.txt")
        .expect("tracked source entry should be present");
    let content_digest = entry.content_digest.as_ref().unwrap();
    assert_eq!(
        artifacts.get(content_digest).unwrap(),
        b"exact source bytes\0\xff"
    );
    assert_eq!(entry.byte_length, b"exact source bytes\0\xff".len() as u64);

    fs::remove_dir_all(directory).expect("temporary repository should be removed");
    fs::remove_dir_all(artifacts_path).expect("artifact store should be removed");
}

#[cfg(unix)]
#[test]
fn materialized_capture_persists_symlink_target_bytes() {
    use std::os::unix::fs::symlink;

    let directory = initialized_repository();
    symlink("tracked.txt", directory.join("tracked-link")).expect("symlink should be created");
    let artifacts_path = directory.with_extension("aseqs-test-artifacts");
    let artifacts = ArtifactStore::open(&artifacts_path).unwrap();

    let (_, manifest_digest) =
        capture_source_materialized(&directory, &artifacts).expect("source should materialize");
    let manifest = load_verified_materialization(&artifacts, &manifest_digest).unwrap();
    let link = manifest
        .entries
        .iter()
        .find(|entry| entry.path == "tracked-link")
        .expect("symlink entry should be present");
    assert_eq!(link.kind, aseqs::MaterializedEntryKind::Symlink);
    assert_eq!(
        artifacts
            .get(link.content_digest.as_ref().unwrap())
            .unwrap(),
        b"tracked.txt"
    );

    fs::remove_dir_all(directory).expect("temporary repository should be removed");
    fs::remove_dir_all(artifacts_path).expect("artifact store should be removed");
}

#[cfg(unix)]
#[test]
fn materialized_capture_preserves_executable_representation() {
    use std::os::unix::fs::PermissionsExt;

    let directory = initialized_repository();
    let executable = directory.join("tracked.txt");
    let mut permissions = fs::metadata(&executable).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&executable, permissions).unwrap();

    let artifacts_path = directory.with_extension("aseqs-executable-artifacts");
    let artifacts = ArtifactStore::open(&artifacts_path).unwrap();
    let (_, manifest_digest) =
        capture_source_materialized(&directory, &artifacts).expect("source should materialize");
    let manifest = load_verified_materialization(&artifacts, &manifest_digest).unwrap();
    let entry = manifest
        .entries
        .iter()
        .find(|entry| entry.path == "tracked.txt")
        .unwrap();
    assert!(entry.executable);

    fs::remove_dir_all(directory).unwrap();
    fs::remove_dir_all(artifacts_path).unwrap();
}

#[test]
fn materialized_capture_recurses_into_pinned_submodules_and_binds_revision() {
    let parent = initialized_repository();
    let child = initialized_repository();
    add_submodule(&parent, &child, "modules/child");
    let artifacts_path = parent.with_extension("aseqs-artifacts");
    let artifacts = ArtifactStore::open(&artifacts_path).unwrap();

    let (snapshot, manifest_digest) =
        capture_source_materialized(&parent, &artifacts).expect("tree should materialize");
    let manifest = load_verified_materialization(&artifacts, &manifest_digest).unwrap();
    let gitlink = manifest
        .entries
        .iter()
        .find(|entry| entry.path == "modules/child")
        .expect("parent manifest should contain gitlink");
    assert_eq!(gitlink.kind, aseqs::MaterializedEntryKind::Gitlink);
    let child_head = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&child)
        .output()
        .unwrap();
    let child_head = String::from_utf8(child_head.stdout).unwrap();
    assert_eq!(gitlink.gitlink_commit.as_deref(), Some(child_head.trim()));
    assert!(
        manifest
            .entries
            .iter()
            .any(|entry| entry.path == "modules/child/tracked.txt")
    );

    let project_id = ProjectId::parse(format!("prj_{}", uuid::Uuid::now_v7())).unwrap();
    let revision_id = RevisionId::parse(format!("rev_{}", uuid::Uuid::now_v7())).unwrap();
    let mut store = SqliteStore::open_in_memory().unwrap();
    store.create_project(&project_id).unwrap();
    store
        .register_captured_revision_materialized(
            &artifacts,
            &project_id,
            &revision_id,
            &snapshot,
            &manifest_digest,
        )
        .expect("revision, source, and materialization should commit atomically");
    assert_eq!(
        store
            .load_revision_materialization_digest(&project_id, &revision_id)
            .unwrap(),
        Some(manifest_digest)
    );

    fs::remove_dir_all(parent).expect("parent repository should be removed");
    fs::remove_dir_all(child).expect("child repository should be removed");
    fs::remove_dir_all(artifacts_path).expect("artifact store should be removed");
}

fn run_git_allow_file(directory: &std::path::Path, args: &[&str]) {
    let output = Command::new("git")
        .args(["-c", "protocol.file.allow=always"])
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

fn add_submodule(parent: &std::path::Path, child: &std::path::Path, path: &str) {
    let child_url = child.to_str().expect("temporary path should be UTF-8");
    run_git_allow_file(parent, &["submodule", "add", child_url, path]);
    git(parent, &["add", ".gitmodules", path]);
    git(parent, &["commit", "-qm", "add submodule"]);
    run_git_allow_file(parent, &["submodule", "update", "--init", "--recursive"]);
}

#[test]
fn initialized_submodule_is_captured_and_nested_changes_are_visible() {
    let parent = initialized_repository();
    let child = initialized_repository();
    add_submodule(&parent, &child, "modules/child");

    let clean = capture_source(&parent).expect("initialized clean submodule should be captured");
    assert!(!clean.dirty);

    fs::write(
        parent.join("modules/child/tracked.txt"),
        "changed in submodule\n",
    )
    .expect("submodule tracked file should change");
    let modified = capture_source(&parent).expect("dirty submodule should be captured");
    assert!(modified.dirty);
    assert_ne!(clean.workspace_digest, modified.workspace_digest);

    fs::write(
        parent.join("modules/child/new.txt"),
        "untracked nested input\n",
    )
    .expect("submodule untracked file should be written");
    let with_untracked =
        capture_source(&parent).expect("untracked submodule file should be captured");
    assert!(with_untracked.dirty);
    assert_ne!(modified.workspace_digest, with_untracked.workspace_digest);

    fs::remove_dir_all(parent).expect("parent repository should be removed");
    fs::remove_dir_all(child).expect("child repository should be removed");
}

#[test]
fn uninitialized_and_mismatched_submodules_fail_closed() {
    let parent = initialized_repository();
    let child = initialized_repository();
    add_submodule(&parent, &child, "modules/child");

    fs::remove_dir_all(parent.join("modules/child"))
        .expect("submodule worktree should be deinitialized");
    let uninitialized = capture_source(&parent);
    assert!(uninitialized.is_err());

    run_git_allow_file(
        &parent,
        &["submodule", "update", "--init", "--", "modules/child"],
    );
    let child_worktree = parent.join("modules/child");
    git(&child_worktree, &["config", "user.name", "ASEQS Test"]);
    git(
        &child_worktree,
        &["config", "user.email", "aseqs-test@example.invalid"],
    );
    fs::write(child_worktree.join("second.txt"), "second commit\\n")
        .expect("second submodule commit should be prepared");
    git(&child_worktree, &["add", "second.txt"]);
    git(
        &child_worktree,
        &["commit", "-qm", "second submodule commit"],
    );
    let mismatch = capture_source(&parent);
    assert!(mismatch.is_err());

    fs::remove_dir_all(parent).expect("parent repository should be removed");
    fs::remove_dir_all(child).expect("child repository should be removed");
}

#[test]
fn nested_submodules_are_captured_recursively() {
    let parent = initialized_repository();
    let child = initialized_repository();
    let nested = initialized_repository();
    add_submodule(&child, &nested, "nested/dependency");
    add_submodule(&parent, &child, "modules/child");

    let snapshot = capture_source(&parent).expect("nested submodules should be captured");
    assert_eq!(snapshot.entry_count, 2 + 1 + 2 + 1 + 2 + 2);

    fs::write(
        parent.join("modules/child/nested/dependency/tracked.txt"),
        "nested modification\n",
    )
    .expect("nested submodule should be modified");
    let changed = capture_source(&parent).expect("nested dirty state should be captured");
    assert!(changed.dirty);
    assert_ne!(snapshot.workspace_digest, changed.workspace_digest);

    fs::remove_dir_all(parent).expect("parent repository should be removed");
    fs::remove_dir_all(child).expect("child repository should be removed");
    fs::remove_dir_all(nested).expect("nested repository should be removed");
}

#[cfg(unix)]
#[test]
fn submodule_worktree_symlink_cannot_escape_its_pinned_path() {
    use std::os::unix::fs::symlink;

    let parent = initialized_repository();
    let child = initialized_repository();
    add_submodule(&parent, &child, "modules/child");

    let submodule_path = parent.join("modules/child");
    fs::remove_dir_all(&submodule_path).expect("submodule worktree should be removed");
    symlink(&child, &submodule_path).expect("external worktree symlink should be created");

    assert!(capture_source(&parent).is_err());

    fs::remove_dir_all(parent).expect("parent repository should be removed");
    fs::remove_dir_all(child).expect("child repository should be removed");
}

#[test]
fn git_lfs_pointer_is_counted_as_unresolved_without_hydration() {
    let directory = initialized_repository();
    let oid = "a".repeat(64);
    let extension_oid = "b".repeat(64);
    let pointer = format!(
        "version https://git-lfs.github.com/spec/v1\next-0-example sha256:{extension_oid}\noid sha256:{oid}\nsize 123\n"
    );
    fs::write(directory.join("asset.bin"), &pointer).expect("LFS pointer should be written");

    let snapshot =
        capture_source(&directory).expect("an unresolved LFS pointer should not require hydration");
    assert_eq!(snapshot.unresolved_lfs_pointer_count, 1);
    assert_eq!(snapshot.entry_count, 3);

    let artifacts_path = directory.with_extension("aseqs-lfs-artifacts");
    let artifacts = ArtifactStore::open(&artifacts_path).unwrap();
    let (_, materialization_digest) = capture_source_materialized(&directory, &artifacts)
        .expect("LFS pointer should materialize");
    let materialization =
        load_verified_materialization(&artifacts, &materialization_digest).unwrap();
    let pointer_entry = materialization
        .entries
        .iter()
        .find(|entry| entry.path == "asset.bin")
        .unwrap();
    assert_eq!(
        pointer_entry.kind,
        aseqs::MaterializedEntryKind::UnresolvedLfsPointer
    );
    assert_eq!(
        artifacts
            .get(pointer_entry.content_digest.as_ref().unwrap())
            .unwrap(),
        pointer.as_bytes()
    );
    fs::remove_dir_all(&artifacts_path).expect("artifact store should be removed");
    assert!(!directory.join(".git/lfs/objects").exists());

    let changed_pointer = pointer.replace(&extension_oid, &"c".repeat(64));
    fs::write(directory.join("asset.bin"), changed_pointer)
        .expect("changed LFS extension metadata should be written");
    let changed =
        capture_source(&directory).expect("changed unresolved pointer should still be captured");
    assert_eq!(changed.unresolved_lfs_pointer_count, 1);
    assert_ne!(snapshot.workspace_digest, changed.workspace_digest);

    fs::remove_dir_all(directory).expect("temporary repository should be removed");
}

#[test]
fn malformed_lfs_pointer_like_file_remains_an_ordinary_file() {
    let directory = initialized_repository();
    let pointer_like = format!(
        "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize 0123\n",
        "d".repeat(64)
    );
    fs::write(directory.join("not-a-pointer.txt"), &pointer_like)
        .expect("pointer-like text should be written");
    let overflow_pointer = format!(
        "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize 9223372036854775808\n",
        "e".repeat(64)
    );
    fs::write(directory.join("overflow-pointer.txt"), overflow_pointer)
        .expect("overflow pointer-like text should be written");

    let snapshot = capture_source(&directory)
        .expect("malformed pointer-like text should be captured as ordinary files");
    assert_eq!(snapshot.unresolved_lfs_pointer_count, 0);
    assert_eq!(snapshot.entry_count, 4);

    fs::remove_dir_all(directory).expect("temporary repository should be removed");
}
