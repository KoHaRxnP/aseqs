use std::{fs, process::Command};

use aseqs::capture_source;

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
    git(&directory, &["config", "user.email", "aseqs-test@example.invalid"]);
    fs::write(directory.join(".gitignore"), "ignored.txt\n")
        .expect("gitignore should be written");
    fs::write(directory.join("tracked.txt"), "initial\n")
        .expect("tracked file should be written");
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
