include!("../tools/require_nextest.rs");

use git_bolt::git::resolve_real_git;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-test-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn git(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(resolve_real_git().unwrap())
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Maya Dev")
        .env("GIT_AUTHOR_EMAIL", "maya@example.org")
        .env("GIT_COMMITTER_NAME", "Maya Dev")
        .env("GIT_COMMITTER_EMAIL", "maya@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = git(dir, home, args);
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn head_carries_bolt_headers(dir: &Path, home: &Path) -> bool {
    git_ok(dir, home, &["cat-file", "commit", "HEAD"]).contains("\nbolt-links b31 ")
}

/// Hard-link the test binary to `dir/git-bolt` so `enable` bakes a path that the test can delete.
fn linked_bolt(dir: &Path) -> PathBuf {
    let link = dir.join(if cfg!(windows) { "git-bolt.exe" } else { "git-bolt" });
    let real = PathBuf::from(env!("CARGO_BIN_EXE_git-bolt"));
    if fs::hard_link(&real, &link).is_err() {
        fs::copy(&real, &link).unwrap();
    }
    link
}

#[test]
fn missing_binary_fails_closed_with_recovery_hint_and_hooks_still_forward_args() {
    let root = temp_dir("missing-bin");
    let home = root.join("home");
    let repo = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    git_ok(&repo, &home, &["init", "-q", "-b", "main"]);

    let bolt = linked_bolt(&root);
    let en = Command::new(&bolt)
        .args(["enable", "--local", "--stamp-commits"])
        .current_dir(&repo)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    if !en.status.success() {
        // Git older than native config hooks: `enable` declines by design, nothing to test.
        let _ = fs::remove_dir_all(&root);
        return;
    }

    // With the binary present every hook still runs end to end and forwards Git's arguments
    // (`prepared` for reference-transaction, `amend` for post-rewrite, the squash flag for post-merge).
    fs::write(repo.join("a.txt"), b"one\n").unwrap();
    git_ok(&repo, &home, &["add", "a.txt"]);
    git_ok(&repo, &home, &["commit", "-q", "-m", "first"]);
    assert!(head_carries_bolt_headers(&repo, &home), "commit must be stamped while the binary is present");
    git_ok(&repo, &home, &["commit", "-q", "--amend", "-m", "first amended"]);
    assert!(head_carries_bolt_headers(&repo, &home), "amend must be re-stamped (post-rewrite args forwarded)");
    git_ok(&repo, &home, &["checkout", "-q", "-b", "side"]);
    fs::write(repo.join("b.txt"), b"two\n").unwrap();
    git_ok(&repo, &home, &["add", "b.txt"]);
    git_ok(&repo, &home, &["commit", "-q", "-m", "side"]);
    git_ok(&repo, &home, &["checkout", "-q", "main"]);
    git_ok(&repo, &home, &["merge", "-q", "--no-ff", "-m", "merge side", "side"]);
    assert!(head_carries_bolt_headers(&repo, &home), "merge must be stamped (post-merge args forwarded)");

    // Remove the binary the hooks point at, as `cargo uninstall` would.
    fs::remove_file(&bolt).unwrap();
    let before = git_ok(&repo, &home, &["rev-parse", "HEAD"]);
    let out = git(&repo, &home, &["commit", "-q", "--allow-empty", "-m", "must not land"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a missing binary must fail closed, stderr: {stderr}");
    assert_eq!(git_ok(&repo, &home, &["rev-parse", "HEAD"]), before, "ref must be unchanged when the hook cannot run");
    // The hook prints the canonical path in the form `enable` stored it: on Windows that drops the `\\?\`
    // prefix and uses `/` for Git's `sh`. The file is gone, so canonicalize its directory instead.
    let mut expected = fs::canonicalize(bolt.parent().unwrap()).unwrap().join(bolt.file_name().unwrap()).display().to_string();
    if cfg!(windows) {
        expected = expected.strip_prefix(r"\\?\").unwrap_or(&expected).replace('\\', "/");
    }
    assert!(stderr.contains(&expected), "message must name the missing path {expected}, got: {stderr}");
    assert!(stderr.contains("git config --local --remove-section hook.bolt-"), "message must print a scope-accurate recovery command, got: {stderr}");

    // The printed recovery really recovers.
    for event in ["post-commit", "post-merge", "post-rewrite", "reference-transaction"] {
        git_ok(&repo, &home, &["config", "--local", "--remove-section", &format!("hook.bolt-{event}")]);
    }
    git_ok(&repo, &home, &["commit", "-q", "--allow-empty", "-m", "after recovery"]);

    let _ = fs::remove_dir_all(&root);
}
