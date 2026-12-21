//! Causal regression tests pinning audit findings M3, M6, M7, and M9 (Faults A, E, H).

include!("../tools/require_nextest.rs");

use git_bolt::canonical::{B31Digest, ContextKeys};
use git_bolt::chain::{
    AncestryCoverageOid, B31GitlinkMap, CommitmentStatus, LinkRecord, add_blake3_headers_to_commit, insert_link_record, inspect_commit_chain_oid,
    parse_commit_oid, verify_commit_chain_oid,
};
use git_bolt::git::{GitOid, GitRepo, ObjKind, ObjectFormat};
use git_bolt::hex::to_hex;
use git_bolt::hooks::{RefTarget, RefUpdate, verify_ref_batch};

fn upd(refname: impl Into<String>, target: RefTarget) -> RefUpdate {
    RefUpdate { refname: refname.into(), old_target: RefTarget::Delete, target }
}
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-audit-{}-{}-{n}", std::process::id(), label));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn git_bolt_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_git-bolt"))
}

fn run_git_raw(cwd: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .unwrap()
}

fn run_git(cwd: &Path, home: &Path, args: &[&str]) -> Output {
    let out = run_git_raw(cwd, home, args);
    assert!(
        out.status.success(),
        "git {args:?} failed in {}:\nstdout: {}\nstderr: {}",
        cwd.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn run_bolt_raw(cwd: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(git_bolt_bin())
        .args(args)
        .current_dir(cwd)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap()
}

/// M3: Even under `bolt.missing = ignore`, a tampered carrying commit landing
/// directly onto a local branch (`refs/heads/*`) MUST be caught and rejected!
#[test]
fn m3_tampered_carrying_commit_on_local_branch_is_rejected_under_ignore() {
    let root = temp_dir("m3");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    run_git(&repo_dir, &home, &["init", "-b", "main"]);
    fs::write(repo_dir.join("f.txt"), "honest\n").unwrap();
    run_git(&repo_dir, &home, &["add", "f.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "good"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse_oid("HEAD").unwrap();
    let good_carrying = add_blake3_headers_to_commit(&mut repo, &head).unwrap();
    let (_, good_raw) = repo.read_object_oid(&good_carrying).unwrap();
    let good_parsed = parse_commit_oid(good_raw.clone(), ObjectFormat::Sha1).unwrap();

    // Forge a different tree and splice it into `good_carrying`, updating `tree` AND the
    // `bolt-links` tree OID slot while keeping the old tree BLAKE3 digest (a true carrying forgery)!
    let evil_blob = repo.hash_object_write_oid(ObjKind::Blob, b"EVIL\n").unwrap();
    let mut evil_tree = Vec::new();
    evil_tree.extend_from_slice(b"100644 f.txt\0");
    evil_tree.extend_from_slice(evil_blob.as_bytes());
    let evil_tree_oid = repo.hash_object_write_oid(ObjKind::Tree, &evil_tree).unwrap();

    let forged_raw = String::from_utf8(good_raw).unwrap().replace(&good_parsed.tree.to_hex(), &evil_tree_oid.to_hex());
    let forged_oid = repo.hash_object_write_oid(ObjKind::Commit, forged_raw.as_bytes()).unwrap();

    // Under default `bolt.missing = ignore`, updating local branch `refs/heads/tampered`
    // to `forged_oid` MUST fail closed, while updating `refs/heads/plain` to plain `head` succeeds!
    let bad_updates = vec![upd("refs/heads/tampered", RefTarget::Object(forged_oid))];
    let err = verify_ref_batch(&mut repo, &bad_updates).expect_err("M3: tampered carrying commit on local branch MUST fail under bolt.missing=ignore");
    assert!(err.message().contains("bolt-links t mismatch"), "unexpected error: {err}");

    let plain_updates = vec![upd("refs/heads/plain", RefTarget::Object(head))];
    verify_ref_batch(&mut repo, &plain_updates).expect("plain local branch update must stay fast/accepted under bolt.missing=ignore");

    let _ = fs::remove_dir_all(&root);
}

/// M6: Mixed shallow history (`sam 1 (plain) -> sam 2 (plain, shallow graft) -> maya 3 (carrying)`):
/// `inspect_commit_chain` / `check` / `fsck` succeed with `ShallowBoundary` when shallow is allowed,
/// and fail closed under `--no-shallow`!
#[test]
fn m6_mixed_shallow_history_verifies_with_shallow_boundary_and_rejects_no_shallow() {
    let root = temp_dir("m6");
    let home = root.join("home");
    let mixed = root.join("mixed");
    let shallow = root.join("shallow");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&mixed).unwrap();
    fs::create_dir_all(&shallow).unwrap();

    run_git(&mixed, &home, &["init", "-b", "main"]);
    fs::write(mixed.join("f.txt"), "sam 1\n").unwrap();
    run_git(&mixed, &home, &["add", "f.txt"]);
    run_git(&mixed, &home, &["commit", "-m", "sam 1"]);
    fs::write(mixed.join("f.txt"), "sam 2\n").unwrap();
    run_git(&mixed, &home, &["add", "f.txt"]);
    run_git(&mixed, &home, &["commit", "-m", "sam 2"]);
    let sam2_hex = String::from_utf8_lossy(&run_git(&mixed, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    let sam2_oid = GitOid::from_hex_auto(&sam2_hex).unwrap();

    // Commit 3 ("maya 3") carries valid `bolt-*` headers on top of plain `sam 2`.
    fs::write(mixed.join("f.txt"), "maya 3\n").unwrap();
    run_git(&mixed, &home, &["add", "f.txt"]);
    run_git(&mixed, &home, &["commit", "-m", "maya 3"]);
    {
        let mut r = GitRepo::open(Some(&mixed)).unwrap();
        let h = r.rev_parse_oid("HEAD").unwrap();
        // Exercise the original v1 graft semantics even after the writer changes.
        let ctx = ContextKeys::new();
        let raw = String::from_utf8(r.read_object_oid(&h).unwrap().1).unwrap();
        let tree = parse_commit_oid(raw.as_bytes().to_vec(), ObjectFormat::Sha1).unwrap().tree;
        let td = git_bolt::chain::compute_commit_tree_digest_oid(&mut r, &ctx, &h).unwrap();
        let pd = verify_commit_chain_oid(&mut r, &ctx, &sam2_oid, None, false, true).unwrap().digest.unwrap();
        let wire = raw.replacen("\n\n", &format!("\nbolt-tree blake3 {} {}\nbolt-parent blake3 {}\n\n", tree.to_hex(), to_hex(&td), to_hex(&pd)), 1);
        let stamped = r.hash_object_write_oid(ObjKind::Commit, wire.as_bytes()).unwrap();
        run_git(&mixed, &home, &["update-ref", "refs/heads/main", &stamped.to_hex()]);
    }

    // Fetch `--depth=2` so `maya 3` (carrying) and `sam 2` (plain shallow graft) are present,
    // while `sam 1` is absent from `shallow`'s object store!
    run_git(&shallow, &home, &["init", "-b", "main"]);
    let file_mixed = format!("file://{}", mixed.display());
    run_git(&shallow, &home, &["fetch", "-q", "--depth=2", &file_mixed, "main:refs/remotes/origin/main"]);

    let mut sh_repo = GitRepo::open(Some(&shallow)).unwrap();
    let ctx = ContextKeys::new();
    let tip = sh_repo.rev_parse_oid("refs/remotes/origin/main").unwrap();

    let rep = inspect_commit_chain_oid(&mut sh_repo, &ctx, &tip, None, true, true).expect("M6: shallow inspection must not fail with StoreError");
    assert_eq!(rep.status, CommitmentStatus::Verified, "maya 3 itself must verify cleanly");
    assert!(rep.shallow_boundary_hit(), "M6: shallow_boundary_hit must be true");
    assert_eq!(rep.ancestry, AncestryCoverageOid::ShallowBoundary { grafts: vec![sam2_oid] }, "M6: ancestry must report sam2 shallow graft");

    // `--no-shallow` (`allow_shallow = false`) MUST still fail closed!
    let strict_res = inspect_commit_chain_oid(&mut sh_repo, &ctx, &tip, None, false, true);
    assert!(strict_res.is_err(), "M6: allow_shallow=false must still reject truncated plain ancestor");

    // CLI `git bolt check` (default shallow-allowed) and `git bolt fsck` must pass,
    // while `git bolt check --no-shallow` must fail!
    let chk_ok = run_bolt_raw(&shallow, &home, &["check", "refs/remotes/origin/main"]);
    assert!(chk_ok.status.success(), "M6: git bolt check must succeed: {}", String::from_utf8_lossy(&chk_ok.stderr));
    let chk_no_sh = run_bolt_raw(&shallow, &home, &["check", "--no-shallow", "refs/remotes/origin/main"]);
    assert!(!chk_no_sh.status.success(), "M6: git bolt check --no-shallow must fail");
    let fsck_ok = run_bolt_raw(&shallow, &home, &["fsck"]);
    assert!(fsck_ok.status.success(), "M6: git bolt fsck must succeed on mixed shallow clone: {}", String::from_utf8_lossy(&fsck_ok.stderr));

    let _ = fs::remove_dir_all(&root);
}

/// M7: Global hooks (`__hook-reference-transaction` and `__hook-post-commit`) work
/// natively inside a Git SHA-256 repository with 64-hex OIDs (stamping & verifying commits).
#[test]
fn m7_hooks_work_natively_in_sha256_repo() {
    let root = temp_dir("m7");
    let home = root.join("home");
    let sha256_repo = root.join("sha256");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&sha256_repo).unwrap();

    run_git(&sha256_repo, &home, &["init", "--object-format=sha256", "-b", "main"]);
    fs::write(sha256_repo.join("a.txt"), "sha256\n").unwrap();
    run_git(&sha256_repo, &home, &["add", "a.txt"]);
    run_git(&sha256_repo, &home, &["commit", "-m", "initial sha256"]);
    let head64 = String::from_utf8_lossy(&run_git(&sha256_repo, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    assert_eq!(head64.len(), 64);

    // Invoke `__hook-reference-transaction prepared` with real 64-hex SHA-256 OIDs.
    let zeros64 = "0".repeat(64);
    let mut child = Command::new(git_bolt_bin())
        .args(["__hook-reference-transaction", "prepared"])
        .current_dir(&sha256_repo)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(format!("{zeros64} {head64} refs/heads/main\n").as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "M7: reference-transaction hook must accept valid SHA-256 ref update: {}", String::from_utf8_lossy(&out.stderr));

    let pc = run_bolt_raw(&sha256_repo, &home, &["__hook-post-commit"]);
    assert!(pc.status.success(), "M7: post-commit hook must stamp SHA-256 commit: {}", String::from_utf8_lossy(&pc.stderr));
    let stamped64 = String::from_utf8_lossy(&run_git(&sha256_repo, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    assert_ne!(stamped64, head64, "M7: post-commit must rewrite SHA-256 HEAD with bolt-* headers");
    let chk = run_bolt_raw(&sha256_repo, &home, &["check", "HEAD", "--strict"]);
    assert!(chk.status.success(), "M7: stamped SHA-256 commit must verify strictly: {}", String::from_utf8_lossy(&chk.stderr));

    let _ = fs::remove_dir_all(&root);
}

/// M9 (Fault A + Fault E):
/// - Fault A: Tampering a carrying ancestor's tree below an honestly-linked carrying tip
///   (whose `bolt-parent` STILL matches the ancestor's claimed digest!) MUST be caught.
/// - Fault E: Updating `refs/heads/main` in a **bare** repository MUST enforce `bolt.missing=error`
///   and reject plain/tampered pushes (never treated as a local working-tree branch).
#[test]
fn m9_ancestor_carrying_tree_tamper_and_bare_repo_refs_heads_enforcement() {
    let root = temp_dir("m9");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    let bare_dir = root.join("bare.git");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&bare_dir).unwrap();

    run_git(&repo_dir, &home, &["init", "-b", "main"]);
    fs::write(repo_dir.join("a.txt"), "v1\n").unwrap();
    run_git(&repo_dir, &home, &["add", "a.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "c1"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let ctx = ContextKeys::new();
    let c1_plain = repo.rev_parse_oid("HEAD").unwrap();
    let c1_carrying = add_blake3_headers_to_commit(&mut repo, &c1_plain).unwrap();
    let (_, c1_raw) = repo.read_object_oid(&c1_carrying).unwrap();
    let c1_parsed = parse_commit_oid(c1_raw.clone(), ObjectFormat::Sha1).unwrap();

    // Fault A: Forge `c1_forged` by swapping its tree (and updating `bolt-links`'s tree OID slot so
    // it remains carrying, keeping the same claimed tree BLAKE3 digest!).
    // Then build carrying `c2` whose `bolt-parent` honestly matches `c1_forged`'s claimed digest —
    // ONLY walking into `c1_forged` catches the forgery!
    let evil_blob = repo.hash_object_write_oid(ObjKind::Blob, b"TAMPERED_ANCESTOR\n").unwrap();
    let mut evil_tree = Vec::new();
    evil_tree.extend_from_slice(b"100644 a.txt\0");
    evil_tree.extend_from_slice(evil_blob.as_bytes());
    let evil_tree_oid = repo.hash_object_write_oid(ObjKind::Tree, &evil_tree).unwrap();
    let c1_forged_raw = String::from_utf8(c1_raw).unwrap().replace(&c1_parsed.tree.to_hex(), &evil_tree_oid.to_hex());
    let c1_forged = repo.hash_object_write_oid(ObjKind::Commit, c1_forged_raw.as_bytes()).unwrap();

    let c2_plain_raw = format!(
        "tree {}\nparent {}\nauthor Test <test@example.com> 1700000010 +0000\ncommitter Test <test@example.com> 1700000010 +0000\n\nc2 child\n",
        c1_parsed.tree.to_hex(),
        c1_forged.to_hex()
    );
    let c2_plain = repo.hash_object_write_oid(ObjKind::Commit, c2_plain_raw.as_bytes()).unwrap();
    // Stamping must refuse to propagate a forged carrying parent's digest.
    let stamp_err = add_blake3_headers_to_commit(&mut repo, &c2_plain).expect_err("stamping over forged carrying parent must fail");
    assert!(stamp_err.message.contains("bolt-links t mismatch"), "expected tree mismatch during stamp, got: {}", stamp_err.message);

    // Also craft carrying `c2` directly (as an external attacker would) whose
    // `bolt-parent` matches `c1_forged`'s claimed digest — verify_commit_chain_oid MUST
    // still walk into `c1_forged` and catch the ancestor forgery!
    let c1_forged_dig = git_bolt::chain::compute_commit_digest_oid(&mut repo, &ctx, &c1_forged, &mut git_bolt::chain::DigestCache::memory_only()).unwrap();
    let c1_tree_dig = git_bolt::chain::parse_link_records(&c1_parsed.raw).unwrap()[0].tree().1;
    let c2_carrying_raw = format!(
        "tree {}\nparent {}\nauthor Test <test@example.com> 1700000010 +0000\ncommitter Test <test@example.com> 1700000010 +0000\nbolt-tree blake3 {} {}\nbolt-parent blake3 {}\n\nc2 child\n",
        c1_parsed.tree.to_hex(),
        c1_forged.to_hex(),
        c1_parsed.tree.to_hex(),
        c1_tree_dig.to_hex(),
        to_hex(&c1_forged_dig),
    );
    let c2_carrying = repo.hash_object_write_oid(ObjKind::Commit, c2_carrying_raw.as_bytes()).unwrap();

    let err = verify_commit_chain_oid(&mut repo, &ctx, &c2_carrying, None, true, true).expect_err("Fault A: tampered tree on carrying ancestor MUST be caught");
    assert!(err.message.contains("bolt-links t mismatch"), "expected ancestor tree mismatch, got: {}", err.message);

    // Fault E: In a bare repository with `bolt.missing = error`, updating `refs/heads/main` to a
    // plain commit MUST be rejected (bare `refs/heads/*` is NOT a local operational ref!).
    run_git(&bare_dir, &home, &["init", "--bare", "-b", "main"]);
    run_git(&bare_dir, &home, &["config", "bolt.missing", "error"]);
    run_git(&repo_dir, &home, &["push", "-q", bare_dir.to_str().unwrap(), &format!("{}:refs/heads/tmp", c1_plain.to_hex())]);
    let mut bare_repo = GitRepo::open(Some(&bare_dir)).unwrap();
    let bare_updates = vec![upd("refs/heads/main", RefTarget::Object(c1_plain))];
    let bare_err = verify_ref_batch(&mut bare_repo, &bare_updates).expect_err("Fault E: bare repo refs/heads/* must enforce bolt.missing=error");
    assert!(bare_err.message().contains("bolt.missing=error"), "unexpected bare repo error: {bare_err}");

    let _ = fs::remove_dir_all(&root);
}

/// M9 (Fault H): `__hook-post-merge` stamps a true non-FF merge commit (2 parents),
/// and leaves a fast-forward merge untouched!
#[test]
fn m9_post_merge_stamps_true_merge_and_leaves_ff_untouched() {
    let root = temp_dir("m9-merge");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    run_git(&repo_dir, &home, &["init", "-b", "main"]);
    fs::write(repo_dir.join("base.txt"), "base\n").unwrap();
    run_git(&repo_dir, &home, &["add", "base.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "base"]);

    // Side branch for true 2-parent merge.
    run_git(&repo_dir, &home, &["checkout", "-q", "-b", "side"]);
    fs::write(repo_dir.join("side.txt"), "side\n").unwrap();
    run_git(&repo_dir, &home, &["add", "side.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "side"]);

    run_git(&repo_dir, &home, &["checkout", "-q", "main"]);
    fs::write(repo_dir.join("main.txt"), "main\n").unwrap();
    run_git(&repo_dir, &home, &["add", "main.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "main diverge"]);

    // True non-FF merge: invoking `__hook-post-merge 0` MUST stamp `bolt-tree` + 2 `bolt-parent` headers!
    run_git(&repo_dir, &home, &["merge", "--no-ff", "-m", "merge side", "side"]);
    let before_merge = String::from_utf8_lossy(&run_git(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    let pm = run_bolt_raw(&repo_dir, &home, &["__hook-post-merge", "0"]);
    assert!(pm.status.success(), "post-merge failed: {}", String::from_utf8_lossy(&pm.stderr));
    let after_merge = String::from_utf8_lossy(&run_git(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    assert_ne!(before_merge, after_merge, "Fault H: post-merge must stamp a true 2-parent merge commit");
    let raw_merge = String::from_utf8_lossy(&run_git(&repo_dir, &home, &["cat-file", "commit", "HEAD"]).stdout).into_owned();
    assert!(raw_merge.contains("bolt-links b31 sha1 t="), "merged commit must carry a named tree");
    assert_eq!(raw_merge.matches(" p=").count(), 2, "merged commit must carry two named parents");

    // Fast-forward merge onto a branch pointing at an unstamped ancestor: `__hook-post-merge 0` must NOT rewrite HEAD!
    run_git(&repo_dir, &home, &["checkout", "-q", "-b", "ff-src"]);
    fs::write(repo_dir.join("ff.txt"), "ff\n").unwrap();
    run_git(&repo_dir, &home, &["add", "ff.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "plain ff tip"]);
    run_git(&repo_dir, &home, &["checkout", "-q", "main"]);
    run_git(&repo_dir, &home, &["merge", "--ff-only", "ff-src"]);
    let ff_before = String::from_utf8_lossy(&run_git(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    let pm_ff = run_bolt_raw(&repo_dir, &home, &["__hook-post-merge", "0"]);
    assert!(pm_ff.status.success(), "post-merge on ff failed: {}", String::from_utf8_lossy(&pm_ff.stderr));
    let ff_after = String::from_utf8_lossy(&run_git(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    assert_eq!(ff_before, ff_after, "Fault H: fast-forward merge must NOT rewrite HEAD");

    let _ = fs::remove_dir_all(&root);
}

/// Audit I1 (#21): a missing blob in a plain ancestor above a `.git/shallow` graft MUST NOT be
/// swallowed as a shallow boundary skip, and `git bolt fsck --no-shallow` must reject shallow repos.
#[test]
fn audit_i1_shallow_never_swallows_missing_blob_and_fsck_no_shallow() {
    let root = temp_dir("audit-i1");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    run_git(&repo_dir, &home, &["init", "-b", "main"]);
    fs::write(repo_dir.join("a.txt"), "root\n").unwrap();
    run_git(&repo_dir, &home, &["add", "a.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "c1"]);

    fs::write(repo_dir.join("b.txt"), "graft-blob\n").unwrap();
    run_git(&repo_dir, &home, &["add", "b.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "c2-graft"]);
    let c2_hex = String::from_utf8_lossy(&run_git(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();

    fs::write(repo_dir.join("c.txt"), "plain-mid-blob\n").unwrap();
    run_git(&repo_dir, &home, &["add", "c.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "c3-plain-mid"]);
    let c3_blob_hex = String::from_utf8_lossy(&run_git(&repo_dir, &home, &["rev-parse", "HEAD:c.txt"]).stdout).trim().to_owned();

    fs::write(repo_dir.join("d.txt"), "carrying-tip\n").unwrap();
    run_git(&repo_dir, &home, &["add", "d.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "c4-tip"]);
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let c4_plain = repo.rev_parse_oid("HEAD").unwrap();
    let c4_carrying = add_blake3_headers_to_commit(&mut repo, &c4_plain).unwrap();
    run_git(&repo_dir, &home, &["reset", "--hard", "-q", &c4_carrying.to_hex()]);

    // Mark c2 as a shallow graft and delete c3's loose blob: I1 MUST fail (never swallow missing blob!).
    fs::write(repo_dir.join(".git/shallow"), format!("{c2_hex}\n")).unwrap();
    let blob_path = repo_dir.join(".git/objects").join(&c3_blob_hex[..2]).join(&c3_blob_hex[2..]);
    let saved_blob = fs::read(&blob_path).unwrap();
    fs::remove_file(&blob_path).unwrap();

    let mut shallow_repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let ctx = ContextKeys::new();
    let res = inspect_commit_chain_oid(&mut shallow_repo, &ctx, &c4_carrying, None, true, true);
    assert!(res.is_err(), "I1: missing blob in plain ancestor above shallow graft must fail closed");

    // Restore blob: now shallow fsck passes, while `fsck --no-shallow` MUST fail.
    fs::write(&blob_path, saved_blob).unwrap();
    let ok_fsck = run_bolt_raw(&repo_dir, &home, &["fsck"]);
    assert!(ok_fsck.status.success(), "fsck with shallow allowed should pass: {}", String::from_utf8_lossy(&ok_fsck.stderr));
    let strict_fsck = run_bolt_raw(&repo_dir, &home, &["fsck", "--no-shallow"]);
    assert!(!strict_fsck.status.success(), "I1: fsck --no-shallow must fail on shallow repo");

    let _ = fs::remove_dir_all(&root);
}

/// Audit I2 (#21): non-strict `check` must print `UNVERIFIED (absent)` (never `OK`), and human vs
/// `--json` modes must agree on exit code `0` for a plain shallow tip.
#[test]
fn audit_i2_nonstrict_check_and_fsck_output_and_exit_parity() {
    let root = temp_dir("audit-i2");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    run_git(&repo_dir, &home, &["init", "-b", "main"]);
    fs::write(repo_dir.join("a.txt"), "one\n").unwrap();
    run_git(&repo_dir, &home, &["add", "a.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "c1"]);
    fs::write(repo_dir.join("b.txt"), "two\n").unwrap();
    run_git(&repo_dir, &home, &["add", "b.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "c2-plain-graft"]);
    let c2_hex = String::from_utf8_lossy(&run_git(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    fs::write(repo_dir.join(".git/shallow"), format!("{c2_hex}\n")).unwrap();

    let human = run_bolt_raw(&repo_dir, &home, &["check", "HEAD"]);
    let json = run_bolt_raw(&repo_dir, &home, &["check", "HEAD", "--json"]);
    assert_eq!(human.status.code(), json.status.code(), "I2: human and --json exit codes must match on plain shallow tip");
    assert!(human.status.success(), "non-strict check on plain shallow tip should exit 0: {}", String::from_utf8_lossy(&human.stderr));
    let human_out = String::from_utf8_lossy(&human.stdout);
    assert!(human_out.starts_with("UNVERIFIED (absent)"), "I2: plain tip must not print OK: {human_out}");
    assert!(human_out.contains("b3:      <unavailable: shallow boundary"), "I2: shallow plain tip should explain missing digest: {human_out}");

    let strict = run_bolt_raw(&repo_dir, &home, &["check", "HEAD", "--strict"]);
    assert!(!strict.status.success(), "--strict must reject absent commit");

    let _ = fs::remove_dir_all(&root);
}

/// Audit I3 + I6 + I8 (#23):
/// - I3: missing/unknown `reference-transaction` phase arg fails closed instead of silently succeeding.
/// - I6: `GitRepo::open(Some(&other_dir))` scrubs inherited `GIT_DIR` so submodule opens never resolve to superproject.
/// - I8: a true merge of a branch named `Fast-forward-x` is still stamped by `post-merge`.
#[test]
fn audit_i3_i6_i8_hook_phase_env_and_branch_name() {
    let root = temp_dir("audit-i3-i6-i8");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    let other_dir = root.join("other");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&other_dir).unwrap();

    run_git(&repo_dir, &home, &["init", "-b", "main"]);
    fs::write(repo_dir.join("a.txt"), "base\n").unwrap();
    run_git(&repo_dir, &home, &["add", "a.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "base"]);

    // I3: missing or unknown phase arg must fail closed.
    let missing_phase = run_bolt_raw(&repo_dir, &home, &["__hook-reference-transaction"]);
    assert!(!missing_phase.status.success(), "I3: missing phase argument must fail closed");
    let bogus_phase = run_bolt_raw(&repo_dir, &home, &["__hook-reference-transaction", "bogus"]);
    assert!(!bogus_phase.status.success(), "I3: unknown phase argument must fail closed");
    let committed_phase = run_bolt_raw(&repo_dir, &home, &["__hook-reference-transaction", "committed"]);
    assert!(committed_phase.status.success(), "committed phase should succeed");

    // I8: merging a branch literally named `Fast-forward-x` with `--no-ff` must still be stamped.
    run_git(&repo_dir, &home, &["checkout", "-q", "-b", "Fast-forward-x"]);
    fs::write(repo_dir.join("ffx.txt"), "side\n").unwrap();
    run_git(&repo_dir, &home, &["add", "ffx.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "side"]);
    run_git(&repo_dir, &home, &["checkout", "-q", "main"]);
    run_git(&repo_dir, &home, &["merge", "--no-ff", "-m", "merge Fast-forward-x", "Fast-forward-x"]);
    let before = String::from_utf8_lossy(&run_git(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    let pm = run_bolt_raw(&repo_dir, &home, &["__hook-post-merge", "0"]);
    assert!(pm.status.success(), "post-merge failed: {}", String::from_utf8_lossy(&pm.stderr));
    let after = String::from_utf8_lossy(&run_git(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    assert_ne!(before, after, "I8: branch named Fast-forward-x must still be stamped on true merge");

    // I6: `GitRepo::open(Some(&other_dir))` opens `other_dir` cleanly (scrubbing inherited repo env vars).
    run_git(&other_dir, &home, &["init", "-b", "main"]);
    fs::write(other_dir.join("o.txt"), "other\n").unwrap();
    run_git(&other_dir, &home, &["add", "o.txt"]);
    run_git(&other_dir, &home, &["commit", "-m", "other"]);
    let expected_other_head = String::from_utf8_lossy(&run_git(&other_dir, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    let other_repo = GitRepo::open(Some(&other_dir)).unwrap();
    let opened_head = other_repo.rev_parse_oid("HEAD").unwrap().to_hex();
    assert_eq!(opened_head, expected_other_head, "I6: GitRepo::open(Some(dir)) must resolve the target repo");

    let _ = fs::remove_dir_all(&root);
}

/// Round-3 A1 (#41): a truncated all-hex `+blake3-` pin (8..63 hex chars) must be rejected as a
/// malformed pin, never silently treated as "no pin"; non-hex `blake3-` ref segments stay legal.
#[test]
fn audit_r3_a1_truncated_hex_pin_is_rejected_not_ignored() {
    use git_bolt::hex::extract_digest_pin_from_refname;
    assert!(extract_digest_pin_from_refname("refs/tags/v1+blake3-deadbeef").is_err(), "A1: 8-hex truncated pin must error");
    assert!(extract_digest_pin_from_refname("refs/tags/v1+blake3-deadbeefcafebabe1234567890abcdef12345678").is_err(), "A1: 40-hex truncated pin must error");
    assert_eq!(extract_digest_pin_from_refname("refs/heads/blake3-experiment").unwrap(), None, "A1: non-hex blake3- segment is not a pin");
    assert_eq!(extract_digest_pin_from_refname("refs/heads/plain").unwrap(), None);
}

/// Round-3 A9 (#41): `git bolt` run with a poisoned `GIT_DIR` in the environment must resolve
/// the repository from the working directory, not from `GIT_DIR`.
#[test]
fn audit_r3_a9_open_scrubs_inherited_git_dir() {
    let root = temp_dir("audit-r3-a9");
    let home = root.join("home");
    let repo_a = root.join("repo-a");
    let repo_b = root.join("repo-b");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_a).unwrap();
    fs::create_dir_all(&repo_b).unwrap();
    for dir in [&repo_a, &repo_b] {
        run_git(dir, &home, &["init", "-b", "main"]);
        fs::write(dir.join("f.txt"), "x\n").unwrap();
        run_git(dir, &home, &["add", "f.txt"]);
        run_git(dir, &home, &["commit", "-m", "c"]);
    }
    fs::write(repo_b.join("f.txt"), "different content for B\n").unwrap();
    run_git(&repo_b, &home, &["add", "f.txt"]);
    run_git(&repo_b, &home, &["commit", "-m", "c2-b"]);
    run_git(&repo_b, &home, &["branch", "only-in-b"]);
    let head_a = String::from_utf8_lossy(&run_git(&repo_a, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    let head_b = String::from_utf8_lossy(&run_git(&repo_b, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    assert_ne!(head_a, head_b, "repos need distinct HEADs for this test to mean anything");
    // `git bolt id HEAD` inside repo A with GIT_DIR pointing at repo B must still report A's tip.
    let out = Command::new(git_bolt_bin())
        .args(["id", "HEAD"])
        .current_dir(&repo_a)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_DIR", repo_b.join(".git"))
        .output()
        .unwrap();
    assert!(out.status.success(), "id should succeed: {}", String::from_utf8_lossy(&out.stderr));
    // A's HEAD commit digest is deterministic from A's commit; B pollution would change the
    // resolved SHA-1 tip seen by subsequent plumbing. Compare via `coverage`: A's repo has 1 tip.
    let cov = Command::new(git_bolt_bin())
        .args(["coverage"])
        .current_dir(&repo_a)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_DIR", repo_b.join(".git"))
        .output()
        .unwrap();
    let cov_out = String::from_utf8_lossy(&cov.stdout);
    assert!(cov_out.contains("refs/heads/main"), "A9: coverage must list repo A's branch, got: {cov_out}");
    assert!(!cov_out.contains("only-in-b"), "A9: GIT_DIR must not steer resolution into repo B, got: {cov_out}");
    let _ = fs::remove_dir_all(&root);
}

/// Audit round-3 A1 (#41): a 64-character `blake3-` payload with a non-hex character (e.g. a
/// mistyped pin `v1+blake3-<63 hex>g`) must fail closed rather than be ignored as no pin, while
/// non-64-char non-hex names like `blake3-experiment` stay non-pins.
#[test]
fn audit_a1_64char_non_hex_blake3_pin_fails_closed() {
    let typo_pin = format!("refs/tags/v1+blake3-{}g", "a".repeat(63));
    assert!(git_bolt::hex::extract_digest_pin_from_refname(&typo_pin).is_err(), "A1: 64-char blake3- payload with non-hex char must fail closed");
    let upper_pin = format!("refs/tags/v1+blake3-{}A", "a".repeat(63));
    assert!(git_bolt::hex::extract_digest_pin_from_refname(&upper_pin).is_err(), "A1: 64-char blake3- payload with uppercase hex must fail closed");
    assert_eq!(
        git_bolt::hex::extract_digest_pin_from_refname("refs/heads/blake3-experiment").unwrap(),
        None,
        "non-64-char non-hex branch name stays a non-pin"
    );
}

/// Audit round-3 A14 (#41): a submodule `.git` file pointing `gitdir:` outside both the submodule
/// directory and `<super_common_dir>/modules/` must not be followed by `resolve_local_gitlinks`.
#[test]
fn audit_a14_submodule_dotgit_steering_outside_repo_is_rejected() {
    let root = temp_dir("audit-a14");
    let home = root.join("home");
    let external = root.join("external-repo");
    let super_repo_dir = root.join("super");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&external).unwrap();
    fs::create_dir_all(&super_repo_dir).unwrap();

    // Create an external carrying repo with a valid bolt commit.
    run_git(&external, &home, &["init", "-b", "main"]);
    fs::write(external.join("ext.txt"), "external\n").unwrap();
    run_git(&external, &home, &["add", "ext.txt"]);
    run_git(&external, &home, &["commit", "-m", "ext-c1"]);
    let mut ext_repo = GitRepo::open(Some(&external)).unwrap();
    let ext_plain = ext_repo.rev_parse_oid("HEAD").unwrap();
    let ext_carrying = add_blake3_headers_to_commit(&mut ext_repo, &ext_plain).unwrap();
    run_git(&external, &home, &["reset", "--hard", "-q", &ext_carrying.to_hex()]);

    // Create superproject with a gitlink entry pointing to `ext_carrying`, and place a `.git`
    // file in `sub/` steering `gitdir:` to the outside `external/.git`.
    run_git(&super_repo_dir, &home, &["init", "-b", "main"]);
    run_git(&super_repo_dir, &home, &["update-index", "--add", "--cacheinfo", &format!("160000,{},sub", ext_carrying.to_hex())]);
    run_git(&super_repo_dir, &home, &["commit", "-m", "add-gitlink"]);
    let sub_dir = super_repo_dir.join("sub");
    fs::create_dir_all(&sub_dir).unwrap();
    fs::write(sub_dir.join(".git"), format!("gitdir: {}\n", external.join(".git").display())).unwrap();

    let mut super_repo = GitRepo::open(Some(&super_repo_dir)).unwrap();
    let tip = super_repo.rev_parse_oid("HEAD").unwrap();
    let (_, raw) = super_repo.read_object_oid(&tip).unwrap();
    let parsed = parse_commit_oid(raw, ObjectFormat::Sha1).unwrap();
    let ctx = ContextKeys::new();
    let map = git_bolt::chain::resolve_b31_gitlinks_oid(&mut super_repo, &ctx, &parsed.tree).unwrap();
    assert!(map.is_empty(), "A14: .git file steering outside child_path and common_dir/modules must be ignored, got: {map:?}");

    // Control: when the submodule's `.git` lives inside `<super_common_dir>/modules/sub`, it resolves.
    let modules_sub = super_repo_dir.join(".git/modules/sub");
    fs::create_dir_all(modules_sub.parent().unwrap()).unwrap();
    run_git(&root, &home, &["clone", "--bare", external.to_str().unwrap(), modules_sub.to_str().unwrap()]);
    fs::write(sub_dir.join(".git"), format!("gitdir: {}\n", modules_sub.display())).unwrap();
    let map_ok = git_bolt::chain::resolve_b31_gitlinks_oid(&mut super_repo, &ctx, &parsed.tree).unwrap();
    assert!(map_ok.contains_key(&ext_carrying), "control: legitimate <common_dir>/modules/sub gitdir must resolve");

    // Verify-side A14 check: stamp the superproject while `sub/.git` points inside modules/,
    // then steer `sub/.git` back outside to `external/.git`. `verify_link_submodules_oid`
    // MUST refuse to follow the outside `.git` file (leaving the gitlink unverified), and MUST
    // verify once `sub/.git` points back inside `<super_common_dir>/modules/sub`.
    let stamped_super = add_blake3_headers_to_commit(&mut super_repo, &tip).unwrap();
    run_git(&super_repo_dir, &home, &["reset", "--hard", "-q", &stamped_super.to_hex()]);
    fs::write(sub_dir.join(".git"), format!("gitdir: {}\n", external.join(".git").display())).unwrap();
    let coverage =
        |repo: &mut GitRepo, check| git_bolt::hooks::inspect_revision_links(repo, "HEAD", None, None, true, check).unwrap().1.unwrap().submodules().unwrap();
    assert_eq!(coverage(&mut super_repo, false).asserted_blake3_gitlinks, 1);
    let outside = coverage(&mut super_repo, true);
    assert_eq!(outside.verified_submodules, 0, "A14: an outside pointer is not a verified submodule");
    assert_eq!(outside.asserted_blake3_gitlinks, 1);

    // Control: restoring `sub/.git` to `<super_common_dir>/modules/sub` verifies cleanly.
    fs::write(sub_dir.join(".git"), format!("gitdir: {}\n", modules_sub.display())).unwrap();
    let inside = coverage(&mut super_repo, true);
    assert_eq!(inside.verified_submodules, 1);
    assert_eq!(inside.asserted_blake3_gitlinks, 0);

    let _ = fs::remove_dir_all(&root);
}

/// Poisoned `GIT_OBJECT_DIRECTORY` in the caller's environment must not steer `BatchProc`
/// (`git cat-file --batch-command`) or `GitRepo::cmd` away from the opened repository.
#[test]
fn audit_poisoned_git_object_directory_cannot_steer_batch_reads() {
    let root = temp_dir("audit-poison-objdir");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    let empty_objdir = root.join("empty-objects");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&empty_objdir).unwrap();

    run_git(&repo_dir, &home, &["init", "-b", "main"]);
    fs::write(repo_dir.join("a.txt"), "hello\n").unwrap();
    run_git(&repo_dir, &home, &["add", "a.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "c1"]);
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let plain = repo.rev_parse_oid("HEAD").unwrap();
    let carrying = add_blake3_headers_to_commit(&mut repo, &plain).unwrap();
    run_git(&repo_dir, &home, &["reset", "--hard", "-q", &carrying.to_hex()]);

    let out = Command::new(git_bolt_bin())
        .args(["check", "HEAD", "--strict"])
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OBJECT_DIRECTORY", &empty_objdir)
        .output()
        .unwrap();
    assert!(out.status.success(), "poisoned GIT_OBJECT_DIRECTORY must be scrubbed from BatchProc/cmd; stderr: {}", String::from_utf8_lossy(&out.stderr));

    let _ = fs::remove_dir_all(&root);
}

/// `post-commit` honors Git's `GIT_DIR` (matching `reference-transaction`), stamping the
/// repository named by `GIT_DIR` (including native SHA-256 and detached `--git-dir`/`--work-tree`
/// bare dotfiles repositories) without rewriting an unrelated enclosing checkout in `cwd`.
#[test]
fn audit_post_commit_honors_git_dir_for_sha256_and_bare_worktree_without_touching_enclosing_repo() {
    let root = temp_dir("audit-hook-git-dir");
    let home = root.join("home");
    let enclosing_sha1 = root.join("enclosing-sha1");
    let sha256_repo = root.join("sha256");
    let bare_dot = root.join("dot.git");
    let dot_wt = enclosing_sha1.join("nested-dotwt");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&enclosing_sha1).unwrap();
    fs::create_dir_all(&sha256_repo).unwrap();
    fs::create_dir_all(&dot_wt).unwrap();

    run_git(&enclosing_sha1, &home, &["init", "-b", "main"]);
    fs::write(enclosing_sha1.join("outer.txt"), "outer\n").unwrap();
    run_git(&enclosing_sha1, &home, &["add", "outer.txt"]);
    run_git(&enclosing_sha1, &home, &["commit", "-m", "enclosing-plain"]);
    let outer_before = String::from_utf8_lossy(&run_git(&enclosing_sha1, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();

    // 1) GIT_DIR pointing at a SHA-256 repo stamps the SHA-256 repo (no bypass) and leaves enclosing SHA-1 untouched.
    run_git(&sha256_repo, &home, &["init", "--object-format=sha256", "-b", "main"]);
    fs::write(sha256_repo.join("f.txt"), "data\n").unwrap();
    run_git(&sha256_repo, &home, &["add", "f.txt"]);
    run_git(&sha256_repo, &home, &["commit", "-m", "sha256-plain"]);
    let sha256_before = String::from_utf8_lossy(&run_git(&sha256_repo, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();

    let out = Command::new(git_bolt_bin())
        .args(["__hook-post-commit"])
        .current_dir(&enclosing_sha1)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_DIR", sha256_repo.join(".git"))
        .output()
        .unwrap();
    assert!(out.status.success(), "hook must succeed on GIT_DIR sha256 repo: {}", String::from_utf8_lossy(&out.stderr));
    let sha256_after = String::from_utf8_lossy(&run_git(&sha256_repo, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    assert_ne!(sha256_before, sha256_after, "GIT_DIR sha256 repo HEAD must be stamped");
    let raw_sha256 = run_git(&sha256_repo, &home, &["cat-file", "commit", "HEAD"]).stdout;
    let (parsed256, records256) = git_bolt::chain::parse_commit_links_oid(raw_sha256, git_bolt::git::ObjectFormat::Sha256).unwrap();
    assert!(matches!(records256.as_slice(), [record] if record.matches(&parsed256)));
    let outer_after_1 = String::from_utf8_lossy(&run_git(&enclosing_sha1, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    assert_eq!(outer_before, outer_after_1, "enclosing SHA-1 repo HEAD must NOT be rewritten");

    // 2) Detached --git-dir / --work-tree (bare dotfiles repo) inside an enclosing repo stamps dot.git, not enclosing_sha1.
    run_git(&root, &home, &["init", "--bare", "-b", "main", bare_dot.to_str().unwrap()]);
    fs::write(dot_wt.join("rc"), "export A=1\n").unwrap();
    let dot_args = ["--git-dir", bare_dot.to_str().unwrap(), "--work-tree", dot_wt.to_str().unwrap()];
    run_git(&dot_wt, &home, &[dot_args[0], dot_args[1], dot_args[2], dot_args[3], "add", "rc"]);
    run_git(&dot_wt, &home, &[dot_args[0], dot_args[1], dot_args[2], dot_args[3], "commit", "-m", "dotfile"]);
    let dot_before = String::from_utf8_lossy(&run_git(&dot_wt, &home, &[dot_args[0], dot_args[1], "rev-parse", "HEAD"]).stdout).trim().to_owned();

    let out_dot = Command::new(git_bolt_bin())
        .args(["__hook-post-commit"])
        .current_dir(&dot_wt)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_DIR", &bare_dot)
        .env("GIT_WORK_TREE", &dot_wt)
        .output()
        .unwrap();
    assert!(out_dot.status.success(), "post-commit on --git-dir bare repo must succeed: {}", String::from_utf8_lossy(&out_dot.stderr));
    let dot_after = String::from_utf8_lossy(&run_git(&dot_wt, &home, &[dot_args[0], dot_args[1], "rev-parse", "HEAD"]).stdout).trim().to_owned();
    assert_ne!(dot_before, dot_after, "bare --git-dir repo HEAD must be stamped");
    let raw_dot = run_git(&dot_wt, &home, &[dot_args[0], dot_args[1], "cat-file", "commit", "HEAD"]).stdout;
    let (parsed_dot, records_dot) = git_bolt::chain::parse_commit_links_oid(raw_dot, git_bolt::git::ObjectFormat::Sha1).unwrap();
    assert!(matches!(records_dot.as_slice(), [record] if record.matches(&parsed_dot)));
    let outer_after_2 = String::from_utf8_lossy(&run_git(&enclosing_sha1, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    assert_eq!(outer_before, outer_after_2, "enclosing repo HEAD must remain untouched after --git-dir post-commit");

    let _ = fs::remove_dir_all(&root);
}

/// Round-4 multi-family audit regressions:
/// 1. Long (>= 40 chars) non-hex `blake3-` pin tokens (e.g. 63/65-char typo or `-rc1` suffix) fail closed per SPEC §4.
/// 2. `VerifySession` invalidates cached entries when reused across a different repository.
/// 3. Conflicting repeated `--expect` flags on `git bolt check` fail closed.
/// 4. `insert_bolt_headers` on a body-less commit without `committer` ending in `\n` keeps headers in the header block.
/// 5. `bolt-parent <unknown>` without any `bolt-tree` header is rejected as `Malformed`.
/// 6. `encode_canonical_tree` rejects mode/target mismatches (`160000` paired with `Blob`).
/// 7. `fsck` checks detached `HEAD` commits not reachable from `refs/*`.
#[test]
fn audit_r4_pins_session_isolation_headers_canonical_and_detached_fsck() {
    use git_bolt::canonical::{CanonicalTreeEntryOid, CanonicalTreeTargetOid, encode_canonical_tree_oid};
    use git_bolt::chain::{VerifySession, inspect_commit_chain_in_session_oid};
    use git_bolt::hex::extract_digest_pin_from_refname;

    // 1. Long non-hex malformed pins fail closed per SPEC §4.
    let typo63 = format!("refs/tags/v1+blake3-{}g", "a".repeat(62));
    assert!(extract_digest_pin_from_refname(&typo63).is_err(), "63-char non-hex pin must error");
    let suffix68 = format!("refs/tags/v1+blake3-{}-rc1", "a".repeat(64));
    assert!(extract_digest_pin_from_refname(&suffix68).is_err(), "64-hex-with-suffix pin must error");
    let forty_z = format!("refs/tags/v1+blake3-{}", "z".repeat(40));
    assert!(extract_digest_pin_from_refname(&forty_z).is_err(), "40-char payload must error");
    assert_eq!(extract_digest_pin_from_refname("refs/heads/blake3-v2").unwrap(), None);

    // 4. Body-less commit without `committer` ending in single LF stays in header block.
    let tree_oid = GitOid::Sha1([0x11u8; 20]);
    let tree_dig = B31Digest::from_hex(&"22".repeat(32)).unwrap();
    let raw_no_committer = format!("tree {}\nauthor A <a@b> 0 +0000\n", tree_oid.to_hex());
    let rec = LinkRecord::new((tree_oid, tree_dig), vec![], B31GitlinkMap::new()).unwrap();
    let stamped = insert_link_record(raw_no_committer.as_bytes(), &rec).unwrap();
    let stamped_s = String::from_utf8(stamped).unwrap();
    assert!(!stamped_s.contains("\n\n"), "headers must not spill into body: {stamped_s:?}");
    assert!(stamped_s.ends_with('\n'));
    assert!(parse_commit_oid(stamped_s.into_bytes(), ObjectFormat::Sha1).is_ok());

    // 5. `bolt-parent <unknown>` without any `bolt-tree` header and duplicate `bolt-tree blake3` headers are `Malformed`.
    let bad_unknown = format!("tree {}\nauthor A <a@b> 0 +0000\ncommitter A <a@b> 0 +0000\nbolt-parent future payload\n\nhi\n", tree_oid.to_hex());
    assert!(parse_commit_oid(bad_unknown.into_bytes(), ObjectFormat::Sha1).is_err(), "bolt-parent without bolt-tree must fail as malformed");
    let dup_tree = format!(
        "tree {}\nauthor A <a@b> 0 +0000\ncommitter A <a@b> 0 +0000\nbolt-tree blake3 {} {}\nbolt-tree blake3 {} {}\n\nhi\n",
        tree_oid.to_hex(),
        tree_oid.to_hex(),
        tree_dig.to_hex(),
        tree_oid.to_hex(),
        tree_dig.to_hex(),
    );
    assert!(parse_commit_oid(dup_tree.into_bytes(), ObjectFormat::Sha1).is_err(), "duplicate bolt-tree blake3 headers must fail as malformed");

    // 6. `encode_canonical_tree_oid` rejects mode/target mismatch and non-canonical leading zero.
    let bad_entry =
        CanonicalTreeEntryOid { mode: b"160000".to_vec(), mode_val: 0o160000, name: b"sub".to_vec(), target: CanonicalTreeTargetOid::Blob([0u8; 32]) };
    assert!(encode_canonical_tree_oid(&[bad_entry]).is_err(), "160000 with Blob target must be rejected");
    let bad_mode =
        CanonicalTreeEntryOid { mode: b"040000".to_vec(), mode_val: 0o040000, name: b"dir".to_vec(), target: CanonicalTreeTargetOid::Tree([0u8; 32]) };
    assert!(encode_canonical_tree_oid(&[bad_mode]).is_err(), "leading-zero mode 040000 must be rejected");

    // 2, 3, 7: Cross-repo VerifySession isolation, conflicting --expect, and detached HEAD fsck.
    let root = temp_dir("audit-r4");
    let home = root.join("home");
    let repo_a = root.join("repo-a");
    let repo_b = root.join("repo-b");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_a).unwrap();
    fs::create_dir_all(&repo_b).unwrap();

    run_git(&repo_a, &home, &["init", "-b", "main"]);
    fs::write(repo_a.join("f.txt"), "repo a\n").unwrap();
    run_git(&repo_a, &home, &["add", "f.txt"]);
    run_git(&repo_a, &home, &["commit", "-m", "a1"]);
    let mut ra = GitRepo::open(Some(&repo_a)).unwrap();
    let a1 = ra.rev_parse_oid("HEAD").unwrap();
    let sa1 = add_blake3_headers_to_commit(&mut ra, &a1).unwrap();
    run_git(&repo_a, &home, &["update-ref", "refs/heads/main", &sa1.to_hex()]);

    run_git(&repo_b, &home, &["init", "-b", "main"]);
    fs::write(repo_b.join("g.txt"), "repo b\n").unwrap();
    run_git(&repo_b, &home, &["add", "g.txt"]);
    run_git(&repo_b, &home, &["commit", "-m", "b1"]);
    let mut rb = GitRepo::open(Some(&repo_b)).unwrap();

    let ctx = ContextKeys::new();
    let mut session = VerifySession::new(true);
    let rep_a = inspect_commit_chain_in_session_oid(&mut ra, &ctx, &sa1, None, true, &mut session).unwrap();
    assert_eq!(rep_a.status, CommitmentStatus::Verified);
    // Asking the SAME session about `sa1` inside `repo_b` (which does NOT contain `sa1`) MUST fail!
    let rep_b = inspect_commit_chain_in_session_oid(&mut rb, &ctx, &sa1, None, true, &mut session);
    assert!(rep_b.is_err(), "VerifySession must NOT return repo A's cached Verified commit for repo B");

    // 3. Conflicting repeated `--expect` flags must fail closed.
    let dig_a = git_bolt::base32::to_crockford_32(&rep_a.digest.unwrap());
    let dig_other = format!("{}1", "0".repeat(51));
    let chk = run_bolt_raw(&repo_a, &home, &["check", "HEAD", "--expect", &dig_other, "--expect", &dig_a]);
    assert!(!chk.status.success(), "conflicting repeated --expect must fail closed");
    assert!(String::from_utf8_lossy(&chk.stderr).contains("conflicting --expect"));

    // 7. Detached HEAD carrying commit not reachable from any `refs/*` is still audited by `fsck`!
    run_git(&repo_a, &home, &["checkout", "--detach", "HEAD"]);
    fs::write(repo_a.join("f.txt"), "detached tampered\n").unwrap();
    run_git(&repo_a, &home, &["add", "f.txt"]);
    run_git(&repo_a, &home, &["commit", "-m", "detached"]);
    let det_raw = String::from_utf8(run_git(&repo_a, &home, &["cat-file", "commit", "HEAD"]).stdout).unwrap();
    let det_tree = det_raw.lines().next().unwrap().strip_prefix("tree ").unwrap();
    let forged_det = det_raw.replacen("\n\n", &format!("\nbolt-tree blake3 {det_tree} {}\nbolt-parent blake3 {}\n\n", "0".repeat(64), "0".repeat(64)), 1);
    let git = git_bolt::git::resolve_real_git().unwrap();
    let mut ho = Command::new(&git)
        .current_dir(&repo_a)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["hash-object", "-t", "commit", "-w", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(ho.stdin.as_mut().unwrap(), forged_det.as_bytes()).unwrap();
    let forged_oid = String::from_utf8(ho.wait_with_output().unwrap().stdout).unwrap().trim().to_owned();
    run_git(&repo_a, &home, &["update-ref", "--no-deref", "HEAD", &forged_oid]);
    let fsck = run_bolt_raw(&repo_a, &home, &["fsck"]);
    assert!(!fsck.status.success(), "fsck must audit detached HEAD and reject forged carrying commit");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn audit_rc110_descriptive_branch_pin_symref_and_shallow_merge_sibling_blob() {
    use git_bolt::canonical::ContextKeys;
    use git_bolt::chain::{add_blake3_headers_to_commit, inspect_commit_chain_oid};
    use git_bolt::git::GitRepo;
    use git_bolt::hex::extract_digest_pin_from_refname;
    use git_bolt::hooks::{RefTarget, verify_ref_batch};

    // 1. Descriptive hyphenated branch names with `blake3-` >= 40 chars are NOT pins!
    assert_eq!(extract_digest_pin_from_refname("refs/heads/blake3-migrate-hashing-subsystem-to-new-streaming-api").unwrap(), None);
    // Suffixed hex pins and unhyphenated >= 40-char non-hex tokens still fail closed.
    assert!(extract_digest_pin_from_refname(&format!("refs/tags/v1+blake3-{}-rc1", "a".repeat(64))).is_err());
    assert!(extract_digest_pin_from_refname(&format!("refs/tags/v1+blake3-{}", "z".repeat(40))).is_err());

    // 2. Symbolic ref update under a `+blake3-<64-hex>` pinned refname MUST be rejected!
    let root = temp_dir("audit-rc110");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    run_git(&repo_dir, &home, &["init", "-b", "main"]);
    fs::write(repo_dir.join("base.txt"), "base\n").unwrap();
    run_git(&repo_dir, &home, &["add", "base.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "root"]);
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let pinned_ref = format!("refs/tags/v1+blake3-{}", "a".repeat(64));
    let sym_err = verify_ref_batch(&mut repo, &[upd(pinned_ref.clone(), RefTarget::Symbolic(b"refs/heads/main".to_vec()))]);
    assert!(sym_err.is_err(), "pinned ref targeting a symref must be rejected");
    let tx_line = format!("{} ref:refs/heads/main {pinned_ref}\n", "0".repeat(40));
    let mut hook = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["__hook-reference-transaction", "prepared"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(hook.stdin.as_mut().unwrap(), tx_line.as_bytes()).unwrap();
    let hook_out = hook.wait_with_output().unwrap();
    assert!(!hook_out.status.success(), "reference-transaction hook must reject pinned symref-only batch");

    // 3. Plain merge parent with 1 shallow graft arm + 1 missing-blob sibling arm MUST fail in BOTH parent orders!
    for graft_first in [true, false] {
        let mdir = root.join(if graft_first { "merge-graft-first" } else { "merge-missing-first" });
        fs::create_dir_all(&mdir).unwrap();
        run_git(&mdir, &home, &["init", "-b", "main"]);
        fs::write(mdir.join("r.txt"), "root\n").unwrap();
        run_git(&mdir, &home, &["add", "r.txt"]);
        run_git(&mdir, &home, &["commit", "-m", "root"]);

        // Arm A (will become shallow graft): two commits deep so it has a parent when grafted
        run_git(&mdir, &home, &["checkout", "-q", "-b", "arm-graft"]);
        fs::write(mdir.join("g.txt"), "graft-arm\n").unwrap();
        run_git(&mdir, &home, &["add", "g.txt"]);
        run_git(&mdir, &home, &["commit", "-m", "graft commit"]);
        let graft_sha = String::from_utf8(run_git(&mdir, &home, &["rev-parse", "HEAD"]).stdout).unwrap().trim().to_owned();

        // Arm B (sibling arm with unique blob we will delete!)
        run_git(&mdir, &home, &["checkout", "-q", "main"]);
        run_git(&mdir, &home, &["checkout", "-q", "-b", "arm-missing"]);
        let unique_content = format!("missing-blob-content-{graft_first}\n");
        fs::write(mdir.join("missing.txt"), &unique_content).unwrap();
        run_git(&mdir, &home, &["add", "missing.txt"]);
        run_git(&mdir, &home, &["commit", "-m", "sibling commit"]);
        let blob_sha = String::from_utf8(run_git(&mdir, &home, &["rev-parse", "HEAD:missing.txt"]).stdout).unwrap().trim().to_owned();

        // Merge in chosen parent order so plain merge M has parents (arm-graft, arm-missing) or vice versa.
        if graft_first {
            run_git(&mdir, &home, &["checkout", "-q", "arm-graft"]);
            run_git(&mdir, &home, &["merge", "--no-ff", "-m", "plain merge", "arm-missing"]);
        } else {
            run_git(&mdir, &home, &["checkout", "-q", "arm-missing"]);
            run_git(&mdir, &home, &["merge", "--no-ff", "-m", "plain merge", "arm-graft"]);
        }

        // Create a carrying commit on top of the plain merge.
        fs::write(mdir.join("tip.txt"), "tip\n").unwrap();
        run_git(&mdir, &home, &["add", "tip.txt"]);
        run_git(&mdir, &home, &["commit", "-m", "carrying tip"]);
        let mut mr = GitRepo::open(Some(&mdir)).unwrap();
        let raw_tip = mr.rev_parse_oid("HEAD").unwrap();
        let carrying_tip = add_blake3_headers_to_commit(&mut mr, &raw_tip).unwrap();
        run_git(&mdir, &home, &["update-ref", "HEAD", &carrying_tip.to_hex()]);

        // Now mark `arm-graft` as a `.git/shallow` graft AND delete the loose blob from `arm-missing`!
        fs::write(mdir.join(".git/shallow"), format!("{graft_sha}\n")).unwrap();
        let blob_path = mdir.join(".git/objects").join(&blob_sha[..2]).join(&blob_sha[2..]);
        fs::remove_file(&blob_path).expect("remove loose sibling blob");

        let mut mr2 = GitRepo::open(Some(&mdir)).unwrap();
        let res = inspect_commit_chain_oid(&mut mr2, &ContextKeys::new(), &carrying_tip, None, true, true);
        assert!(res.is_err(), "graft_first={graft_first}: shallow graft on one merge arm MUST NOT mask missing blob on sibling arm (got {res:?})");
    }

    // 4. Partial/promisor clone (`--filter=blob:none`) missing-object error explains why and gives `git fetch --refetch --no-filter`.
    let origin_bare = root.join("partial-origin.git");
    let seed = root.join("partial-seed");
    let partial = root.join("partial-clone");
    fs::create_dir_all(&origin_bare).unwrap();
    fs::create_dir_all(&seed).unwrap();
    run_git(&origin_bare, &home, &["init", "--bare", "-b", "main"]);
    run_git(&origin_bare, &home, &["config", "uploadpack.allowFilter", "true"]);
    run_git(&seed, &home, &["init", "-b", "main"]);
    fs::write(seed.join("f.txt"), "blob-v1\n").unwrap();
    run_git(&seed, &home, &["add", "f.txt"]);
    run_git(&seed, &home, &["commit", "-m", "v1"]);
    fs::write(seed.join("f.txt"), "blob-v2\n").unwrap();
    run_git(&seed, &home, &["add", "f.txt"]);
    run_git(&seed, &home, &["commit", "-m", "v2"]);
    run_git(&seed, &home, &["push", origin_bare.to_str().unwrap(), "main"]);
    run_git(&root, &home, &["clone", "--filter=blob:none", &format!("file://{}", origin_bare.display()), partial.to_str().unwrap()]);
    let pchk = run_bolt_raw(&partial, &home, &["check", "HEAD"]);
    assert!(!pchk.status.success(), "partial clone missing ancestor blob must fail closed");
    let p_err = String::from_utf8_lossy(&pchk.stderr);
    assert!(
        p_err.contains("partial/promisor clone") && p_err.contains("git fetch --refetch --no-filter"),
        "expected actionable partial-clone hint, got: {p_err}"
    );

    let _ = fs::remove_dir_all(&root);
}

/// Issue #75: Global `git-bolt` must not break `git clone` when invoked from either a non-Git
/// directory or from inside a different Git repository (Git passes the newly cloned repo via
/// `GIT_DIR` to `reference-transaction` hooks while keeping `cwd` at the caller's directory).
#[test]
fn issue_75_global_git_clone_honors_git_dir_from_non_repo_and_other_repo() {
    let root = temp_dir("issue-75-clone");
    let home = root.join("home");
    let upstream = root.join("upstream");
    let other_repo = root.join("other-repo");
    let non_repo = root.join("non-repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&upstream).unwrap();
    fs::create_dir_all(&other_repo).unwrap();
    fs::create_dir_all(&non_repo).unwrap();

    run_git(&upstream, &home, &["init", "-b", "main"]);
    fs::write(upstream.join("a.txt"), "hello\n").unwrap();
    run_git(&upstream, &home, &["add", "a.txt"]);
    run_git(&upstream, &home, &["commit", "-m", "initial"]);

    run_git(&other_repo, &home, &["init", "-b", "main"]);
    fs::write(other_repo.join("b.txt"), "unrelated\n").unwrap();
    run_git(&other_repo, &home, &["add", "b.txt"]);
    run_git(&other_repo, &home, &["commit", "-m", "unrelated"]);

    // Enable global hooks (only if Git 2.54+ native hooks are supported).
    let en = run_bolt_raw(&non_repo, &home, &["enable", "--stamp-commits"]);
    if !en.status.success() {
        let _ = fs::remove_dir_all(&root);
        return;
    }

    // 1. `git clone` from a non-Git directory must succeed.
    let dest1 = root.join("dest-from-non-repo");
    run_git(&non_repo, &home, &["clone", upstream.to_str().unwrap(), dest1.to_str().unwrap()]);
    assert!(dest1.join("a.txt").exists());

    // 2. `git clone` from inside another Git repository must succeed (not look up cloned OIDs in `other_repo`).
    let dest2 = root.join("dest-from-other-repo");
    run_git(&other_repo, &home, &["clone", upstream.to_str().unwrap(), dest2.to_str().unwrap()]);
    assert!(dest2.join("a.txt").exists());

    // 3. `git clone` of a SHA-256 repository from inside a SHA-1 repository must also succeed.
    let upstream256 = root.join("upstream-256");
    fs::create_dir_all(&upstream256).unwrap();
    run_git(&upstream256, &home, &["init", "--object-format=sha256", "-b", "main"]);
    fs::write(upstream256.join("s.txt"), "sha256\n").unwrap();
    run_git(&upstream256, &home, &["add", "s.txt"]);
    run_git(&upstream256, &home, &["commit", "-m", "sha256 commit"]);
    let dest3 = root.join("dest-sha256-from-sha1");
    run_git(&other_repo, &home, &["clone", upstream256.to_str().unwrap(), dest3.to_str().unwrap()]);
    assert!(dest3.join("s.txt").exists());

    let _ = fs::remove_dir_all(&root);
}
