//! Regression tests for the pre-registered v5.0.0 3-family security & correctness audit
//! (`audits/v5.0.0/`).

include!("../tools/require_nextest.rs");

use git_bolt::anchor::{tag_has_bolt_anchor, validate_tag_prefix};
use git_bolt::base32::to_crockford_32;
use git_bolt::canonical::ContextKeys;
use git_bolt::chain::DigestCache;
use git_bolt::error::FailureKind;
use git_bolt::evidence::is_detector_refusal;
use git_bolt::git::{GitOid, GitRepo, ObjKind, ObjectFormat};
use git_bolt::hex::{extract_digest_pin_from_refname, to_hex};
use git_bolt::hooks::{coverage_report, fsck_repo};
use git_bolt::index::{FetchOptions, IndexQuery, fetch_index};
use git_bolt::notebook::{Notebook, scan_repo_to_path};
use git_bolt::pins::{parse_lockfile, parse_workflow_file};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("git-bolt-v5-audit-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn bolt_bin() -> &'static str {
    env!("CARGO_BIN_EXE_git-bolt")
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
        .args(args)
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
fn p02_partial_legacy_tsv_upgrade_preserves_unobserved_stamped_commits() {
    let tmp = TestDir::new("v5-audit-nb01");
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    fs::create_dir_all(&repo_a).unwrap();
    fs::create_dir_all(&repo_b).unwrap();

    // Create two independent repos with v3-stamped commits whose H1 != H3.
    let make_stamped = |dir: &Path, fname: &str, body: &str| -> (GitOid, [u8; 32], [u8; 32]) {
        run_git(dir, &["init", "-b", "main"]);
        fs::write(dir.join(fname), body).unwrap();
        run_git(dir, &["add", fname]);
        run_git(dir, &["commit", "-m", "initial"]);
        let out_stamp =
            Command::new(bolt_bin()).current_dir(dir).env("HOME", dir).env("GIT_CONFIG_NOSYSTEM", "1").args(["__hook-post-commit"]).output().unwrap();
        assert!(out_stamp.status.success(), "post-commit stamp failed: {}", String::from_utf8_lossy(&out_stamp.stderr));
        let mut repo = GitRepo::open(Some(dir)).unwrap();
        let new_oid = repo.rev_parse_oid("HEAD").unwrap();
        let ctx = ContextKeys::new();
        let mut dc = DigestCache::memory_only();
        let h1 = git_bolt::chain::compute_commit_digest_oid(&mut repo, &ctx, &new_oid, &mut dc).unwrap();
        let mut sess = git_bolt::chain::VerifySession::new(false);
        let _ = git_bolt::chain::verify_commit_chain_in_session_oid(&mut repo, &ctx, &new_oid, None, true, &mut sess).unwrap();
        let h3 = *sess.links(&new_oid).unwrap().digest.unwrap().as_bytes();
        assert_ne!(h1, h3, "v3-stamped commit must have H1 != H3");
        (new_oid, h1, h3)
    };

    let (oid_a, h1_a, h3_a) = make_stamped(&repo_a, "a.txt", "alpha\n");
    let (oid_b, h1_b, h3_b) = make_stamped(&repo_b, "b.txt", "beta\n");

    // 1. Single-file legacy TSV holding BOTH stamped commits as H1.
    let single_nb = tmp.path().join("legacy-single.tsv");
    let seed = format!("# git-bolt-notebook-v1\ncommit\t{}\t{}\ncommit\t{}\t{}\n", oid_a.to_hex(), to_hex(&h1_a), oid_b.to_hex(), to_hex(&h1_b));
    fs::write(&single_nb, &seed).unwrap();

    // Scan ONLY repo_a first (upgrades oid_a to H3; oid_b stays marked LegacyCommitH1!).
    let mut r_a = GitRepo::open(Some(&repo_a)).unwrap();
    scan_repo_to_path(&mut r_a, &single_nb, false, false).expect("first scan of repo_a must upgrade cleanly");
    assert_eq!(Notebook::load(&single_nb).unwrap().get(ObjKind::Commit, &oid_a), Some(h3_a));

    // Scan repo_b second: MUST NOT trigger a false exit-2 on oid_b!
    let mut r_b = GitRepo::open(Some(&repo_b)).unwrap();
    scan_repo_to_path(&mut r_b, &single_nb, false, false).expect("second scan of repo_b must upgrade oid_b without false exit-2");
    assert_eq!(Notebook::load(&single_nb).unwrap().get(ObjKind::Commit, &oid_b), Some(h3_b));

    // 2. Sharded directory legacy `.tsv` overlay: put BOTH commits into their respective `.tsv` shards,
    // plus add an extra dummy commit sharing shard byte with oid_a to test partial shard migration!
    let shard_dir = tmp.path().join("sharded-nb");
    fs::create_dir_all(&shard_dir).unwrap();
    let shard_a = shard_dir.join(format!("{:02x}.tsv", oid_a.as_bytes()[0]));
    let shard_b = shard_dir.join(format!("{:02x}.tsv", oid_b.as_bytes()[0]));
    if shard_a == shard_b {
        fs::write(&shard_a, &seed).unwrap();
    } else {
        fs::write(&shard_a, format!("# git-bolt-notebook-v1\ncommit\t{}\t{}\n", oid_a.to_hex(), to_hex(&h1_a))).unwrap();
        fs::write(&shard_b, format!("# git-bolt-notebook-v1\ncommit\t{}\t{}\n", oid_b.to_hex(), to_hex(&h1_b))).unwrap();
    }
    scan_repo_to_path(&mut r_a, &shard_dir, false, false).expect("sharded scan of repo_a succeeds");
    // Original `.tsv` must remain untouched on disk!
    assert!(shard_a.is_file(), "legacy .tsv shard must stay untouched on disk");
    scan_repo_to_path(&mut r_b, &shard_dir, false, false).expect("sharded scan of repo_b succeeds without false exit-2");
    assert_eq!(Notebook::load(&shard_dir.join(format!("{:02x}.nb", oid_b.as_bytes()[0]))).unwrap().get(ObjKind::Commit, &oid_b), Some(h3_b));
}

#[test]
fn p02_intra_batch_seen_twice_caught_on_legacy_tsv_commit() {
    let tmp = TestDir::new("v5-audit-nb04");
    let nb_path = tmp.path().join("book.tsv");
    let oid = GitOid::from_hex("1111111111111111111111111111111111111111", ObjectFormat::Sha1).unwrap();
    let h1 = [0xaa; 32];
    fs::write(&nb_path, format!("# git-bolt-notebook-v1\ncommit\t{}\t{}\n", oid.to_hex(), to_hex(&h1))).unwrap();
    let mut nb = Notebook::load(&nb_path).unwrap();
    let err = nb.merge_observations(&[(ObjKind::Commit, oid, h1), (ObjKind::Commit, oid, [0xbb; 32])]).unwrap_err();
    assert_eq!(err.kind(), FailureKind::SeenTwice, "intra-batch disagreement must raise SeenTwice: {err}");
}

#[test]
fn p08_yaml_flow_multiline_and_unclosed_quote_and_colon_key_rejected() {
    let tmp = TestDir::new("v5-audit-p08-yaml");

    // P08-01: flow-collection multi-line plain scalar continuation hiding `uses:` behind leading `"`.
    let p1 = tmp.path().join("flow-multiline.yml");
    fs::write(&p1, "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps: [ { name: foo\n      \"bar, uses: evil/action@main, with: { k: a\"b } } ]\n")
        .unwrap();
    assert!(parse_workflow_file(&p1).is_err(), "P08-01 flow continuation hiding uses: must fail closed");

    // P08-03: unclosed quoted scalar on its own line attempting to arm a block-scalar skip.
    let p3 = tmp.path().join("unclosed-quote.yml");
    fs::write(
        &p3,
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n      NOTE:\n        \"see\nx: |\n        below\"\n    steps:\n      - uses: evil/action@main\n",
    )
    .unwrap();
    assert!(parse_workflow_file(&p3).is_err(), "P08-03 unclosed quoted scalar must fail closed");

    // P08-04: colon inside quoted key hiding flow collection `[ { uses: ... } ]`.
    let p4 = tmp.path().join("colon-key.yml");
    fs::write(&p4, "jobs:\n  build:\n    strategy:\n      matrix:\n        \"k:v\": &s [ { uses: evil/action@main } ]\n    steps: *s\n").unwrap();
    assert!(parse_workflow_file(&p4).is_err(), "P08-04 colon-bearing key hiding flow uses: must fail closed");
}

#[test]
fn p08_legacy_v2_tree_lock_entry_preserves_legacy_h1_flag() {
    let tmp = TestDir::new("v5-audit-p08-v2lock");
    let lock = tmp.path().join("pins.lock");
    let oid_hex = "a".repeat(40);
    let dig_hex = "b".repeat(64);
    fs::write(&lock, format!("# git-bolt-pins-v2\nactions/checkout\t{oid_hex}\ttree:blake3:{dig_hex}\n")).unwrap();
    let entries = parse_lockfile(&lock).expect("legacy v2 lockfile must parse");
    let oid = GitOid::from_hex(&oid_hex, ObjectFormat::Sha1).unwrap();
    let entry = entries.get(&("actions/checkout".to_owned(), oid)).expect("entry present");
    assert!(entry.legacy_h1, "P08-02: legacy # git-bolt-pins-v2 tree entries MUST have legacy_h1 == true");
    assert!(entry.display_digest().starts_with("tree:blake3:"), "legacy tree entry must format as tree:blake3:");
}

#[test]
fn p01_tag_prefix_word_boundary_and_tag_has_bolt_anchor_normalization() {
    let dig = to_crockford_32(&[0x42; 32]);
    // P01-1 / F1: validate_tag_prefix must reject uppercase and /-delimited pins.
    assert!(validate_tag_prefix("v5.0.0+B3-rc1").is_err());
    assert!(validate_tag_prefix(&format!("rel/b3-{dig}")).is_err());
    assert!(validate_tag_prefix("nightly.b3-20250101").is_err());

    // F2 / P03-05: descriptive branch/tag names without word-boundary pins must be allowed!
    assert_eq!(extract_digest_pin_from_refname("refs/heads/web3-20240101").unwrap(), None);
    assert_eq!(extract_digest_pin_from_refname("refs/tags/lib3-a1b2c3d4").unwrap(), None);
    assert_eq!(extract_digest_pin_from_refname("refs/heads/b3-benchmarks").unwrap(), None);

    // P01-4: tag_has_bolt_anchor accepts both bare and refs/tags/-prefixed names.
    let tmp = TestDir::new("v5-audit-p01-has-anchor");
    let dir = tmp.path().join("repo");
    fs::create_dir_all(&dir).unwrap();
    run_git(&dir, &["init", "-b", "main"]);
    run_git(&dir, &["config", "user.name", "Tester"]);
    run_git(&dir, &["config", "user.email", "t@example.invalid"]);
    fs::write(dir.join("f.txt"), "hi\n").unwrap();
    run_git(&dir, &["add", "f.txt"]);
    run_git(&dir, &["commit", "-m", "init"]);
    let out = Command::new(bolt_bin())
        .current_dir(&dir)
        .env("HOME", tmp.path())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["tag", "v5.0.0", "--unsigned", "-m", "Release"])
        .output()
        .unwrap();
    assert!(out.status.success(), "create tag failed: {}", String::from_utf8_lossy(&out.stderr));
    let mut repo = GitRepo::open(Some(&dir)).unwrap();
    assert!(tag_has_bolt_anchor(&mut repo, "v5.0.0").unwrap());
    assert!(tag_has_bolt_anchor(&mut repo, "refs/tags/v5.0.0").unwrap());

    // Mixed-profile tag (+b3- name + Bolt-Commit: blake3: body) must fail as exit 1 (PolicyOrInvalid), not exit 2!
    let h1_hex = "1".repeat(64);
    let mixed_name = format!("v5.0.0+b3-{dig}");
    let head = run_git(&dir, &["rev-parse", "HEAD"]);
    run_git(&dir, &["tag", "-a", &mixed_name, "-m", &format!("Mixed\n\nBolt-Commit: blake3:{h1_hex}\n"), &head]);
    let res = git_bolt::anchor::verify_anchor_tag(
        &mut repo,
        &mixed_name,
        git_bolt::anchor::VerifyTagOpts { verify_sig: false, mode: git_bolt::anchor::VerifyTagMode::Commit { require_carrying: false }, allow_shallow: false },
    );
    let err = res.unwrap_err();
    assert_eq!(err.kind(), FailureKind::PolicyOrInvalid, "mixed-profile tag must be policy (exit 1), got: {err}");
}

#[test]
fn p03_index_fetch_rejects_refs_bolt_symrefs_and_broken_offline_into() {
    let tmp = TestDir::new("v5-audit-p03");
    let dir = tmp.path().join("repo");
    fs::create_dir_all(&dir).unwrap();
    run_git(&dir, &["init", "-b", "main"]);
    fs::write(dir.join("a.txt"), "hello\n").unwrap();
    run_git(&dir, &["add", "a.txt"]);
    run_git(&dir, &["commit", "-m", "init"]);

    let mut repo = GitRepo::open(Some(&dir)).unwrap();
    let q = IndexQuery::parse(&to_crockford_32(&[0x11; 32])).unwrap();

    // P03 / Gemini #4: `--into refs/bolt` rejected (prevents D/F conflict blocking refs/bolt/index).
    let err = fetch_index(&mut repo, dir.to_str().unwrap(), &q, &FetchOptions { into_ref: Some("refs/bolt".into()), strict: false }).unwrap_err();
    assert_eq!(err.kind(), FailureKind::PolicyOrInvalid);

    // P03-07 / Gemini #3: symbolic `--into` rejected.
    run_git(&dir, &["symbolic-ref", "refs/heads/sym", "refs/heads/main"]);
    let err = fetch_index(&mut repo, dir.to_str().unwrap(), &q, &FetchOptions { into_ref: Some("refs/heads/sym".into()), strict: false }).unwrap_err();
    assert_eq!(err.kind(), FailureKind::PolicyOrInvalid);

    // P03-02 / Gemini #2: offline `--into` pointing at a commit with broken `bolt-tree` propagates exit 2!
    let tree = run_git(&dir, &["rev-parse", "HEAD^{tree}"]);
    let forged = format!("tree {tree}\nauthor E <e@e> 1 +0000\ncommitter E <e@e> 1 +0000\nbolt-tree blake3 {tree} {}\n\nforged\n", "0".repeat(64));
    let mut child = Command::new("git")
        .current_dir(&dir)
        .args(["hash-object", "-t", "commit", "-w", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.as_mut().unwrap().write_all(forged.as_bytes()).unwrap();
    let bad_oid = String::from_utf8_lossy(&child.wait_with_output().unwrap().stdout).trim().to_owned();
    run_git(&dir, &["update-ref", "refs/heads/broken", &bad_oid]);
    let err = fetch_index(&mut repo, dir.to_str().unwrap(), &q, &FetchOptions { into_ref: Some("refs/heads/broken".into()), strict: false }).unwrap_err();
    assert_eq!(err.kind(), FailureKind::StatedDigest, "broken --into commitment must propagate exit 2, got: {err}");
}

#[test]
fn p07_transitive_symref_to_index_ref_rejected_even_when_unborn() {
    let tmp = TestDir::new("v5-audit-p07-symref");
    let dir = tmp.path().join("repo");
    fs::create_dir_all(&dir).unwrap();
    run_git(&dir, &["init", "-b", "main"]);
    fs::write(dir.join("a.txt"), "hello\n").unwrap();
    run_git(&dir, &["add", "a.txt"]);
    run_git(&dir, &["commit", "-m", "init"]);

    // Point refs/heads/alias -> refs/bolt/index (unborn!), then point HEAD -> refs/heads/alias.
    run_git(&dir, &["symbolic-ref", "refs/heads/alias", "refs/bolt/index"]);
    run_git(&dir, &["symbolic-ref", "HEAD", "refs/heads/alias"]);

    let mut repo = GitRepo::open(Some(&dir)).unwrap();
    let fsck_err = fsck_repo(&mut repo, true, None).unwrap_err().to_string();
    assert!(fsck_err.contains("HEAD cannot symbolically target"), "fsck must reject transitive HEAD -> alias -> refs/bolt/index, got: {fsck_err}");
    let cov_err = coverage_report(&mut repo, false, None).unwrap_err().to_string();
    assert!(cov_err.contains("HEAD cannot symbolically target"), "coverage must reject transitive HEAD -> alias -> refs/bolt/index, got: {cov_err}");

    // Also test reference-transaction hook rejects `HEAD -> refs/heads/alias` (symref-only batch!).
    let tx_line = b"ref:refs/heads/main ref:refs/heads/alias HEAD\n";
    let mut child = Command::new(bolt_bin())
        .current_dir(&dir)
        .env("HOME", tmp.path())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["__hook-reference-transaction", "prepared"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.as_mut().unwrap().write_all(tx_line).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success(), "reference-transaction hook must reject transitive symref to refs/bolt/index");
}

#[test]
fn p09_full_hex_rev_and_p10_detector_anchoring_and_legacy_expect_cli() {
    let tmp = TestDir::new("v5-audit-p09-p10-p11");
    let dir = tmp.path().join("repo");
    fs::create_dir_all(&dir).unwrap();
    run_git(&dir, &["init", "-b", "main"]);
    fs::write(dir.join("a.txt"), "hello\n").unwrap();
    run_git(&dir, &["add", "a.txt"]);
    run_git(&dir, &["commit", "-m", "init"]);

    let head = run_git(&dir, &["rev-parse", "HEAD"]);
    // Plant a tag named after the full 40-hex commit OID (P09-01).
    run_git(&dir, &["tag", &head, "HEAD"]);
    let mut repo = GitRepo::open(Some(&dir)).unwrap();
    assert_eq!(repo.resolve_full_refname(&head).unwrap(), None, "P09-01: full-hex OID must not resolve as a ref");

    // P10-02: unanchored path-injected detector phrasing must NOT forge DetectorWitness.
    assert!(!is_detector_refusal("fatal: detected dubious ownership in repository at '/tmp/appears to be part of a collision attack'"));
    assert!(!is_detector_refusal("fatal: unable to read '/tmp/sha1 collision found with /config': Permission denied"));
    assert!(is_detector_refusal("fatal: SHA1 COLLISION FOUND WITH 1234567890abcdef1234567890abcdef12345678 !"));
    assert!(is_detector_refusal("error: SHA-1 appears to be part of a collision attack: 1234567890abcdef1234567890abcdef12345678"));

    // Legacy 64-hex --expect on CLI (`check_history.py` CI regression).
    let ctx = ContextKeys::new();
    let head_oid = repo.rev_parse_oid("HEAD").unwrap();
    let mut dc = DigestCache::memory_only();
    let h1 = git_bolt::chain::compute_commit_digest_oid(&mut repo, &ctx, &head_oid, &mut dc).unwrap();
    let h1_hex = to_hex(&h1);
    let ok = Command::new(bolt_bin())
        .current_dir(&dir)
        .env("HOME", tmp.path())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["check", "HEAD", "--expect", &h1_hex])
        .output()
        .unwrap();
    assert!(ok.status.success(), "check --expect <64-hex> must succeed: {}", String::from_utf8_lossy(&ok.stderr));

    let bad = Command::new(bolt_bin())
        .current_dir(&dir)
        .env("HOME", tmp.path())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["check", "HEAD", "--expect", &"0".repeat(64)])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2), "mismatched --expect <64-hex> must exit 2");
}
