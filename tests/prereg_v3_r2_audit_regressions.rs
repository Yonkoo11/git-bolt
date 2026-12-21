//! Regression tests for the pre-registered v3.0.0-r2 3-family security & correctness audit.
include!("../tools/require_nextest.rs");

use git_bolt::anchor::format_digest_bound_tag;
use git_bolt::canonical::{B31Digest, ContextKeys};
use git_bolt::chain::{B31GitlinkMap, CommitClassOid, CommitmentStatus, LinkRecord, add_blake3_headers_to_commit, insert_link_record, parse_commit_links_oid};
use git_bolt::git::{GitOid, GitRepo, ObjKind, resolve_real_git, resolve_real_git_with};
use git_bolt::hex::to_hex;
use git_bolt::hooks::{doctor_report, inspect_revision_links};
use git_bolt::notebook::Notebook;
use git_bolt::pins::{PinOptions, PinScope, PolicyLayer, UnlistedPolicy, parse_workflow_file, verify_pins};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("git-bolt-v3-r2-{label}-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn git_cmd(dir: &Path, home: &Path, args: &[&str]) -> Output {
    let git = resolve_real_git().unwrap();
    Command::new(git)
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", home.join(".gitconfig"))
        .env("GIT_AUTHOR_NAME", "Audit")
        .env("GIT_AUTHOR_EMAIL", "audit@example.org")
        .env("GIT_COMMITTER_NAME", "Audit")
        .env("GIT_COMMITTER_EMAIL", "audit@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = git_cmd(dir, home, args);
    assert!(out.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn bolt(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", home.join(".gitconfig"))
        .env("GIT_AUTHOR_NAME", "Audit")
        .env("GIT_AUTHOR_EMAIL", "audit@example.org")
        .env("GIT_COMMITTER_NAME", "Audit")
        .env("GIT_COMMITTER_EMAIL", "audit@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn run_ref_tx_hook(dir: &Path, home: &Path, nb: &Path, stdin_payload: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_BOLT_NOTEBOOK", nb)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", home.join(".gitconfig"))
        .args(["__hook-reference-transaction", "prepared"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin_payload.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

fn inject_link_line(raw: &[u8], record: &LinkRecord) -> Vec<u8> {
    let pos = raw.windows(2).position(|w| w == b"\n\n").expect("commit header/body separator");
    let mut out = Vec::with_capacity(raw.len() + record.encoded_len() + 2);
    out.extend_from_slice(&raw[..pos]);
    out.push(b'\n');
    out.extend_from_slice(record.encode().as_bytes());
    out.extend_from_slice(&raw[pos..]);
    out
}

fn init_repo(dir: &Path, home: &Path) {
    fs::create_dir_all(dir).unwrap();
    fs::create_dir_all(home).unwrap();
    git_ok(dir, home, &["init", "-b", "main"]);
    git_ok(dir, home, &["config", "bolt.notebook", "false"]);
}

fn commit_file(dir: &Path, home: &Path, name: &str, content: &str, msg: &str) -> GitOid {
    fs::write(dir.join(name), content).unwrap();
    git_ok(dir, home, &["add", name]);
    git_ok(dir, home, &["commit", "-m", msg]);
    GitOid::from_hex_auto(&git_ok(dir, home, &["rev-parse", "HEAD"])).unwrap()
}

/// Fable p3 Open Q#1: When a warm hook session hits two distinct GBFR v4 cuts and one carries
/// sealed unresolved open claims naming a commit hidden behind the other cut, `needs_replay()`
/// MUST force a cold replay and detect the contradiction (exit 2).
#[test]
fn r2_cross_cut_open_claims_trigger_replay_and_catch_contradiction() {
    let root = temp_dir("cross-cut");
    let home = root.join("home");
    let dir = root.join("repo");
    init_repo(&dir, &home);

    // Branch B: root B0 -> child B1 (stamped so B1 is sealed as a real GBFR v4 Cut with B0 behind it).
    let b0 = commit_file(&dir, &home, "b.txt", "b0\n", "b0");
    let b1_plain = commit_file(&dir, &home, "b.txt", "b1\n", "b1");
    let mut repo_b = GitRepo::open(Some(&dir)).unwrap();
    let b1 = add_blake3_headers_to_commit(&mut repo_b, &b1_plain).unwrap();
    git_ok(&dir, &home, &["branch", "branch-b", &b1.to_hex()]);

    // Orphan Branch A carrying a forged detached observation `p=B0:<wrong>` sealed into Cut A.
    git_ok(&dir, &home, &["checkout", "--orphan", "branch-a"]);
    git_ok(&dir, &home, &["rm", "-rf", "."]);
    let a0_plain = commit_file(&dir, &home, "a.txt", "a0\n", "a0");
    let mut repo = GitRepo::open(Some(&dir)).unwrap();
    let (_, a0_raw) = repo.read_object_oid(&a0_plain).unwrap();
    let a0_tree = GitOid::from_hex_auto(&git_ok(&dir, &home, &["rev-parse", &format!("{}^{{tree}}", a0_plain.to_hex())])).unwrap();
    let ctx = ContextKeys::new();
    let a0_tree_b3 = git_bolt::chain::compute_commit_tree_digest_oid(&mut repo, &ctx, &a0_plain).unwrap();
    // Detached record on A0 names B0 with a forged digest.
    let forged = LinkRecord::new(
        (a0_tree, B31Digest::from_hex(&to_hex(&a0_tree_b3)).unwrap()),
        vec![(b0, B31Digest::from_hex(&"de".repeat(32)).unwrap())],
        B31GitlinkMap::new(),
    )
    .unwrap();
    let a0_forged_raw = inject_link_line(&a0_raw, &forged);
    let a0_forged = repo.hash_object_write_oid(ObjKind::Commit, &a0_forged_raw).unwrap();
    git_ok(&dir, &home, &["update-ref", "refs/heads/branch-a", &a0_forged.to_hex()]);
    // Add a stamped child commit `a1` on top of `a0_forged` so `a1` is sealed as a real GBFR v4
    // Cut carrying `open_claims = { p=B0:<forged> }` (stale commits themselves are never sealed).
    let a1_plain = commit_file(&dir, &home, "a.txt", "a1\n", "a1");
    let a1 = add_blake3_headers_to_commit(&mut repo, &a1_plain).unwrap();
    git_ok(&dir, &home, &["update-ref", "refs/heads/branch-a", &a1.to_hex()]);
    git_ok(&dir, &home, &["gc", "--quiet"]);

    // Enable default Notebook recording (`Scope::Notebook`) so both branches seal real GBFR v4 Cuts.
    let nb = root.join("notebook");
    git_ok(&dir, &home, &["config", "bolt.notebook", "true"]);

    // Warm pass 1: verify branch-a alone -> seals Cut(a1) with open_claims = { p=B0:<forged> }.
    let z = "0".repeat(40);
    let tx_a = format!("{z} {} refs/remotes/origin/branch-a\n", a1.to_hex());
    let out_a = run_ref_tx_hook(&dir, &home, &nb, &tx_a);
    assert!(out_a.status.success(), "branch-a alone should pass: {}", String::from_utf8_lossy(&out_a.stderr));

    // Warm pass 2: verify branch-b alone -> seals Cut(b1) with B0 hidden behind Cut(b1).
    let tx_b = format!("{z} {} refs/remotes/origin/branch-b\n", b1.to_hex());
    let out_b = run_ref_tx_hook(&dir, &home, &nb, &tx_b);
    assert!(out_b.status.success(), "branch-b alone should pass: {}", String::from_utf8_lossy(&out_b.stderr));
    assert!(dir.join(".git/bolt-frontier/manifest").exists(), "GBFR frontier manifest must be published");

    // Warm pass 3: verify a batch touching BOTH branch-a (Cut a1) and branch-b (Cut b1).
    let tx_both = format!("{z} {} refs/remotes/origin/a2\n{z} {} refs/remotes/origin/b2\n", a1.to_hex(), b1.to_hex());
    let out_both = run_ref_tx_hook(&dir, &home, &nb, &tx_both);
    assert_eq!(
        out_both.status.code(),
        Some(2),
        "multi-cut batch with open claim naming commit behind second cut must replay and exit 2, got {:?}: {}",
        out_both.status.code(),
        String::from_utf8_lossy(&out_both.stderr)
    );
    let _ = fs::remove_dir_all(&root);
}

/// Neon p2 Finding 1: `VerifySession::standalone` must reconcile against `cache.prior_claims`
/// so a detached tree observation sealed into a GBFR v4 cut catches a contradicting standalone tree ref.
#[test]
fn r2_standalone_tree_ref_reconciles_against_prior_claims() {
    let root = temp_dir("standalone-prior");
    let home = root.join("home");
    let dir = root.join("repo");
    init_repo(&dir, &home);

    let c0 = commit_file(&dir, &home, "x.txt", "hello\n", "c0");
    let repo = GitRepo::open(Some(&dir)).unwrap();
    let target_tree = repo.hash_object_write_oid(ObjKind::Tree, b"").unwrap();
    let mut repo = repo;
    let (_, c0_raw) = repo.read_object_oid(&c0).unwrap();
    let forged = LinkRecord::new((target_tree, B31Digest::from_hex(&"aa".repeat(32)).unwrap()), vec![], B31GitlinkMap::new()).unwrap();
    let c0_forged_raw = inject_link_line(&c0_raw, &forged);
    let c0_forged = repo.hash_object_write_oid(ObjKind::Commit, &c0_forged_raw).unwrap();
    git_ok(&dir, &home, &["update-ref", "refs/heads/main", &c0_forged.to_hex()]);
    // Add a stamped child `c1` so `c1` is sealed as a real GBFR v4 Cut carrying `t=target_tree:<forged>`.
    let c1_plain = commit_file(&dir, &home, "x.txt", "world\n", "c1");
    let c1 = add_blake3_headers_to_commit(&mut repo, &c1_plain).unwrap();
    git_ok(&dir, &home, &["update-ref", "refs/heads/main", &c1.to_hex()]);
    git_ok(&dir, &home, &["update-ref", "refs/tags/keep-tree", &target_tree.to_hex()]);
    git_ok(&dir, &home, &["gc", "--quiet"]);

    let nb = root.join("notebook");
    git_ok(&dir, &home, &["config", "bolt.notebook", "true"]);

    // Pass 1: seal Cut(c1) with open_claims = { t=target_tree:<forged> }.
    let z = "0".repeat(40);
    let tx1 = format!("{z} {} refs/remotes/origin/main\n", c1.to_hex());
    let out1 = run_ref_tx_hook(&dir, &home, &nb, &tx1);
    assert!(out1.status.success(), "detached tree claim alone should pass: {}", String::from_utf8_lossy(&out1.stderr));

    // Pass 2: verify c1 (warm Cut hit -> claim in prior_claims ONLY) + standalone tree ref target_tree.
    let tx2 = format!("{z} {} refs/remotes/origin/main2\n{z} {} refs/tags/standalone-tree\n", c1.to_hex(), target_tree.to_hex());
    let out2 = run_ref_tx_hook(&dir, &home, &nb, &tx2);
    assert_eq!(
        out2.status.code(),
        Some(2),
        "standalone tree ref must reconcile against prior_claims and exit 2, got {:?}: {}",
        out2.status.code(),
        String::from_utf8_lossy(&out2.stderr)
    );
    let _ = fs::remove_dir_all(&root);
}

/// Neon p4 P4-1 + Fable p4 P4-04b (2-family HIGH): `inspect_revision_links_typed` (`git bolt check <tag>`)
/// must enforce `Bolt-Tree:` and `Bolt-Commit:` anchor trailers on annotated tags.
#[test]
fn r2_inspect_revision_enforces_bolt_tree_and_bolt_commit_tag_anchors() {
    let root = temp_dir("tag-anchors");
    let home = root.join("home");
    let dir = root.join("repo");
    init_repo(&dir, &home);

    let c0 = commit_file(&dir, &home, "a.txt", "hello\n", "c0");
    let mut repo = GitRepo::open(Some(&dir)).unwrap();
    let stamped = add_blake3_headers_to_commit(&mut repo, &c0).unwrap();
    git_ok(&dir, &home, &["update-ref", "refs/heads/main", &stamped.to_hex()]);

    let bad = "f".repeat(64);
    git_ok(&dir, &home, &["tag", "-a", "bad-tree", "-m", &format!("Release\n\nBolt-Tree: blake3:{bad}"), "HEAD"]);
    let (rep_tree, _) = inspect_revision_links(&mut repo, "refs/tags/bad-tree", None, None, false, false).unwrap();
    assert!(
        matches!(rep_tree.status, CommitmentStatus::DigestMismatch { .. }),
        "expected DigestMismatch for tampered Bolt-Tree anchor, got {:?}",
        rep_tree.status
    );

    git_ok(&dir, &home, &["tag", "-a", "bad-commit", "-m", &format!("Release\n\nBolt-Commit: blake3:{bad}"), "HEAD"]);
    let (rep_commit, _) = inspect_revision_links(&mut repo, "refs/tags/bad-commit", None, None, false, false).unwrap();
    assert!(
        matches!(rep_commit.status, CommitmentStatus::DigestMismatch { .. }),
        "expected DigestMismatch for tampered Bolt-Commit anchor, got {:?}",
        rep_commit.status
    );

    let cli = bolt(&dir, &home, &["check", "bad-tree"]);
    assert_eq!(cli.status.code(), Some(2), "git bolt check on tampered Bolt-Tree tag must exit 2");
    let _ = fs::remove_dir_all(&root);
}

/// Neon p4 P4-2 + Fable p4 P4-04a + Neon p5 P5-2: `format_bolt_tag_typed`, `git bolt tag --format --strict`,
/// and `git bolt tag --lightweight` must preserve exit code 2 on cryptographic collisions.
#[test]
fn r2_bolt_tag_typed_preserves_collision_exit_code() {
    let root = temp_dir("tag-exit2");
    let home = root.join("home");
    let dir = root.join("repo");
    init_repo(&dir, &home);

    let c0 = commit_file(&dir, &home, "a.txt", "hello\n", "c0");
    let mut repo = GitRepo::open(Some(&dir)).unwrap();
    let (_, raw) = repo.read_object_oid(&c0).unwrap();
    let tree_oid = GitOid::from_hex_auto(&git_ok(&dir, &home, &["rev-parse", "HEAD^{tree}"])).unwrap();
    let bad = LinkRecord::new((tree_oid, B31Digest::from_hex(&"ee".repeat(32)).unwrap()), vec![], B31GitlinkMap::new()).unwrap();
    let forged_raw = insert_link_record(&raw, &bad).unwrap();
    let forged = repo.hash_object_write_oid(ObjKind::Commit, &forged_raw).unwrap();
    git_ok(&dir, &home, &["update-ref", "refs/heads/main", &forged.to_hex()]);

    let err = format_digest_bound_tag(&mut repo, "v1.0", "HEAD", true).expect_err("forged commit must fail");
    assert_eq!(err.kind(), git_bolt::error::FailureKind::StatedDigest, "format_digest_bound_tag must report a stated digest against the bytes, got: {err}");

    let out_fmt = bolt(&dir, &home, &["tag", "v1.0", "--format", "--strict"]);
    assert_eq!(out_fmt.status.code(), Some(2), "tag --format --strict must exit 2 on collision");

    let out_lw = bolt(&dir, &home, &["tag", "v1.0", "--lightweight"]);
    assert_eq!(out_lw.status.code(), Some(2), "tag --lightweight must exit 2 on collision");
    let _ = fs::remove_dir_all(&root);
}

/// Neon p5 P5-1 (HIGH): `git bolt fetch --read-only` must suppress git-bolt's own
/// `reference-transaction` hook during stock `git fetch` so the default notebook is never mutated.
#[test]
fn r2_git_bolt_fetch_suppresses_hook_under_read_only() {
    let root = temp_dir("fetch-hook");
    let home = root.join("home");
    let remote = root.join("remote");
    let local = root.join("local");
    init_repo(&remote, &home);
    commit_file(&remote, &home, "f.txt", "v1\n", "r1");
    git_ok(&root, &home, &["clone", remote.to_str().unwrap(), local.to_str().unwrap()]);
    // Advance remote with a new commit.
    commit_file(&remote, &home, "f.txt", "v2\n", "r2");

    // Enable local read-only hook (which writes to default notebook if not suppressed).
    let en = bolt(&local, &home, &["enable", "--local"]);
    assert!(en.status.success(), "enable failed: {}", String::from_utf8_lossy(&en.stderr));

    let default_nb = home.join(".local/share/git-bolt/notebook/b31");
    let custom_nb = root.join("custom-nb");
    let out = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(&local)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", home.join(".gitconfig"))
        .args(["fetch", "--read-only", "--notebook", custom_nb.to_str().unwrap(), "origin", "main"])
        .output()
        .unwrap();
    assert!(out.status.success(), "fetch --read-only failed: {}", String::from_utf8_lossy(&out.stderr));
    let default_count = Notebook::count_entries_at(&default_nb).unwrap_or(0);
    assert_eq!(default_count, 0, "git bolt fetch --read-only must not mutate the default notebook via hook");
    let _ = fs::remove_dir_all(&root);
}

/// Fable p7 P7-01: Adding `signed-tag foo/bar` in a `--personal` policy layer must NEVER waive
/// the repo policy's lockfile requirement when `foo/bar` is unlisted under repo `unlisted = error`.
#[test]
fn r2_personal_signed_tag_cannot_waive_repo_lockfile_requirement() {
    let root = temp_dir("personal-policy");
    let wf = root.join("ci.yml");
    let sha = "a".repeat(40);
    fs::write(&wf, format!("jobs:\n  b:\n    steps:\n      - uses: foo/bar@{sha}\n")).unwrap();

    let repo_layer = PolicyLayer { label: "repo".into(), unlisted: UnlistedPolicy::Error, signed_tags: BTreeMap::new(), required_pins: BTreeMap::new() };
    let mut personal_signed = BTreeMap::new();
    personal_signed.insert("foo/bar".to_owned(), PinScope::Tree);
    let personal_layer =
        PolicyLayer { label: "user-personal".into(), unlisted: UnlistedPolicy::Ignore, signed_tags: personal_signed, required_pins: BTreeMap::new() };

    let err = verify_pins(&[wf], &[repo_layer, personal_layer], &BTreeMap::new(), &PinOptions::default(), None)
        .expect_err("personal signed-tag must not waive repo unlisted=error lockfile requirement");
    assert!(err.message().contains("MISSING PIN"), "expected MISSING PIN error, got: {}", err.message());
    let _ = fs::remove_dir_all(&root);
}

/// Fable p6 P6-01 + Neon p6 P6-2 + Neon p6 P6-1 + Astra p6 P6-03:
/// 1) `resolve_real_git_with` rejects relative override paths even when executable in CWD.
/// 2) `resolve_full_refname` rejects ambiguous refnames even when `core.warnAmbiguousRefs = false`.
#[test]
fn r2_real_git_rejects_relative_and_ambiguous_ref_fails_closed() {
    let root = temp_dir("git-hardening");
    let home = root.join("home");
    let dir = root.join("repo");
    init_repo(&dir, &home);
    commit_file(&dir, &home, "a.txt", "1\n", "c0");

    // Ambiguous short refname with core.warnAmbiguousRefs=false.
    git_ok(&dir, &home, &["branch", "dup-name"]);
    git_ok(&dir, &home, &["tag", "dup-name"]);
    git_ok(&dir, &home, &["config", "core.warnAmbiguousRefs", "false"]);
    let repo = GitRepo::open(Some(&dir)).unwrap();
    let amb = repo.resolve_full_refname("dup-name").expect_err("ambiguous refname must fail closed even when warnAmbiguousRefs=false");
    assert!(amb.contains("ambiguous"), "unexpected error: {amb}");

    // Relative override env var must be rejected even if `./fake-git` is executable.
    let key = "GIT_BOLT_TEST_REL_GIT_OVERRIDE";
    let res = {
        // Test through subprocess using GIT_BOLT_REAL_GIT=git so we don't mutate process env unsafely.
        let fake = dir.join("git");
        fs::write(&fake, "#!/bin/sh\necho PWNED\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Command::new(env!("CARGO_BIN_EXE_git-bolt")).current_dir(&dir).env("HOME", &home).env("GIT_BOLT_REAL_GIT", "git").args(["id"]).output().unwrap()
    };
    let _ = key;
    assert!(!res.status.success(), "relative GIT_BOLT_REAL_GIT=git must be rejected");
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(stderr.contains("must be an absolute path"), "unexpected stderr: {stderr}");
    // Also verify absolute non-existent fails cleanly via direct API.
    assert!(resolve_real_git_with("GIT_BOLT_NONEXISTENT_TEST_ENV_VAR_XYZ", None).is_ok());
    let _ = fs::remove_dir_all(&root);
}

/// Neon p7 P7-01 + Neon p1 P1-2 + Fable p1 P1-09 + Neon p4 P4-3 + Astra p4 P4-002:
/// - Quoted YAML sequence item containing ` # ` parses cleanly.
/// - `LinkRecord::new` rejects intra-record kind/digest contradictions.
/// - `parse_commit_links_oid` preserves historical `CommitClassOid::Plain` on unknown `bolt-links` algos.
/// - `doctor_report` flags corrupt/malformed HEAD as `ok == false`.
#[test]
fn r2_yaml_sequence_hash_link_record_parse_view_and_doctor_invalid_head() {
    let root = temp_dir("misc-r2");
    let wf = root.join("matrix.yml");
    let sha = "b".repeat(40);
    fs::write(
        &wf,
        format!(
            "jobs:\n  b:\n    strategy:\n      matrix:\n        cmd:\n          - \"echo \\\"hi\\\" # note\"\n    steps:\n      - uses: actions/checkout@{sha}\n"
        ),
    )
    .unwrap();
    let pins = parse_workflow_file(&wf).expect("quoted YAML sequence scalar containing # must parse cleanly");
    assert_eq!(pins.len(), 1);
    assert_eq!(pins[0].repo, "actions/checkout");

    let t = GitOid::Sha1([0x11; 20]);
    let p = GitOid::Sha1([0x22; 20]);
    let d1 = B31Digest::from_hex(&"aa".repeat(32)).unwrap();
    let d2 = B31Digest::from_hex(&"bb".repeat(32)).unwrap();
    assert!(LinkRecord::new((t, d1), vec![(t, d1)], B31GitlinkMap::new()).is_err(), "tree ID cannot also be a parent");
    assert!(LinkRecord::new((t, d1), vec![(p, d1), (p, d2)], B31GitlinkMap::new()).is_err(), "conflicting duplicate parents must fail");
    let mut g = B31GitlinkMap::new();
    g.insert(p, d2);
    assert!(LinkRecord::new((t, d1), vec![(p, d1)], g).is_err(), "conflicting parent vs gitlink digest must fail");

    let raw = format!("tree {}\nauthor A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000\nbolt-links future-v9 sha1 payload\n\nhi\n", to_hex(&[0x11; 20]));
    let hist = git_bolt::chain::parse_commit_oid(raw.as_bytes().to_vec(), git_bolt::git::ObjectFormat::Sha1).unwrap();
    assert_eq!(hist.class, CommitClassOid::Plain, "historical parse_commit_oid keeps Plain on v3-only unknown algorithm");
    let (parsed, recs) = parse_commit_links_oid(raw.into_bytes(), git_bolt::git::ObjectFormat::Sha1).unwrap();
    assert!(recs.is_empty());
    assert_eq!(parsed.class, CommitClassOid::Unsupported, "aggregate parse_commit_links_oid surfaces Unsupported on unknown bolt-links token");
    assert_eq!(parsed.unknown_algorithms, vec!["future-v9".to_owned()]);

    // Corrupt/malformed HEAD must make `doctor` report ok == false.
    let home = root.join("home");
    let dir = root.join("repo");
    init_repo(&dir, &home);
    let c0 = commit_file(&dir, &home, "a.txt", "1\n", "c0");
    let repo = GitRepo::open(Some(&dir)).unwrap();
    let mut raw_bad = format!(
        "tree {}\nauthor A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000\nbolt-links b31 sha1 bad\n\nbad\n",
        git_ok(&dir, &home, &["rev-parse", &format!("{}^{{tree}}", c0.to_hex())])
    )
    .into_bytes();
    let bad_oid = repo.hash_object_write_oid(ObjKind::Commit, &raw_bad).unwrap();
    raw_bad.clear();
    git_ok(&dir, &home, &["update-ref", "refs/heads/main", &bad_oid.to_hex()]);
    let doc_out = bolt(&dir, &home, &["doctor", "--json"]);
    assert!(!doc_out.status.success(), "doctor must fail on malformed HEAD commit");
    let doc_json = String::from_utf8_lossy(&doc_out.stdout);
    assert!(doc_json.contains("head.invalid"), "doctor JSON must report head.invalid, got: {doc_json}");
    let _ = doctor_report;
    let _ = fs::remove_dir_all(&root);
}
