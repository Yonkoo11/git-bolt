//! Regression tests for the pre-registered v4.0.0 3-family security & correctness audit
//! (`audits/v4.0.0/`).

include!("../tools/require_nextest.rs");

use git_bolt::canonical::ContextKeys;
use git_bolt::chain::add_blake3_headers_to_commit;
use git_bolt::error::{BoltError, FailureKind};
use git_bolt::git::{GitOid, GitRepo, ObjKind, resolve_real_git};
use git_bolt::hex::{extract_digest_pin_from_refname, to_hex};
use git_bolt::hooks::{RefTarget, RefUpdate, fsck_repo, verify_ref_batch};
use git_bolt::pins::{LockEntry, PinOptions, PinScope, PolicyLayer, UnlistedPolicy, verify_pins};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-v4-audit-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = Command::new(resolve_real_git().unwrap())
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Audit")
        .env("GIT_AUTHOR_EMAIL", "audit@example.org")
        .env("GIT_COMMITTER_NAME", "Audit")
        .env("GIT_COMMITTER_EMAIL", "audit@example.org")
        .env("GIT_AUTHOR_DATE", "1797610000 +0000")
        .env("GIT_COMMITTER_DATE", "1797610000 +0000")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn bolt(dir: &Path, home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_git-bolt")).current_dir(dir).env("HOME", home).env("GIT_CONFIG_NOSYSTEM", "1").args(args).output().unwrap()
}

/// P8-1 (High): A tree cut loaded from the GBFR v4 frontier MUST be recorded in `cuts_hit`
/// so a commit combining a commit cut carrying detached `t=T_sub:wrong_h3` with a tree cut
/// containing `T_sub` triggers full replay and rejects the contradiction (exit 2).
#[test]
fn v4_p8_tree_cut_replays_detached_prior_claims() {
    use std::io::Write;
    use std::process::Stdio;

    let root = temp_dir("p8-tree-cut");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    git_ok(&repo_dir, &home, &["init", "-b", "b2"]);
    fs::create_dir_all(repo_dir.join("sub")).unwrap();
    fs::write(repo_dir.join("sub/file.txt"), "real subtree content\n").unwrap();
    git_ok(&repo_dir, &home, &["add", "."]);
    git_ok(&repo_dir, &home, &["commit", "-m", "b2 with sub"]);
    let t2_oid = GitOid::from_hex_auto(git_ok(&repo_dir, &home, &["rev-parse", "HEAD^{tree}"]).trim()).unwrap();
    let t_sub_oid = GitOid::from_hex_auto(git_ok(&repo_dir, &home, &["rev-parse", "HEAD:sub"]).trim()).unwrap();

    // Branch b1 has no `sub/` tree, carries a detached v3 claim `t=t_sub:<wrong>`, and then a
    // stamped child commit `c1` so `c1` seals as a real GBFR v4 Cut carrying `open_claims`.
    git_ok(&repo_dir, &home, &["checkout", "--orphan", "b1"]);
    git_ok(&repo_dir, &home, &["rm", "-rf", "."]);
    fs::write(repo_dir.join("other.txt"), "unrelated\n").unwrap();
    git_ok(&repo_dir, &home, &["add", "other.txt"]);
    git_ok(&repo_dir, &home, &["commit", "-m", "b1 base"]);
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let b1_plain = repo.rev_parse_oid("HEAD").unwrap();
    let b1_stamped = add_blake3_headers_to_commit(&mut repo, &b1_plain).unwrap();
    let (_, b1_raw) = repo.read_object_oid(&b1_stamped).unwrap();
    let detached_line = format!("\nbolt-links b31 sha1 t={}:{}\n\n", t_sub_oid.to_hex(), git_bolt::base32::to_crockford_32(&[0xee; 32]));
    let c0_raw = String::from_utf8(b1_raw).unwrap().replacen("\n\n", &detached_line, 1);
    let c0_oid = repo.hash_object_write_oid(ObjKind::Commit, c0_raw.as_bytes()).unwrap();
    git_ok(&repo_dir, &home, &["update-ref", "refs/heads/b1", &c0_oid.to_hex()]);
    git_ok(&repo_dir, &home, &["reset", "--hard", "-q", &c0_oid.to_hex()]);
    fs::write(repo_dir.join("other.txt"), "unrelated v2\n").unwrap();
    git_ok(&repo_dir, &home, &["add", "other.txt"]);
    git_ok(&repo_dir, &home, &["commit", "-m", "b1 child"]);
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let c1_plain = repo.rev_parse_oid("HEAD").unwrap();
    let c1_oid = add_blake3_headers_to_commit(&mut repo, &c1_plain).unwrap();
    git_ok(&repo_dir, &home, &["update-ref", "refs/heads/b1", &c1_oid.to_hex()]);
    let b2_oid = repo.rev_parse_oid("refs/heads/b2").unwrap();
    git_ok(&repo_dir, &home, &["gc", "--quiet"]);

    let nb = root.join("notebook");
    git_ok(&repo_dir, &home, &["config", "bolt.notebook", "true"]);
    let run_hook = |payload: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .current_dir(&repo_dir)
            .env("HOME", &home)
            .env("GIT_BOLT_NOTEBOOK", &nb)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["__hook-reference-transaction", "prepared"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    };

    let z = "0".repeat(40);
    // Warm pass 1: b1 alone -> seals Cut(c1_oid) with open_claims = { t=t_sub:ee..ee }.
    let out1 = run_hook(&format!("{z} {} refs/remotes/origin/b1\n", c1_oid.to_hex()));
    assert!(out1.status.success(), "b1 alone should pass: {}", String::from_utf8_lossy(&out1.stderr));
    // Warm pass 2: b2 alone -> seals Tree Cut(T2) containing t_sub.
    let out2 = run_hook(&format!("{z} {} refs/remotes/origin/b2\n", b2_oid.to_hex()));
    assert!(out2.status.success(), "b2 alone should pass: {}", String::from_utf8_lossy(&out2.stderr));
    assert!(repo_dir.join(".git/bolt-frontier/manifest").exists(), "GBFR v4 frontier manifest must exist");

    // Craft C2 with single parent c1_oid (commit cut) and tree T2 (tree cut containing t_sub).
    let c2_raw = format!(
        "tree {}\nparent {}\nauthor A <a@e> 1797610100 +0000\ncommitter A <a@e> 1797610100 +0000\n\nc2 combining c1 and t2\n",
        t2_oid.to_hex(),
        c1_oid.to_hex()
    );
    let c2_oid = repo.hash_object_write_oid(ObjKind::Commit, c2_raw.as_bytes()).unwrap();
    let out3 = run_hook(&format!("{z} {} refs/remotes/origin/c2\n", c2_oid.to_hex()));
    assert_eq!(
        out3.status.code(),
        Some(2),
        "tree cut T2 containing t_sub MUST trigger replay against c1's detached t=t_sub claim (exit 2): {}",
        String::from_utf8_lossy(&out3.stderr)
    );

    let _ = fs::remove_dir_all(&root);
}

/// P3 Finding 1 (High): Nested annotated tags MUST preserve the outermost tag's `Bolt-Tree:`
/// anchor (never clearing it when peeling an inner plain tag) and MUST NOT falsely fail
/// rename checks against an inner tag with a different name.
#[test]
fn v4_p3_nested_tag_preserves_outer_bolt_tree_anchor() {
    let root = temp_dir("p3-nested-tag");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    fs::write(repo_dir.join("a.txt"), "hello\n").unwrap();
    git_ok(&repo_dir, &home, &["add", "a.txt"]);
    git_ok(&repo_dir, &home, &["commit", "-m", "c1"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse_oid("HEAD").unwrap();
    let ctx = ContextKeys::new();
    let real_tree = git_bolt::chain::compute_commit_tree_digest_oid(&mut repo, &ctx, &head).unwrap();

    // Inner plain annotated tag `v1-inner` pointing to HEAD.
    let inner_raw = format!("object {}\ntype commit\ntag v1-inner\ntagger A <a@e> 1797610000 +0000\n\ninner\n", head.to_hex());
    let inner_oid = repo.hash_object_write_oid(ObjKind::Tag, inner_raw.as_bytes()).unwrap();

    // 1. Outer tag `v2-bad` carrying a WRONG `Bolt-Tree:` pointing to `inner_oid` MUST fail with StatedDigest!
    let bad_outer_raw =
        format!("object {}\ntype tag\ntag v2-bad\ntagger A <a@e> 1797610010 +0000\n\nBolt-Tree: blake3:{}\n", inner_oid.to_hex(), "00".repeat(32));
    let bad_outer_oid = repo.hash_object_write_oid(ObjKind::Tag, bad_outer_raw.as_bytes()).unwrap();
    let err = verify_ref_batch(
        &mut repo,
        &[RefUpdate { refname: "refs/tags/v2-bad".into(), old_target: RefTarget::Delete, target: RefTarget::Object(bad_outer_oid) }],
    )
    .expect_err("outer Bolt-Tree mismatch on nested tag MUST NOT be cleared by inner plain tag");
    assert_eq!(err.kind(), FailureKind::StatedDigest, "expected StatedDigest, got: {err:?}");

    // 2. Valid outer tag `v2-good` carrying matching `Bolt-Tree:` pointing to differently named `v1-inner` MUST succeed!
    let good_outer_raw =
        format!("object {}\ntype tag\ntag v2-good\ntagger A <a@e> 1797610020 +0000\n\nBolt-Tree: blake3:{}\n", inner_oid.to_hex(), to_hex(&real_tree));
    let good_outer_oid = repo.hash_object_write_oid(ObjKind::Tag, good_outer_raw.as_bytes()).unwrap();
    verify_ref_batch(&mut repo, &[RefUpdate { refname: "refs/tags/v2-good".into(), old_target: RefTarget::Delete, target: RefTarget::Object(good_outer_oid) }])
        .expect("valid outer Bolt-Tree anchor targeting differently named inner plain tag must verify");

    let _ = fs::remove_dir_all(&root);
}

/// P5 Finding 1 (High): `verify_pins --full-history` MUST NOT silently downgrade a `tree`
/// lockfile entry under `unlisted = ignore` to shallow tree verification.
#[test]
fn v4_p5_full_history_enforces_commit_scope_under_unlisted_ignore() {
    let root = temp_dir("p5-full-history");
    let home = root.join("home");
    let act_dir = root.join("act");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&act_dir).unwrap();

    git_ok(&act_dir, &home, &["init", "-b", "main"]);
    fs::write(act_dir.join("action.yml"), "name: test\n").unwrap();
    git_ok(&act_dir, &home, &["add", "action.yml"]);
    git_ok(&act_dir, &home, &["commit", "-m", "v1"]);

    let mut act_repo = GitRepo::open(Some(&act_dir)).unwrap();
    let act_oid = act_repo.rev_parse_oid("HEAD").unwrap();
    let tree_dig = git_bolt::chain::compute_commit_tree_digest_oid(&mut act_repo, &ContextKeys::new(), &act_oid).unwrap();

    let wf = root.join("ci.yml");
    fs::write(&wf, format!("steps:\n  - uses: org/act@{}\n", act_oid.to_hex())).unwrap();
    let layer = PolicyLayer { label: "repo".into(), unlisted: UnlistedPolicy::Ignore, signed_tags: BTreeMap::new(), required_pins: BTreeMap::new() };
    let locks = BTreeMap::from([(
        ("org/act".to_owned(), act_oid),
        LockEntry { scope: PinScope::Tree, digest: tree_dig, profile: git_bolt::canonical::DigestProfile::B31 },
    )]);
    let mut opts = PinOptions { full_history: true, allow_custom_remotes: true, ..PinOptions::default() };
    opts.remote_map.insert("org/act".to_owned(), format!("file://{}", act_dir.display()));

    let err =
        verify_pins(&[wf], &[layer.clone()], &locks, &opts, None).expect_err("--full-history MUST reject tree-only lock entry even under unlisted=ignore");
    assert_eq!(err.kind(), FailureKind::PolicyOrInvalid);
    assert!(err.message().contains("commit"), "expected commit scope requirement, got: {}", err.message());

    // Same for standalone lockfile entries!
    let err_standalone =
        verify_pins(&[], &[layer], &locks, &opts, None).expect_err("--full-history MUST reject standalone tree-only lock entry under unlisted=ignore");
    assert_eq!(err_standalone.kind(), FailureKind::PolicyOrInvalid);

    let _ = fs::remove_dir_all(&root);
}

/// P6-01, P6-03, P4-1, P2-08, P3-003, P9-01 regressions in one fast test.
#[test]
fn v4_pin_tokens_cli_flags_future_notebook_empty_join_and_refresh_state() {
    // 1. P6-01 & P6-03: malformed double-hyphen / labelled hex pins fail closed; `docs/Blake3-notes` allowed.
    let hex64 = "ab".repeat(32);
    assert!(extract_digest_pin_from_refname(&format!("refs/tags/v2.1.0+blake3--{hex64}")).is_err());
    assert!(extract_digest_pin_from_refname(&format!("refs/heads/blake3--{hex64}")).is_err());
    assert!(extract_digest_pin_from_refname(&format!("refs/tags/v2.1.0+blake3-h3-{hex64}")).is_err());
    assert!(extract_digest_pin_from_refname(&format!("refs/tags/v2.1.0+BLAKE3-{hex64}")).is_err());
    assert_eq!(extract_digest_pin_from_refname("refs/heads/docs/Blake3-notes").unwrap(), None);

    // 2. P3-003: empty `BoltError::join` never panics.
    assert_eq!(BoltError::join(Vec::new()).kind(), FailureKind::PolicyOrInvalid);

    // 3. P4-1, P2-08, P9-01: CLI option guards, future Notebook format header refusal, and GitRepo::refresh_state().
    let root = temp_dir("misc");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    fs::write(repo_dir.join("a.txt"), "hi\n").unwrap();
    git_ok(&repo_dir, &home, &["add", "a.txt"]);
    git_ok(&repo_dir, &home, &["commit", "-m", "c1"]);

    // Option-looking values for `--policy`, `--lockfile`, `--verify` fail closed with zero writes.
    assert_eq!(bolt(&repo_dir, &home, &["verify", "--policy", "--read-only"]).status.code(), Some(1));
    assert_eq!(bolt(&repo_dir, &home, &["lock", "--lockfile", "--check"]).status.code(), Some(1));
    assert!(!repo_dir.join("--check").exists());
    assert_eq!(bolt(&repo_dir, &home, &["tag", "--verify", "--verify-sig"]).status.code(), Some(1));

    // Future Notebook version header (`# git-bolt-notebook-v2`) is refused unchanged by `doctor --repair`.
    let nb = root.join("future-nb.tsv");
    let future_bytes =
        b"# git-bolt-notebook-v2\nblob\t1111111111111111111111111111111111111111\t2222222222222222222222222222222222222222222222222222222222222222\n";
    fs::write(&nb, future_bytes).unwrap();
    let rep = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .args(["doctor", "--repair"])
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_NOTEBOOK", &nb)
        .output()
        .unwrap();
    assert_eq!(rep.status.code(), Some(1), "future notebook format must be refused: {}", String::from_utf8_lossy(&rep.stdout));
    assert_eq!(fs::read(&nb).unwrap(), future_bytes, "future notebook file must remain untouched");

    // `GitRepo::refresh_state()` drops stale shallow graft after `.git/shallow` is removed.
    let head_hex = git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    let shallow_path = repo_dir.join(".git/shallow");
    fs::write(&shallow_path, format!("{head_hex}\n")).unwrap();
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    assert!(fsck_repo(&mut repo, false, None).is_err(), "shallow repo must fail --no-shallow fsck");
    fs::remove_file(&shallow_path).unwrap();
    repo.refresh_state().unwrap();
    fsck_repo(&mut repo, false, None).expect("refresh_state() must clear removed .git/shallow");

    let _ = fs::remove_dir_all(&root);
}
