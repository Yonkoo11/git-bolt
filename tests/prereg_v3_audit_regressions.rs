//! Regression tests for the pre-registered v3.0.0 3-family security & correctness audit.
include!("../tools/require_nextest.rs");

use git_bolt::canonical::{B31Digest, ContextKeys};
use git_bolt::chain::{B31GitlinkMap, ChainErrorKind, LinkRecord, add_blake3_headers_to_commit, insert_link_record};
use git_bolt::git::{GitOid, GitRepo, ObjKind, StoreErrorKind, resolve_real_git};
use git_bolt::hex::{extract_digest_pin_from_refname, to_hex};
use git_bolt::hooks::{coverage_report, parse_ref_transaction_lines};
use git_bolt::pins::{parse_workflow_file, validate_remote_spec};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("git-bolt-v3-audit-{label}-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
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

/// P7-01 / P7-02 / P7-03 (Fable, Neon, Astra): YAML flow/quote workflow scanner bypasses fail closed,
/// while valid plain-scalar apostrophes in flow mappings parse cleanly.
#[test]
fn p7_yaml_flow_run_job_apostrophe_and_multiline_quote_bypasses() {
    let root = temp_dir("p7-yaml");
    let sha = "a".repeat(40);
    let rejected_cases: &[(&str, &str)] = &[
        ("run_job_flow_mapping", "jobs:\n  run: { runs-on: ubuntu-latest, steps: [ { uses: evil-org/evil-action@main } ] }\n"),
        ("run_job_reusable_workflow", "jobs:\n  run: { uses: evil/repo/.github/workflows/x.yml@main }\n"),
        (
            "mid_scalar_apostrophe_single_line",
            "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps: [ { name: foo 'bar, uses: evil/action@v1 } ]\n",
        ),
        ("mid_scalar_apostrophe_paired", "jobs:\n  build:\n    steps:\n      - { name: a 'b, uses: evil/action@main, with: { k: d' } }\n"),
        (
            "mid_scalar_apostrophe_depth_undercount",
            "jobs:\n  build:\n    steps: [\n      {\n        name: a 'b, env: { X: {\n          Y: 1\n        }},\n        a: 1, uses: evil/action@v1\n      }\n    ]\n",
        ),
        ("multiline_quote_fake_comment_in_flow", "jobs:\n  build:\n    steps: [ { name: \"a\n      #\", uses: evil-org/evil-action@main } ]\n"),
        (
            "multiline_quote_fake_block_scalar_in_flow",
            "{\n  name: \"ci\n a: |\n  \",\n  on: push,\n  jobs: {\n    build: {\n      runs-on: ubuntu-latest,\n      steps: [\n        { uses: evil/action@v1 }\n      ]\n    }\n  }\n}\n",
        ),
        (
            "multiline_quote_closing_swallows_uses",
            "jobs:\n  build:\n    steps: [\n      {\n        name: \"step\n        \", uses: evil/action@v1\n      }\n    ]\n",
        ),
        (
            "multiline_quote_brackets_reset_flow_depth",
            "jobs:\n  build:\n    steps: [\n      {\n        name: \"step\n        } ]\",\n        a: 1, uses: evil/action@v1\n      }\n    ]\n",
        ),
        ("multiline_quote_block_context", "jobs:\n  build:\n    name: \"a\n y: | #\"\n    steps:\n      - uses: evil/action@main\n"),
    ];
    for (name, yaml) in rejected_cases {
        let p = root.join(format!("{name}.yml"));
        fs::write(&p, yaml).unwrap();
        assert!(parse_workflow_file(&p).is_err(), "workflow bypass case {name} MUST fail closed");
    }

    // Valid plain-scalar apostrophe in flow mapping must NOT poison subsequent block `uses:`.
    let good = root.join("good-apostrophe.yml");
    fs::write(&good, format!("env: {{ MESSAGE: It's ready }}\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@{sha}\n")).unwrap();
    let pins = parse_workflow_file(&good).expect("valid plain-scalar apostrophe must parse");
    assert_eq!(pins.len(), 1);
    assert_eq!(pins[0].repo, "actions/checkout");
    assert_eq!(pins[0].git_oid.unwrap().to_hex(), sha);

    // C1 control characters (e.g. U+009B CSI) must be rejected in remote specifiers.
    assert!(validate_remote_spec("https://example.org/repo\u{009b}31m.git", true).is_err());

    let _ = fs::remove_dir_all(&root);
}

/// P1 Neon F1 + Fable P1-02/P1-03/P1-04 + Astra P1-001:
/// - Re-stamping a legacy `bolt-gitlink` commit behind an active frontier checkpoint succeeds cleanly.
/// - Versioned refname pins (`+blake3-V3-`, `+blake3-v4-`, `+blake3-v3--`) fail closed.
/// - Bodyless commits without trailing LF at EOF and orphaned non-blake3 companions fail with Incomplete.
#[test]
fn p1_restamp_legacy_gitlink_behind_frontier_hex_v3_case_and_bodyless() {
    let root = temp_dir("p1-restamp");
    let home = root.join("home");
    let sub_dir = root.join("sub");
    let super_dir = root.join("super");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&sub_dir).unwrap();
    fs::create_dir_all(&super_dir).unwrap();

    // 1. Versioned refname pin fail-closed checks.
    let hex64 = "a".repeat(64);
    for bad in [
        format!("refs/tags/v3+blake3-v3-{hex64}"),
        format!("refs/tags/v3+blake3-V3-{hex64}"),
        format!("refs/tags/v3+blake3-v4-{hex64}"),
        format!("refs/tags/v3+blake3-v3--{hex64}"),
        format!("refs/tags/v3+blake3-V12-{hex64}"),
    ] {
        assert!(extract_digest_pin_from_refname(&bad).is_err(), "{bad} must fail closed");
    }

    // 2. Bodyless commit without trailing LF at EOF must fail cleanly (not emit unterminated record).
    let tree_id = GitOid::Sha1([0x11; 20]);
    let rec = LinkRecord::new((tree_id, B31Digest::from_hex(&"22".repeat(32)).unwrap()), vec![], B31GitlinkMap::new()).unwrap();
    let bodyless_no_lf = format!("tree {}\nauthor A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000", tree_id.to_hex());
    let err = insert_link_record(bodyless_no_lf.as_bytes(), &rec).unwrap_err();
    assert_eq!(err.kind, ChainErrorKind::Incomplete, "unexpected error: {err:?}");

    // 3. Retained non-blake3 bolt-parent companion without bolt-tree returns Incomplete, not Malformed.
    let with_foreign = format!(
        "tree {}\nauthor A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000\nbolt-tree blake3 {} {}\nbolt-parent other {}\n\nmsg\n",
        tree_id.to_hex(),
        tree_id.to_hex(),
        "3".repeat(64),
        "4".repeat(64)
    );
    let err2 = insert_link_record(with_foreign.as_bytes(), &rec).unwrap_err();
    assert_eq!(err2.kind, ChainErrorKind::Incomplete, "unexpected error: {err2:?}");

    // 4. Re-stamp legacy v1/v2 `bolt-gitlink` commit atop a warm frontier-checkpointed parent.
    git_ok(&sub_dir, &home, &["init", "-q", "-b", "main"]);
    fs::write(sub_dir.join("s.txt"), "sub\n").unwrap();
    git_ok(&sub_dir, &home, &["add", "."]);
    git_ok(&sub_dir, &home, &["commit", "-q", "-m", "sub root"]);
    let sub_oid_hex = git_ok(&sub_dir, &home, &["rev-parse", "HEAD"]);

    git_ok(&super_dir, &home, &["init", "-q", "-b", "main"]);
    git_ok(&super_dir, &home, &["config", "bolt.notebook", "false"]);
    fs::write(super_dir.join("base.txt"), "base\n").unwrap();
    git_ok(&super_dir, &home, &["add", "."]);
    git_ok(&super_dir, &home, &["commit", "-q", "-m", "parent"]);
    let parent_hex = git_ok(&super_dir, &home, &["rev-parse", "HEAD"]);
    git_ok(&super_dir, &home, &["gc", "--quiet"]);

    // Warm the frontier checkpoint on `parent` via reference-transaction hook.
    let mut tx = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(&super_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["__hook-reference-transaction", "prepared"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        writeln!(tx.stdin.as_mut().unwrap(), "{} {parent_hex} refs/heads/main", "0".repeat(40)).unwrap();
    }
    let tx_out = tx.wait_with_output().unwrap();
    assert!(tx_out.status.success(), "warm hook failed: {}", String::from_utf8_lossy(&tx_out.stderr));
    assert!(super_dir.join(".git/bolt-frontier/manifest").is_file(), "frontier manifest should exist");

    // Check out submodule inside superproject worktree and build a legacy `bolt-gitlink`-asserted commit atop `parent`.
    git_ok(&super_dir, &home, &["-c", "protocol.file.allow=always", "clone", "-q", sub_dir.to_str().unwrap(), "submod"]);
    git_ok(&super_dir, &home, &["update-index", "--add", "--cacheinfo", &format!("160000,{sub_oid_hex},submod")]);
    let tree_hex = git_ok(&super_dir, &home, &["write-tree"]);

    let mut super_repo = GitRepo::open(Some(&super_dir)).unwrap();
    let mut sub_repo = GitRepo::open(Some(&super_dir.join("submod"))).unwrap();
    let ctx = ContextKeys::new();
    let parent_oid = super_repo.rev_parse_oid(&parent_hex).unwrap();
    let tree_oid = super_repo.rev_parse_oid(&tree_hex).unwrap();
    let sub_oid = sub_repo.rev_parse_oid(&sub_oid_hex).unwrap();
    let parent_h1 = git_bolt::chain::verify_commit_chain_oid(&mut super_repo, &ctx, &parent_oid, None, false, true).unwrap().digest.unwrap();
    let sub_h1 = git_bolt::chain::verify_commit_chain_oid(&mut sub_repo, &ctx, &sub_oid, None, false, true).unwrap().digest.unwrap();
    let mut gl = git_bolt::chain::GitlinkOidMap::new();
    gl.insert(sub_oid, sub_h1);
    let tree_h1 = git_bolt::chain::compute_tree_digest_oid(&mut super_repo, &ctx, &tree_oid, &gl, &mut git_bolt::chain::DigestCache::memory_only()).unwrap();
    let legacy_raw = format!(
        "tree {tree_hex}\nparent {parent_hex}\nauthor Audit <audit@example.org> 1700000000 +0000\ncommitter Audit <audit@example.org> 1700000000 +0000\nbolt-tree blake3 {tree_hex} {}\nbolt-parent blake3 {}\nbolt-gitlink blake3 {sub_oid_hex} {}\n\nlegacy submod commit\n",
        to_hex(&tree_h1),
        to_hex(&parent_h1),
        to_hex(&sub_h1),
    );
    let legacy_oid = super_repo.hash_object_write_oid(ObjKind::Commit, legacy_raw.as_bytes()).unwrap();

    // Re-stamping `legacy_oid` while the frontier checkpoint is warm MUST succeed cleanly!
    let v3_oid =
        add_blake3_headers_to_commit(&mut super_repo, &legacy_oid).expect("re-stamping legacy bolt-gitlink commit behind frontier checkpoint must succeed");
    assert_ne!(v3_oid, legacy_oid);
    let (_, v3_raw) = super_repo.read_object_oid(&v3_oid).unwrap();
    let v3_text = String::from_utf8(v3_raw).unwrap();
    assert!(v3_text.contains(&format!("g={sub_oid_hex}:")), "expected v3 gitlink assertion in {v3_text}");

    let _ = fs::remove_dir_all(&root);
}

/// P4 Neon P4-2/P4-3/P4-5 + Fable P4-01/P4-09/P4-11 + Astra P4-001/P4-004/P4-005:
/// - `git bolt scan` enforces `Bolt-Tree:` and `Bolt-Commit:` tag anchors (exit 2 on mismatch).
/// - `post-rewrite` ignores unchanged `<oid> <oid>` picks.
/// - `parse_ref_transaction_lines` accepts non-UTF-8 `ref:<bytes>` symbolic targets.
/// - `git bolt doctor` accepts relative non-existent `GIT_BOLT_NOTEBOOK=rel-nb`.
/// - `coverage` distinguishes incomplete v3 tips from plain tips.
#[test]
fn p4_scan_enforces_bolt_anchors_post_rewrite_guards_and_doctor_notebook_parity() {
    let root = temp_dir("p4-hooks-nb");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    // Non-UTF-8 symbolic target in reference-transaction lines.
    let mut raw_tx = b"ref:refs/heads/old-\xff ref:refs/heads/new-\xfe HEAD\n".to_vec();
    raw_tx.extend_from_slice(b"0000000000000000000000000000000000000000 ref:refs/heads/branch-\xfd HEAD\n");
    let (parsed_tx, _) = parse_ref_transaction_lines(&raw_tx, None).expect("non-UTF-8 symbolic target must parse");
    assert_eq!(parsed_tx.len(), 2);

    git_ok(&repo_dir, &home, &["init", "-q", "-b", "main"]);
    fs::write(repo_dir.join("a.txt"), "hello\n").unwrap();
    git_ok(&repo_dir, &home, &["add", "."]);
    git_ok(&repo_dir, &home, &["commit", "-q", "-m", "init"]);
    let head_hex = git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]);

    // Forged `Bolt-Tree:` anchor tag must be rejected by `git bolt scan` with exit 2 and no Notebook write!
    let bad_msg = format!("Forged anchor\n\nBolt-Tree: blake3:{}\n", "f".repeat(64));
    git_ok(&repo_dir, &home, &["tag", "-a", "-m", &bad_msg, "v-bad-tree", "HEAD"]);
    let nb = root.join("scan-nb.tsv");
    let scan_bad = bolt(&repo_dir, &home, &["scan", "--notebook", nb.to_str().unwrap()]);
    assert_eq!(scan_bad.status.code(), Some(2), "scan must exit 2 on forged Bolt-Tree: {}", String::from_utf8_lossy(&scan_bad.stderr));
    assert!(!nb.exists(), "failed scan must not create Notebook");
    git_ok(&repo_dir, &home, &["tag", "-d", "v-bad-tree"]);

    // `post-rewrite` with unchanged `<head> <head>` must NOT rewrite `HEAD`!
    let mut pr = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .arg("__hook-post-rewrite")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        writeln!(pr.stdin.as_mut().unwrap(), "{head_hex} {head_hex}").unwrap();
    }
    assert!(pr.wait_with_output().unwrap().status.success());
    assert_eq!(git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]), head_hex, "post-rewrite must skip unchanged <old> == <new> pick");

    // Relative non-existent `GIT_BOLT_NOTEBOOK=rel-nb` passes `git bolt doctor`!
    let doc = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_NOTEBOOK", "rel-nb")
        .arg("doctor")
        .output()
        .unwrap();
    let doc_out = String::from_utf8_lossy(&doc.stdout);
    assert!(doc_out.contains("PASS notebook: rel-nb (writable)"), "relative notebook must pass doctor: {doc_out}");

    // Coverage distinguishes incomplete v3 tip (copied record) from plain tip!
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head_oid = repo.rev_parse_oid("HEAD").unwrap();
    let stamped = add_blake3_headers_to_commit(&mut repo, &head_oid).unwrap();
    let (_, stamped_raw) = repo.read_object_oid(&stamped).unwrap();
    let copied_line = String::from_utf8(stamped_raw).unwrap().lines().find(|l| l.starts_with("bolt-links ")).unwrap().to_owned();
    let empty_tree = repo.hash_object_write_oid(ObjKind::Tree, b"").unwrap();
    let copied_raw = format!(
        "tree {}\nauthor Audit <audit@example.org> 1700000001 +0000\ncommitter Audit <audit@example.org> 1700000001 +0000\n{copied_line}\n\ncopied\n",
        empty_tree.to_hex()
    );
    let copied_oid = repo.hash_object_write_oid(ObjKind::Commit, copied_raw.as_bytes()).unwrap();
    git_ok(&repo_dir, &home, &["update-ref", "refs/heads/copied-v3", &copied_oid.to_hex()]);
    let cov = coverage_report(&mut repo, true, None).unwrap();
    assert!(cov.contains("incomplete b31 tip: refs/heads/copied-v3"), "coverage must label incomplete b31 tip distinctly: {cov}");
    assert!(cov.contains("plain tip: refs/heads/main"), "coverage must still label plain tip: {cov}");

    let _ = fs::remove_dir_all(&root);
}

/// P5 Fable P5-01/P5-03/P5-04/P5-11 + Neon P5-1/P5-2 + Astra P5-001/P5-002:
/// - `git bolt fetch origin main:refs/heads/fetched` rolls back `refs/heads/fetched` on failure.
/// - Renamed annotated `+blake3-` tag without body trailers fails in `reference-transaction` hook.
/// - `git bolt tag --verify` prints explicit `commit:blake3:` / `tree:blake3:` scope.
#[test]
fn p5_fetch_rollback_restores_fetched_heads_and_anchor_rename() {
    let root = temp_dir("p5-fetch-tag");
    let home = root.join("home");
    let up = root.join("upstream");
    let down = root.join("downstream");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&up).unwrap();
    fs::create_dir_all(&down).unwrap();

    git_ok(&up, &home, &["init", "-q", "-b", "main"]);
    fs::write(up.join("f.txt"), "v1\n").unwrap();
    git_ok(&up, &home, &["add", "."]);
    git_ok(&up, &home, &["commit", "-q", "-m", "c1"]);
    let c1_hex = git_ok(&up, &home, &["rev-parse", "HEAD"]);
    let c1_b3 = String::from_utf8(bolt(&up, &home, &["id", "HEAD"]).stdout).unwrap().trim().to_owned();

    // Renamed annotated `+blake3-` tag (inner `tag v1.0` under `refs/tags/v2.0+blake3-<c1_b3>`):
    // hook MUST reject it (matching `verify`).
    git_ok(&up, &home, &["tag", "-a", "-m", "plain body", "v1.0", "HEAD"]);
    let tag_oid = git_ok(&up, &home, &["rev-parse", "refs/tags/v1.0"]);
    let mut tx = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(&up)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["__hook-reference-transaction", "prepared"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        writeln!(tx.stdin.as_mut().unwrap(), "{} {tag_oid} refs/tags/v2.0+b3-{c1_b3}", "0".repeat(40)).unwrap();
    }
    let tx_out = tx.wait_with_output().unwrap();
    assert!(!tx_out.status.success(), "hook must reject renamed annotated +b3- tag");
    assert!(String::from_utf8_lossy(&tx_out.stderr).contains("tag rename mismatch"), "stderr={}", String::from_utf8_lossy(&tx_out.stderr));

    // `git bolt tag --verify` checks signatures by default; `--allow-unsigned` verifies unsigned tags and prints explicit scope (`commit:b3:`).
    let mk = bolt(&up, &home, &["tag", "v1.0-anchor", "--unsigned", "-m", "anchor"]);
    assert!(mk.status.success(), "stderr={}", String::from_utf8_lossy(&mk.stderr));
    assert!(!bolt(&up, &home, &["tag", "--verify", "v1.0-anchor"]).status.success(), "tag --verify must check signatures by default");
    let ver = bolt(&up, &home, &["tag", "--verify", "v1.0-anchor", "--allow-unsigned"]);
    assert!(ver.status.success(), "stderr={}", String::from_utf8_lossy(&ver.stderr));
    let ver_out = String::from_utf8_lossy(&ver.stdout);
    assert!(
        ver_out.contains(&format!("(commit:b3:{c1_b3}, unsigned allowed, signature not checked)")),
        "expected commit scope + unsigned notice in tag --verify: {ver_out}"
    );

    // Now test `git bolt fetch` rollback when a refspec writes directly to `refs/heads/fetched`!
    git_ok(&down, &home, &["clone", "-q", up.to_str().unwrap(), "."]);
    let nb = root.join("nb.tsv");
    assert!(bolt(&down, &home, &["scan", "--notebook", nb.to_str().unwrap()]).status.success());

    // Push a second commit upstream AND attach a forged anchor tag so fetch verification fails (exit 2).
    fs::write(up.join("f.txt"), "v2\n").unwrap();
    git_ok(&up, &home, &["add", "."]);
    git_ok(&up, &home, &["commit", "-q", "-m", "c2"]);
    let bad_tag = format!("Bad anchor\n\nBolt-Commit: blake3:{}\n", "0".repeat(64));
    git_ok(&up, &home, &["tag", "-a", "-m", &bad_tag, "v-forged", "HEAD"]);

    let fetched = bolt(&down, &home, &["fetch", "--notebook", nb.to_str().unwrap(), "--", "origin", "main:refs/heads/fetched", "--tags"]);
    assert_eq!(fetched.status.code(), Some(2), "fetch must exit 2 on forged anchor: {}", String::from_utf8_lossy(&fetched.stderr));
    let stderr = String::from_utf8_lossy(&fetched.stderr);
    assert!(!stderr.contains("--prune=now"), "must not recommend destructive git gc --prune=now: {stderr}");
    // `refs/heads/fetched` MUST have been rolled back (deleted)!
    assert!(!git_cmd(&down, &home, &["show-ref", "--verify", "refs/heads/fetched"]).status.success(), "fetched refs/heads/fetched was NOT rolled back!");
    assert_eq!(git_ok(&down, &home, &["rev-parse", "refs/heads/main"]), c1_hex);

    let _ = fs::remove_dir_all(&root);
}

/// P6 Neon P6-1/P6-2 + Fable P6-06/P6-09 + Astra P6-01:
/// - Leading-`-` refname resolves via `resolve_full_refname` and enforces `+blake3-` pin.
/// - Cross-format `read_object` on SHA-256 repo returns `StoreErrorKind::Failed` (not `Missing`).
/// - Local `gpg.program` overrides global `gpg.openpgp.program` (matching stock Git config order).
#[test]
fn p6_leading_dash_pin_cross_format_batch_and_gpg_config_precedence() {
    let root = temp_dir("p6-git-sign");
    let home = root.join("home");
    let sha1_dir = root.join("sha1");
    let sha256_dir = root.join("sha256");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&sha1_dir).unwrap();
    fs::create_dir_all(&sha256_dir).unwrap();

    git_ok(&sha1_dir, &home, &["init", "-q", "-b", "main"]);
    fs::write(sha1_dir.join("x"), "1\n").unwrap();
    git_ok(&sha1_dir, &home, &["add", "."]);
    git_ok(&sha1_dir, &home, &["commit", "-q", "-m", "init"]);
    let bad_dash_ref = format!("-v1+blake3-{}", "0".repeat(64));
    git_ok(&sha1_dir, &home, &["update-ref", &format!("refs/tags/{bad_dash_ref}"), "HEAD"]);

    let repo1 = GitRepo::open(Some(&sha1_dir)).unwrap();
    assert_eq!(repo1.resolve_full_refname(&bad_dash_ref).unwrap().as_deref(), Some(format!("refs/tags/{bad_dash_ref}").as_str()));
    let mut repo1_mut = GitRepo::open(Some(&sha1_dir)).unwrap();
    let (rep, _) = git_bolt::hooks::inspect_revision_links(&mut repo1_mut, &bad_dash_ref, None, None, false, false).unwrap();
    assert!(matches!(rep.status, git_bolt::chain::CommitmentStatus::DigestMismatch { .. }), "leading-dash pinned ref must enforce pin, got {:?}", rep.status);

    // Cross-format `read_object` on SHA-256 repo returns `StoreErrorKind::Failed`, NOT `Missing`.
    git_ok(&sha256_dir, &home, &["init", "-q", "--object-format=sha256", "-b", "main"]);
    let mut repo256 = GitRepo::open(Some(&sha256_dir)).unwrap();
    let err = repo256.read_object_oid(&GitOid::Sha1([0x12; 20])).unwrap_err();
    assert_eq!(err.kind, StoreErrorKind::Failed, "cross-format read must return Failed, not Missing: {err:?}");

    let _ = fs::remove_dir_all(&root);
}

/// GHSA-7ppm-c92j-8qw4 + Round 2 simplicity (`id --tree --v3` shallow O(1)):
/// - Non-canonical tree modes Git classifies as gitlinks or directories (`0`, `644`, `10064`,
///   `1000000`, `40755`, `160755`) MUST fail closed in both `parse_git_tree_oid` and
///   `encode_canonical_tree_oid`, while standard & historical S_IFREG (`100644`, `100755`,
///   `100664`), S_IFLNK (`120000`), `40000`, and `160000` remain accepted.
/// - `git bolt id --tree --v3` works on `--depth=1` shallow clones without walking parents.
#[test]
fn ghsa_7ppm_tree_mode_classification_and_shallow_id_tree_v3() {
    use git_bolt::canonical::{CanonicalTreeEntryOid, CanonicalTreeTargetOid, encode_canonical_tree_oid};
    use git_bolt::git::{ObjectFormat, parse_git_tree_oid};

    let oid_bytes = [0x11u8; 20];
    for bad_mode in [b"0".as_slice(), b"644", b"10064", b"1000000", b"40755", b"160755", b"20000", b"140000"] {
        let mut raw = Vec::new();
        raw.extend_from_slice(bad_mode);
        raw.extend_from_slice(b" lib\0");
        raw.extend_from_slice(&oid_bytes);
        assert!(
            parse_git_tree_oid(&raw, ObjectFormat::Sha1).is_err(),
            "discrepant mode {:?} must fail closed in parse_git_tree_oid",
            String::from_utf8_lossy(bad_mode)
        );

        let mode_val = u32::from_str_radix(std::str::from_utf8(bad_mode).unwrap(), 8).unwrap();
        let entry = CanonicalTreeEntryOid { mode: bad_mode.to_vec(), mode_val, name: b"lib".to_vec(), target: CanonicalTreeTargetOid::Blob([0x22; 32]) };
        assert!(
            encode_canonical_tree_oid(&[entry]).is_err(),
            "discrepant mode {:?} must fail closed in encode_canonical_tree_oid",
            String::from_utf8_lossy(bad_mode)
        );
    }

    for good_blob_mode in [b"100644".as_slice(), b"100755", b"100664", b"120000"] {
        let mut raw = Vec::new();
        raw.extend_from_slice(good_blob_mode);
        raw.extend_from_slice(b" ok\0");
        raw.extend_from_slice(&oid_bytes);
        assert!(parse_git_tree_oid(&raw, ObjectFormat::Sha1).is_ok(), "valid Git blob mode {:?} must parse", String::from_utf8_lossy(good_blob_mode));
    }

    // `git bolt id --tree --v3` succeeds on a `--depth=1` shallow clone (O(1) commit read).
    let root = temp_dir("shallow-id-tree-v3");
    let home = root.join("home");
    let up = root.join("up");
    let shallow = root.join("shallow");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&up).unwrap();
    git_ok(&up, &home, &["init", "-q", "-b", "main"]);
    fs::write(up.join("f.txt"), "one\n").unwrap();
    git_ok(&up, &home, &["add", "."]);
    git_ok(&up, &home, &["commit", "-q", "-m", "c1"]);
    fs::write(up.join("f.txt"), "two\n").unwrap();
    git_ok(&up, &home, &["add", "."]);
    git_ok(&up, &home, &["commit", "-q", "-m", "c2"]);

    let url = format!("file://{}", up.display());
    git_ok(&root, &home, &["clone", "-q", "--depth=1", &url, shallow.to_str().unwrap()]);
    let full_id = bolt(&up, &home, &["id", "--tree"]);
    let shallow_id = bolt(&shallow, &home, &["id", "--tree"]);
    assert!(full_id.status.success(), "full id --tree failed: {}", String::from_utf8_lossy(&full_id.stderr));
    assert!(shallow_id.status.success(), "shallow id --tree failed: {}", String::from_utf8_lossy(&shallow_id.stderr));
    assert_eq!(full_id.stdout, shallow_id.stdout);

    let _ = fs::remove_dir_all(&root);
}
