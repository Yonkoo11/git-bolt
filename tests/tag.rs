include!("../tools/require_nextest.rs");

use git_bolt::anchor::{
    AnchorTagOptions, TagFilter, VerifyTagMode, VerifyTagOpts, create_anchor_tag, create_lightweight_digest_tag, format_digest_bound_tag,
    parse_digest_bound_tag_name, validate_tag_prefix, verify_all_anchor_tags, verify_anchor_tag,
};
use git_bolt::git::{GitRepo, resolve_real_git};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-tag-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn run_git(dir: &Path, home: &Path, args: &[&str]) -> Output {
    let git = resolve_real_git().unwrap();
    Command::new(git)
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Tag Test")
        .env("GIT_AUTHOR_EMAIL", "tag@example.org")
        .env("GIT_COMMITTER_NAME", "Tag Test")
        .env("GIT_COMMITTER_EMAIL", "tag@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn run_git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = run_git(dir, home, args);
    assert!(out.status.success(), "git {:?} failed:\nstdout: {}\nstderr: {}", args, String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn init_repo(label: &str, sha256: bool) -> (PathBuf, PathBuf, PathBuf) {
    let root = temp_dir(label);
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    if sha256 {
        run_git_ok(&repo_dir, &home, &["init", "--object-format=sha256", "-b", "main"]);
    } else {
        run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    }
    run_git_ok(&repo_dir, &home, &["config", "user.name", "Tag Test"]);
    run_git_ok(&repo_dir, &home, &["config", "user.email", "tag@example.org"]);
    fs::write(repo_dir.join("hello.txt"), b"hello tag\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "."]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "initial"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse_oid("HEAD").unwrap();
    let s1 = git_bolt::chain::add_blake3_headers_to_commit(&mut repo, &head).unwrap();
    run_git_ok(&repo_dir, &home, &["update-ref", "refs/heads/main", &s1.to_hex()]);
    (root, home, repo_dir)
}

#[test]
fn prefix_validation_rejects_malformed_and_accepts_normal_prefixes() {
    for good in ["v1.3.0", "release/v1.3.0", "spec-2026-12", "audit_base-1"] {
        assert!(validate_tag_prefix(good).is_ok(), "prefix {good:?} should be valid");
    }
    for bad in [
        "",
        "-v1.0.0",
        "/v1.0.0",
        "v1.0.0/",
        "v1.0.0.",
        "v1.0.0.lock",
        "a//b",
        "a..b",
        "a@{b}",
        "v1.0.0+blake3-deadbeef",
        "v1 0",
        "v1\n0",
        "v1~1",
        "v1^1",
        "v1:2",
        "v1*2",
        "v1?2",
        "v1[2",
        "v1\\2",
        "dir/.hidden",
        "dir/sub.lock/x",
    ] {
        assert!(validate_tag_prefix(bad).is_err(), "prefix {bad:?} must fail closed");
    }
    assert!(parse_digest_bound_tag_name("v1.0.0").is_err());
    assert!(parse_digest_bound_tag_name("v1.0.0+blake3-not64hex").is_err());
    assert!(parse_digest_bound_tag_name(&format!("+blake3-{}", "a".repeat(64))).is_err());
    assert!(parse_digest_bound_tag_name(&format!("v1.0.0+blake3-{}", "A".repeat(64))).is_err());
    let full = format!("refs/tags/v1.3.0+blake3-{}", "a".repeat(64));
    let (pfx, dig) = parse_digest_bound_tag_name(&full).unwrap();
    assert_eq!(pfx, "v1.3.0");
    assert_eq!(dig, git_bolt::hex::CommitDigestPin::LegacyH1([0xaa; 32]));
    let b3_str = git_bolt::base32::to_crockford_32(&[0xaa; 32]);
    let b3_full = format!("refs/tags/v5.0.0+b3-{b3_str}");
    let (pfx2, dig2) = parse_digest_bound_tag_name(&b3_full).unwrap();
    assert_eq!(pfx2, "v5.0.0");
    assert_eq!(dig2, git_bolt::hex::CommitDigestPin::B31(git_bolt::canonical::B31Digest::from_crockford(&b3_str).unwrap()));
}

#[test]
fn create_format_verify_and_verify_all_tags_fail_closed() {
    let (root, home, repo_dir) = init_repo("full", false);
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();

    let strict_opts = VerifyTagOpts { verify_sig: false, mode: VerifyTagMode::Commit { require_carrying: true }, allow_shallow: false };

    // 1. Format without creating a ref.
    let (fmt_tag, commit_oid, dig) = format_digest_bound_tag(&mut repo, "v1.3.0", "HEAD", true).unwrap();
    assert_eq!(fmt_tag, format!("v1.3.0+b3-{}", dig.to_crockford()));
    assert!(verify_anchor_tag(&mut repo, &fmt_tag, strict_opts).is_err(), "format_digest_bound_tag must not create ref");

    // 2. Create annotated tag (default) and check type = tag, and verification.
    let created = create_anchor_tag(
        &mut repo,
        "v1.3.0",
        "HEAD",
        &AnchorTagOptions { sign: false, digest_name: true, message: Some("Release 1.3.0".into()), allow_shallow: false },
    )
    .unwrap();
    assert_eq!(created, fmt_tag);
    assert_eq!(run_git_ok(&repo_dir, &home, &["cat-file", "-t", &created]).trim(), "tag");
    assert_eq!(verify_anchor_tag(&mut repo, &created, strict_opts).unwrap().digest, *dig.as_bytes());
    assert_eq!(verify_anchor_tag(&mut repo, &format!("refs/tags/{created}"), strict_opts).unwrap().digest, *dig.as_bytes());

    // 3. Create lightweight tag on same commit under a different prefix (and verify idempotency).
    let lw = create_lightweight_digest_tag(&mut repo, "rc1", "HEAD").unwrap();
    assert_eq!(run_git_ok(&repo_dir, &home, &["cat-file", "-t", &lw]).trim(), "commit");
    assert_eq!(verify_anchor_tag(&mut repo, &lw, strict_opts).unwrap().digest, *dig.as_bytes());
    assert_eq!(create_lightweight_digest_tag(&mut repo, "rc1", &commit_oid.to_hex()).unwrap(), lw);
    assert_eq!(verify_all_anchor_tags(&mut repo, TagFilter::All, strict_opts).unwrap(), 2);

    // 4. Bare non-digest-bound tag fails TagFilter::All but is skipped by TagFilter::DigestBoundOnly.
    run_git_ok(&repo_dir, &home, &["tag", "legacy-v0", "HEAD"]);
    assert!(verify_all_anchor_tags(&mut repo, TagFilter::All, strict_opts).is_err());
    assert_eq!(verify_all_anchor_tags(&mut repo, TagFilter::DigestBoundOnly, strict_opts).unwrap(), 2);
    run_git_ok(&repo_dir, &home, &["tag", "-d", "legacy-v0"]);

    // 5. Forged digest-bound tag pointing at wrong commit fails verify_anchor_tag & verify_all!
    let mut wrong = *dig.as_bytes();
    wrong[0] ^= 0xff;
    let forged = format!("forged+b3-{}", git_bolt::base32::to_crockford_32(&wrong));
    run_git_ok(&repo_dir, &home, &["tag", &forged, "HEAD"]);
    assert!(verify_anchor_tag(&mut repo, &forged, strict_opts).is_err());
    assert!(verify_all_anchor_tags(&mut repo, TagFilter::DigestBoundOnly, strict_opts).is_err());
    run_git_ok(&repo_dir, &home, &["tag", "-d", &forged]);

    // 6. Full refname prefixes like `refs/tags/...` are rejected fail-closed without creating nested refs.
    assert!(validate_tag_prefix("refs/tags/v1.3.0").is_err(), "refs/ prefix must be rejected");
    assert!(create_lightweight_digest_tag(&mut repo, "refs/tags/v1.3.0", "HEAD").is_err());
    let stray = run_git_ok(&repo_dir, &home, &["for-each-ref", "refs/tags/refs/"]);
    assert!(stray.trim().is_empty(), "must not create stray nested refs/tags/refs/ ref");

    // 7. Plain (non-carrying) commit is rejected fail-closed by strict format & lightweight creation.
    fs::write(repo_dir.join("plain.txt"), b"unstamped\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "."]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "plain commit"]);
    let mut repo2 = GitRepo::open(Some(&repo_dir)).unwrap();
    assert!(format_digest_bound_tag(&mut repo2, "v1.4.0", "HEAD", true).is_err(), "plain commit must fail closed");
    assert!(create_lightweight_digest_tag(&mut repo2, "v1.4.0", "HEAD").is_err(), "plain commit must fail closed");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_bolt_tag_subcommand_end_to_end() {
    let (root, home, repo_dir) = init_repo("cli", false);
    let bin = env!("CARGO_BIN_EXE_git-bolt");

    let run_bolt = |args: &[&str]| -> Output {
        Command::new(bin)
            .current_dir(&repo_dir)
            .env("HOME", &home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tag Test")
            .env("GIT_AUTHOR_EMAIL", "tag@example.org")
            .env("GIT_COMMITTER_NAME", "Tag Test")
            .env("GIT_COMMITTER_EMAIL", "tag@example.org")
            .args(args)
            .output()
            .unwrap()
    };

    let fmt = run_bolt(&["tag", "v2.0.0", "--format"]);
    assert!(fmt.status.success(), "stderr: {}", String::from_utf8_lossy(&fmt.stderr));
    let expected_tag = String::from_utf8_lossy(&fmt.stdout).trim().to_owned();
    assert!(expected_tag.starts_with("v2.0.0+b3-"));

    // Conflicting flags must fail closed.
    assert!(!run_bolt(&["tag", "v2.0.0", "--lightweight", "-m", "bad"]).status.success());
    assert!(!run_bolt(&["tag", "v2.0.0", "--lightweight", "--unsigned"]).status.success());
    assert!(!run_bolt(&["tag", "v2.0.0", "--lightweight", "--digest-name", "-s"]).status.success());
    assert!(!run_bolt(&["tag", "v2.0.0", "--format", "--lightweight"]).status.success());
    assert!(!run_bolt(&["tag", "--verify", &expected_tag, "--verify-all"]).status.success());
    assert!(!run_bolt(&["tag", "--only-digest-bound"]).status.success());

    // `--help` advertises `--lightweight`, and `--lightweight --digest-name` creates a
    // verified lightweight digest-bound tag (`cat-file -t == commit`) with the exact same digest suffix.
    let help = run_bolt(&["tag", "--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--lightweight"), "tag --help must document --lightweight");
    let lw = run_bolt(&["tag", "v2.0.0-lw", "--lightweight", "--digest-name"]);
    assert!(lw.status.success(), "--lightweight --digest-name failed: {}", String::from_utf8_lossy(&lw.stderr));
    let lw_tag = String::from_utf8_lossy(&lw.stdout).trim().to_owned();
    assert_eq!(lw_tag, expected_tag.replacen("v2.0.0+", "v2.0.0-lw+", 1));
    let lw_type = Command::new("git").current_dir(&repo_dir).args(["cat-file", "-t", &format!("refs/tags/{lw_tag}")]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&lw_type.stdout).trim(), "commit");
    let lw_ver = run_bolt(&["verify", "tag", &lw_tag, "--allow-unsigned"]);
    assert!(lw_ver.status.success(), "verify lightweight digest-bound tag failed: {}", String::from_utf8_lossy(&lw_ver.stderr));

    let mk = run_bolt(&["tag", "v2.0.0", "--unsigned", "--digest-name", "-m", "Release v2.0.0"]);
    assert!(mk.status.success(), "stderr: {}", String::from_utf8_lossy(&mk.stderr));
    assert_eq!(String::from_utf8_lossy(&mk.stdout).trim(), expected_tag);

    let ver = run_bolt(&["verify", "tag", &expected_tag, "--allow-unsigned"]);
    assert!(ver.status.success(), "stderr: {}", String::from_utf8_lossy(&ver.stderr));
    assert!(String::from_utf8_lossy(&ver.stdout).contains(&expected_tag));

    // `--verify-all` checks signatures by default (rejecting unsigned/lightweight tags), while `--allow-unsigned` verifies digests cleanly.
    assert!(!run_bolt(&["tag", "--verify-all"]).status.success(), "tag --verify-all must verify signatures by default");
    let all = run_bolt(&["tag", "--verify-all", "--allow-unsigned"]);
    assert!(all.status.success(), "stderr: {}", String::from_utf8_lossy(&all.stderr));
    assert!(String::from_utf8_lossy(&all.stdout).contains("verified 2 anchored tag(s)"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn native_sha256_repo_bolt_tag_create_and_verify() {
    let (root, _home, repo_dir) = init_repo("sha256", true);
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let opts = VerifyTagOpts { verify_sig: false, mode: VerifyTagMode::Commit { require_carrying: true }, allow_shallow: false };
    let tag = create_anchor_tag(
        &mut repo,
        "v1.3.0",
        "HEAD",
        &AnchorTagOptions { sign: false, digest_name: true, message: Some("SHA-256 release".into()), allow_shallow: false },
    )
    .unwrap();
    assert!(tag.starts_with("v1.3.0+b3-"));
    assert!(verify_anchor_tag(&mut repo, &tag, opts).is_ok());
    assert_eq!(verify_all_anchor_tags(&mut repo, TagFilter::All, opts).unwrap(), 1);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn plain_repo_tag_format_works_without_stamping_and_strict_fails_closed() {
    let root = temp_dir("plain-format");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    run_git_ok(&repo_dir, &home, &["init", "--quiet", "-b", "main"]);
    fs::write(repo_dir.join("a.txt"), "plain v2 repo\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "."]);
    run_git_ok(&repo_dir, &home, &["commit", "--quiet", "-m", "plain init"]);

    let run_bolt = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .current_dir(&repo_dir)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tag Test")
            .env("GIT_AUTHOR_EMAIL", "tag@example.org")
            .env("GIT_COMMITTER_NAME", "Tag Test")
            .env("GIT_COMMITTER_EMAIL", "tag@example.org")
            .args(args)
            .output()
            .unwrap()
    };

    // Plain repo: `git bolt tag v2.0.0 --format` must succeed and match `--digest-name`!
    let fmt = run_bolt(&["tag", "v2.0.0", "--format"]);
    assert!(fmt.status.success(), "plain repo --format failed: {}", String::from_utf8_lossy(&fmt.stderr));
    let expected = String::from_utf8_lossy(&fmt.stdout).trim().to_owned();
    assert!(expected.starts_with("v2.0.0+b3-"), "unexpected tag: {expected}");

    let mk = run_bolt(&["tag", "v2.0.0", "--unsigned", "--digest-name"]);
    assert!(mk.status.success(), "plain repo --digest-name failed: {}", String::from_utf8_lossy(&mk.stderr));
    assert_eq!(String::from_utf8_lossy(&mk.stdout).trim(), expected);

    // `--format --strict` must still fail closed on a plain (non-carrying) commit!
    let strict_fmt = run_bolt(&["tag", "v2.0.0", "--format", "--strict"]);
    assert!(!strict_fmt.status.success(), "--format --strict must reject plain commit");

    // Tag filter contract (`All` vs `DigestBoundOnly`) + honest `displayed_scope()` on Bolt-Tree-only tag:
    // 1. Add a plain-named anchor tag (`v1.0.0`) and an unanchored tag (`v0.1.0`).
    let plain_anchor = run_bolt(&["tag", "v1.0.0", "--unsigned", "-m", "Plain anchor"]);
    assert!(plain_anchor.status.success(), "stderr: {}", String::from_utf8_lossy(&plain_anchor.stderr));
    run_git_ok(&repo_dir, &home, &["tag", "v0.1.0", "HEAD"]);

    // `--verify-all --allow-unsigned` fails closed because `v0.1.0` is unanchored.
    assert!(!run_bolt(&["tag", "--verify-all", "--allow-unsigned"]).status.success());

    // `--verify-all --only-digest-bound --allow-unsigned` verifies ONLY `v2.0.0+b3-...` (count == 1),
    // skipping BOTH unanchored `v0.1.0` AND plain-named anchor `v1.0.0`.
    let only_db = run_bolt(&["tag", "--verify-all", "--only-digest-bound", "--allow-unsigned"]);
    assert!(only_db.status.success(), "stderr: {}", String::from_utf8_lossy(&only_db.stderr));
    assert!(String::from_utf8_lossy(&only_db.stdout).contains("verified 1 anchored tag(s)"), "stdout: {}", String::from_utf8_lossy(&only_db.stdout));

    // A `Bolt-Tree:`-only tag (without `Bolt-Commit:`) verified without `--tree-only` must report
    // `(tree:b3:...)`, NOT `(commit:b3:...)`.
    let tree_b3 = String::from_utf8_lossy(&run_bolt(&["id", "--tree"]).stdout).trim().to_owned();
    let msg = format!("Tree-only release\n\nBolt-Tree: b3:{tree_b3}\n");
    run_git_ok(&repo_dir, &home, &["tag", "-a", "-m", &msg, "v-tree-only", "HEAD"]);
    let vt = run_bolt(&["verify", "tag", "v-tree-only", "--allow-unsigned"]);
    assert!(vt.status.success(), "stderr: {}", String::from_utf8_lossy(&vt.stderr));
    let vt_out = String::from_utf8_lossy(&vt.stdout);
    assert!(vt_out.contains(&format!("(tree:b3:{tree_b3}")), "expected honest tree scope, got: {vt_out}");

    let _ = fs::remove_dir_all(&root);
}
