include!("../tools/require_nextest.rs");

use blake3_servil_core::throughput::context_key;
use blake3_servil_core::{Mode, convenience, initialize};
use git_bolt::canonical::{B31Digest, ContextKeys};
use git_bolt::chain::{
    B31GitlinkMap, DigestCache, LinkRecord, add_blake3_headers_to_commit, compute_commit_digest_oid, insert_link_record, parse_commit_oid,
    verify_commit_chain_oid,
};
use git_bolt::git::{GitOid, GitRepo, ObjKind, ObjectFormat, resolve_real_git};
use git_bolt::hex::to_hex;
use git_bolt::hooks::{RefTarget, RefUpdate, format_inspection_human, fsck_repo, inspect_revision_links, verify_ref_batch};

fn upd(refname: impl Into<String>, oid: GitOid) -> RefUpdate {
    RefUpdate { refname: refname.into(), old_target: RefTarget::Delete, target: RefTarget::Object(oid) }
}
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-cache-{label}-{}-{n}", std::process::id()));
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
        .env("GIT_AUTHOR_NAME", "Cache Test")
        .env("GIT_AUTHOR_EMAIL", "cache@example.org")
        .env("GIT_COMMITTER_NAME", "Cache Test")
        .env("GIT_COMMITTER_EMAIL", "cache@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn run_git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = run_git(dir, home, args);
    assert!(out.status.success(), "git {:?} failed:\nstdout: {}\nstderr: {}", args, String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn init_carrying_repo(label: &str) -> (PathBuf, PathBuf, PathBuf) {
    let root = temp_dir(label);
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    // These tests exercise the non-Notebook cache regardless of the developer's global enablement.
    run_git_ok(&repo_dir, &home, &["config", "--local", "bolt.notebook", "false"]);
    fs::create_dir_all(repo_dir.join("dir_a")).unwrap();
    fs::create_dir_all(repo_dir.join("dir_b")).unwrap();
    fs::write(repo_dir.join("dir_a/one.txt"), b"alpha content\n").unwrap();
    fs::write(repo_dir.join("dir_b/two.txt"), b"beta content\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "."]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "c1"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let c1 = repo.rev_parse_oid("HEAD").unwrap();
    let s1 = add_blake3_headers_to_commit(&mut repo, &c1).unwrap();
    run_git_ok(&repo_dir, &home, &["update-ref", "refs/heads/main", &s1.to_hex()]);

    fs::write(repo_dir.join("dir_a/one.txt"), b"alpha content v2\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "."]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "c2"]);
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let c2 = repo.rev_parse_oid("HEAD").unwrap();
    let s2 = add_blake3_headers_to_commit(&mut repo, &c2).unwrap();
    run_git_ok(&repo_dir, &home, &["update-ref", "refs/heads/main", &s2.to_hex()]);

    (root, home, repo_dir)
}

/// Recompute the public checksum to distinguish raw audit reads and
/// store invalidation from rejection by the checksum alone.
fn resign_cache(cache_path: &Path, mutate: impl FnOnce(&mut [u8])) {
    let mut raw = fs::read(cache_path).unwrap();
    let body_len = raw.len() - 32;
    mutate(&mut raw[..body_len]);
    let context = "git-bolt verified frontier v7 b31";
    initialize();
    let key = context_key(context);
    let new_mac = *convenience::hash_with(Mode::DeriveKeyWith(&key), &raw[..body_len]).as_bytes();
    raw[body_len..].copy_from_slice(&new_mac);
    fs::write(cache_path, &raw).unwrap();
}

#[test]
fn disk_cache_persists_and_verifies_packed_repo() {
    let (root, home, repo_dir) = init_carrying_repo("pack-hit");
    run_git_ok(&repo_dir, &home, &["gc", "--quiet"]);
    let cache_path = repo_dir.join(".git/bolt-frontier/manifest");
    let _ = fs::remove_file(&cache_path);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse_oid("HEAD").unwrap();
    let ctx = ContextKeys::new();
    let head_b3 = compute_commit_digest_oid(&mut repo, &ctx, &head, &mut DigestCache::memory_only()).unwrap();

    verify_ref_batch(&mut repo, &[upd("refs/remotes/origin/main", head)]).unwrap();
    let bytes = fs::read(&cache_path).unwrap();
    assert!(bytes.starts_with(b"GBFR\0\0\0\x07"));
    assert!(bytes.windows(32).any(|w| w == head_b3.as_slice()), "catalog must record packed verified commit digest");

    // Second commit editing dir_a/one.txt reuses packed dir_b subtree and stamps identically to raw-byte fsck.
    fs::write(repo_dir.join("dir_a/one.txt"), b"alpha content v3\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "."]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "c3"]);
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let c3 = repo.rev_parse_oid("HEAD").unwrap();
    let s3 = add_blake3_headers_to_commit(&mut repo, &c3).unwrap();
    run_git_ok(&repo_dir, &home, &["update-ref", "refs/heads/main", &s3.to_hex()]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let fsck = fsck_repo(&mut repo, true, None).unwrap();
    assert!(fsck.contains("3 carrying commit(s) verified"), "unexpected fsck: {fsck}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rejected_fetch_never_persists_disk_cache() {
    let (root, home, repo_dir) = init_carrying_repo("reject-no-persist");
    run_git_ok(&repo_dir, &home, &["gc", "--quiet"]);
    let cache_path = repo_dir.join(".git/bolt-frontier/manifest");
    let _ = fs::remove_file(&cache_path);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse_oid("HEAD").unwrap();
    let (_, raw_head) = repo.read_object_oid(&head).unwrap();
    let parsed = parse_commit_oid(raw_head.clone(), ObjectFormat::Sha1).unwrap();
    let expected_parents: Vec<_> = git_bolt::chain::parse_link_records(&raw_head).unwrap()[0].parents().to_vec();
    let forged_rec = LinkRecord::new((parsed.tree, B31Digest::from_hex(&"aa".repeat(32)).unwrap()), expected_parents, B31GitlinkMap::new()).unwrap();
    let forged_bytes = insert_link_record(&raw_head, &forged_rec).unwrap();
    let forged_oid = repo.hash_object_write_oid(ObjKind::Commit, &forged_bytes).unwrap();

    let err = verify_ref_batch(&mut repo, &[upd("refs/remotes/origin/forged", forged_oid)]).unwrap_err();
    assert!(err.message().contains("bolt-links t mismatch"), "expected mismatch, got: {err}");
    assert!(!cache_path.exists(), "rejected fetch must not create a manifest");

    // Populate a valid cache, then verify another rejected fetch leaves the exact file bytes untouched.
    verify_ref_batch(&mut repo, &[upd("refs/remotes/origin/main", head)]).unwrap();
    let before_bytes = fs::read(&cache_path).unwrap();
    assert!(verify_ref_batch(&mut repo, &[upd("refs/remotes/origin/forged", forged_oid)]).is_err());
    let after_bytes = fs::read(&cache_path).unwrap();
    assert_eq!(before_bytes, after_bytes, "rejected fetch must not modify a manifest");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn corrupt_cache_checksum_is_rejected_and_rebuilt() {
    let (root, home, repo_dir) = init_carrying_repo("corrupt-cache");
    run_git_ok(&repo_dir, &home, &["gc", "--quiet"]);
    let cache_path = repo_dir.join(".git/bolt-frontier/manifest");

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse_oid("HEAD").unwrap();
    let ctx = ContextKeys::new();
    let head_b3 = compute_commit_digest_oid(&mut repo, &ctx, &head, &mut DigestCache::memory_only()).unwrap();

    verify_ref_batch(&mut repo, &[upd("refs/remotes/origin/main", head)]).unwrap();

    // Change the digest without updating the checksum.
    let mut raw = fs::read(&cache_path).unwrap();
    let body_len = raw.len() - 32;
    let pos = raw[..body_len].windows(32).position(|w| w == head_b3.as_slice()).expect("head_b3 must exist in cache");
    raw[pos..pos + 32].copy_from_slice(&[0xde; 32]);
    fs::write(&cache_path, &raw).unwrap();

    let good_pin = format!("refs/tags/v1.0.0+blake3-{}", to_hex(&head_b3));
    verify_ref_batch(&mut repo, &[upd(good_pin, head)]).expect("bad checksum must cause a fresh read");

    // Rebuilt cache must now contain the restored true digest.
    let rebuilt = fs::read(&cache_path).unwrap();
    assert!(rebuilt.windows(32).any(|w| w == head_b3.as_slice()), "corrupt cache must be cleanly rebuilt");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn overlap_and_repack_invalidate_even_a_checksummed_catalog() {
    let (root, home, repo_dir) = init_carrying_repo("invalidation");
    let parent = run_git_ok(&repo_dir, &home, &["rev-parse", "HEAD~1"]).trim().to_owned();
    let path = repo_dir.join(".git/objects").join(&parent[..2]).join(&parent[2..]);
    let loose = fs::read(&path).unwrap();
    run_git_ok(&repo_dir, &home, &["gc", "--quiet"]);
    let cache_path = repo_dir.join(".git/bolt-frontier/manifest");

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse_oid("HEAD").unwrap();
    let ctx = ContextKeys::new();
    let head_b31 = git_bolt::chain::verify_commit_b31_oid(&mut repo, &ctx, &head).unwrap();
    let head_b3 = *head_b31.as_bytes();
    let good_pin = format!("refs/tags/v1.0.0+b3-{}", head_b31.to_crockford());

    verify_ref_batch(&mut repo, &[upd("refs/remotes/origin/main", head)]).unwrap();

    // With the pack unchanged, prove the hook actually consulted the catalog.
    resign_cache(&cache_path, |body| {
        let pos = body.windows(32).position(|w| w == head_b3.as_slice()).expect("head_b3 in cache");
        body[pos..pos + 32].copy_from_slice(&[0xde; 32]);
    });
    assert!(verify_ref_batch(&mut repo, &[upd(good_pin.clone(), head)]).is_err(), "sanity check: checksummed entry was not consulted");

    // A loose shadow of a packed parent invalidates reuse. Identical
    // packed copies are a different case (thin fetch tests in frontier.rs).
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, loose).unwrap();
    verify_ref_batch(&mut repo, &[upd(good_pin.clone(), head)]).expect("loose shadow requires a fresh walk");
    fs::remove_file(path).unwrap();
    assert!(verify_ref_batch(&mut repo, &[upd(good_pin.clone(), head)]).is_err());
    // Add one dummy commit & gc so the pack hash changes cleanly while head remains reachable.
    fs::write(repo_dir.join("dir_b/two.txt"), b"beta v2\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "."]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "c3"]);
    run_git_ok(&repo_dir, &home, &["gc", "--prune=now", "--no-cruft", "--quiet"]);

    verify_ref_batch(&mut repo, &[upd(good_pin, head)]).expect("repack changing pack hash/fingerprint must invalidate old cached entries");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fsck_and_check_ignore_even_a_checksummed_catalog() {
    let (root, home, repo_dir) = init_carrying_repo("audit-ignores-cache");
    run_git_ok(&repo_dir, &home, &["gc", "--quiet"]);
    let cache_path = repo_dir.join(".git/bolt-frontier/manifest");

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse_oid("HEAD").unwrap();
    let ctx = ContextKeys::new();
    let true_b3 = compute_commit_digest_oid(&mut repo, &ctx, &head, &mut DigestCache::memory_only()).unwrap();

    verify_ref_batch(&mut repo, &[upd("refs/remotes/origin/main", head)]).unwrap();
    resign_cache(&cache_path, |body| {
        let pos = body.windows(32).position(|w| w == true_b3.as_slice()).expect("true_b3 in cache");
        body[pos..pos + 32].copy_from_slice(&[0xde; 32]);
    });

    let fsck_out = fsck_repo(&mut repo, true, None).expect("fsck must ignore the catalog");
    assert!(fsck_out.contains("2 carrying commit(s) verified"), "unexpected fsck output: {fsck_out}");
    let (chk_rep, chk_links) = inspect_revision_links(&mut repo, "HEAD", Some(&true_b3), None, false, false).expect("check --expect must ignore the catalog");
    assert!(chk_rep.status.failure_message().is_none());
    let chk_out = format_inspection_human("HEAD", &chk_rep, chk_links.as_ref());
    let true_h3 = chk_links.as_ref().and_then(|l| l.digest).expect("H3 digest");
    assert!(chk_out.contains(&true_h3.to_crockford()));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn pinned_ref_mismatch_still_fails_closed_on_cached_verified_commit() {
    let (root, home, repo_dir) = init_carrying_repo("pin-on-cached");
    run_git_ok(&repo_dir, &home, &["gc", "--quiet"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse_oid("HEAD").unwrap();
    let ctx = ContextKeys::new();
    let true_b3 = compute_commit_digest_oid(&mut repo, &ctx, &head, &mut DigestCache::memory_only()).unwrap();

    verify_ref_batch(&mut repo, &[upd("refs/remotes/origin/main", head)]).unwrap();

    // Wrong +blake3- pin targeting cached commit MUST still fail closed!
    let bad_ref = format!("refs/tags/v1.0.0+blake3-{}", "0".repeat(64));
    let err = verify_ref_batch(&mut repo, &[upd(bad_ref, head)]).unwrap_err();
    assert!(err.message().contains("BLAKE3 digest mismatch"), "wrong pin on cached commit must fail closed, got: {err}");

    // Matching +blake3- pin targeting cached commit MUST succeed!
    let good_ref = format!("refs/tags/v1.0.0+blake3-{}", to_hex(&true_b3));
    verify_ref_batch(&mut repo, &[upd(good_ref, head)]).unwrap();

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn alternates_disable_disk_cache_and_worktree_uses_common_dir() {
    let (root, home, repo_dir) = init_carrying_repo("alt-and-wt");
    run_git_ok(&repo_dir, &home, &["gc", "--quiet"]);

    // A linked worktree writes to common_dir, not its private gitdir.
    let wt_dir = root.join("wt");
    run_git_ok(&repo_dir, &home, &["worktree", "add", "-b", "wt-branch", wt_dir.to_str().unwrap()]);
    let cache_path = repo_dir.join(".git/bolt-frontier/manifest");
    let _ = fs::remove_file(&cache_path);

    fs::write(wt_dir.join("dir_a/one.txt"), b"from worktree\n").unwrap();
    run_git_ok(&wt_dir, &home, &["add", "."]);
    run_git_ok(&wt_dir, &home, &["commit", "-m", "wt commit"]);
    let mut wt_repo = GitRepo::open(Some(&wt_dir)).unwrap();
    let wt_head = wt_repo.rev_parse_oid("HEAD").unwrap();
    let stamped = add_blake3_headers_to_commit(&mut wt_repo, &wt_head).unwrap();
    run_git_ok(&wt_dir, &home, &["update-ref", "refs/heads/wt-branch", &stamped.to_hex()]);
    assert!(cache_path.is_file(), "linked worktree must write to the shared frontier");

    // 2. Non-empty objects/info/alternates disables disk cache cleanly (no cache created when absent).
    let _ = fs::remove_file(&cache_path);
    let alt = repo_dir.join(".git/objects/info/alternates");
    fs::create_dir_all(alt.parent().unwrap()).unwrap();
    fs::write(&alt, "/nonexistent/alternate/objects\n").unwrap();
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let main_head = repo.rev_parse_oid("refs/heads/main").unwrap();
    verify_ref_batch(&mut repo, &[upd("refs/remotes/origin/main", main_head)]).unwrap();
    assert!(!cache_path.exists(), "active alternates must disable disk cache creation");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cached_subtree_with_submodule_still_resolves_bolt_gitlink() {
    let root = temp_dir("submodule-cache");
    let home = root.join("home");
    let sub_dir = root.join("sub");
    let super_dir = root.join("super");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&sub_dir).unwrap();
    fs::create_dir_all(&super_dir).unwrap();

    run_git_ok(&sub_dir, &home, &["init", "-b", "main"]);
    fs::write(sub_dir.join("lib.txt"), b"sub v1\n").unwrap();
    run_git_ok(&sub_dir, &home, &["add", "."]);
    run_git_ok(&sub_dir, &home, &["commit", "-m", "sub1"]);
    let mut sub_repo = GitRepo::open(Some(&sub_dir)).unwrap();
    let sub_c1 = sub_repo.rev_parse_oid("HEAD").unwrap();
    let sub_s1 = add_blake3_headers_to_commit(&mut sub_repo, &sub_c1).unwrap();
    run_git_ok(&sub_dir, &home, &["update-ref", "refs/heads/main", &sub_s1.to_hex()]);

    run_git_ok(&super_dir, &home, &["init", "-b", "main"]);
    fs::create_dir_all(super_dir.join("plain_dir")).unwrap();
    fs::write(super_dir.join("plain_dir/p.txt"), b"plain\n").unwrap();
    run_git_ok(&super_dir, &home, &["-c", "protocol.file.allow=always", "submodule", "add", sub_dir.to_str().unwrap(), "deps/sub"]);
    run_git_ok(&super_dir, &home, &["add", "."]);
    run_git_ok(&super_dir, &home, &["commit", "-m", "plain super with sub"]);

    // Pack superproject and warm plain-tree cache (deps/ is packed with legacy_gl == 1).
    run_git_ok(&super_dir, &home, &["gc", "--quiet"]);
    let mut super_repo = GitRepo::open(Some(&super_dir)).unwrap();
    let c_plain = super_repo.rev_parse_oid("HEAD").unwrap();
    let s1 = add_blake3_headers_to_commit(&mut super_repo, &c_plain).unwrap();
    run_git_ok(&super_dir, &home, &["update-ref", "refs/heads/main", &s1.to_hex()]);
    // Verify via verify_ref_batch after packing a plain commit whose deps/ subtree has legacy_gl == 1.
    run_git_ok(&super_dir, &home, &["gc", "--quiet"]);
    let mut super_repo = GitRepo::open(Some(&super_dir)).unwrap();
    verify_ref_batch(&mut super_repo, &[upd("refs/remotes/origin/main", s1)]).unwrap();

    // Now commit a change strictly under plain_dir/ while deps/ tree OID stays unchanged & packed:
    // resolve_v3_gitlinks_cached MUST NOT skip deps/ (legacy_gl == 1) and MUST attach bolt-links g=!
    fs::write(super_dir.join("plain_dir/p.txt"), b"plain v2\n").unwrap();
    run_git_ok(&super_dir, &home, &["add", "plain_dir/p.txt"]);
    run_git_ok(&super_dir, &home, &["commit", "-m", "touch plain_dir"]);
    let mut super_repo = GitRepo::open(Some(&super_dir)).unwrap();
    let c2 = super_repo.rev_parse_oid("HEAD").unwrap();
    let s2 = add_blake3_headers_to_commit(&mut super_repo, &c2).unwrap();
    run_git_ok(&super_dir, &home, &["update-ref", "refs/heads/main", &s2.to_hex()]);

    let raw_s2 = run_git_ok(&super_dir, &home, &["cat-file", "-p", "HEAD"]);
    assert!(raw_s2.contains(&format!(" g={}:", sub_s1.to_hex())), "cached subtree must still resolve gitlink:\n{raw_s2}");
    let ctx = ContextKeys::new();
    let rep = verify_commit_chain_oid(&mut super_repo, &ctx, &s2, None, true, false).unwrap();
    assert_eq!(rep.submodules.legacy_gitlinks(), 1);
    let (_, links) = inspect_revision_links(&mut super_repo, "HEAD", None, None, true, false).unwrap();
    assert_eq!(links.unwrap().submodules().unwrap().asserted_blake3_gitlinks, 1);

    let _ = fs::remove_dir_all(&root);
}
