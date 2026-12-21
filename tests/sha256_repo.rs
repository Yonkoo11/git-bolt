//! End-to-end tests for native Git SHA-256 repository support and SHA-1 -> SHA-256 migration.

use git_bolt::canonical::{ContextKeys, H3Digest};
use git_bolt::chain::{H3GitlinkMap, LinkRecord, insert_link_record, parse_commit_oid, verify_commit_chain_oid};
use git_bolt::git::{GitOid, GitRepo, ObjKind, ObjectFormat};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(name: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-sha256-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn bolt_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_git-bolt"))
}

fn git_cmd(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Test User")
        .env("GIT_AUTHOR_EMAIL", "test@example.org")
        .env("GIT_COMMITTER_NAME", "Test User")
        .env("GIT_COMMITTER_EMAIL", "test@example.org")
        .env("GIT_AUTHOR_DATE", "1700000000 +0000")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
        .output()
        .unwrap()
}

fn git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = git_cmd(dir, home, args);
    assert!(
        out.status.success(),
        "git {:?} failed in {}:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn bolt_cmd(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(bolt_bin())
        .args(args)
        .current_dir(dir)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap()
}

fn bolt_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = bolt_cmd(dir, home, args);
    assert!(
        out.status.success(),
        "git-bolt {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn git_supports_native_hooks(home: &Path) -> bool {
    let out = Command::new("git").arg("--version").env("HOME", home).output().unwrap();
    let s = String::from_utf8_lossy(&out.stdout);
    let ver = s.split_whitespace().nth(2).unwrap_or("0.0");
    let mut parts = ver.split('.');
    let major: u32 = parts.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    let minor: u32 = parts.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    (major, minor) >= (2, 56)
}

#[test]
fn sha256_repo_full_lifecycle_hooks_cli_cache_and_tamper_rejection() {
    let root = temp_dir("lifecycle");
    let home = root.join("home");
    let repo = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    if !git_supports_native_hooks(&home) {
        return;
    }

    git_ok(&repo, &home, &["init", "--object-format=sha256", "-b", "main"]);
    bolt_ok(&repo, &home, &["enable", "--local", "--stamp-commits"]);

    fs::write(repo.join("a.txt"), "hello sha256\n").unwrap();
    git_ok(&repo, &home, &["add", "a.txt"]);
    let commit1 = git_cmd(&repo, &home, &["commit", "-m", "first sha256 commit"]);
    assert!(commit1.status.success(), "commit1 failed: {}", String::from_utf8_lossy(&commit1.stderr));
    assert!(
        String::from_utf8_lossy(&commit1.stderr).contains("(sha256 "),
        "expected `(sha256 ...)` in post-commit output, got: {}",
        String::from_utf8_lossy(&commit1.stderr)
    );

    let head1 = git_ok(&repo, &home, &["rev-parse", "HEAD"]);
    assert_eq!(head1.len(), 64);

    // Branch + merge in SHA-256 repo
    git_ok(&repo, &home, &["checkout", "-b", "feat"]);
    fs::write(repo.join("b.txt"), "feature\n").unwrap();
    git_ok(&repo, &home, &["add", "b.txt"]);
    git_ok(&repo, &home, &["commit", "-m", "feat commit"]);

    git_ok(&repo, &home, &["checkout", "main"]);
    fs::write(repo.join("c.txt"), "mainline\n").unwrap();
    git_ok(&repo, &home, &["add", "c.txt"]);
    git_ok(&repo, &home, &["commit", "-m", "main commit"]);
    git_ok(&repo, &home, &["merge", "--no-ff", "feat", "-m", "merge feat"]);

    // Verify all CLI commands on SHA-256 repo
    let b3_id = bolt_ok(&repo, &home, &["id", "HEAD"]);
    assert_eq!(b3_id.len(), 52);

    let chk_json = bolt_ok(&repo, &home, &["check", "HEAD", "--strict", "--json"]);
    assert!(chk_json.contains("\"commit_sha256\":"), "expected commit_sha256 in json: {chk_json}");
    assert!(chk_json.contains("\"status\": \"verified\""), "expected verified status: {chk_json}");
    assert!(chk_json.contains(&format!("\"b3\": \"{b3_id}\"")), "expected matching b3 id: {chk_json}");

    let fsck_out = bolt_ok(&repo, &home, &["fsck"]);
    assert!(fsck_out.contains("carrying tip(s)"), "unexpected fsck output: {fsck_out}");

    let cov_out = bolt_ok(&repo, &home, &["coverage"]);
    assert!(cov_out.contains("2/2 ref tips carry BLAKE3 headers"), "unexpected coverage: {cov_out}");

    // Pack the SHA-256 repo and make another commit to exercise packed-object verification.
    git_ok(&repo, &home, &["gc", "--quiet"]);
    fs::write(repo.join("d.txt"), "after gc\n").unwrap();
    git_ok(&repo, &home, &["add", "d.txt"]);
    git_ok(&repo, &home, &["commit", "-m", "post-gc commit"]);
    let frontier = repo.join(".git/bolt-frontier/manifest");
    if cfg!(any(unix, windows)) {
        assert!(frontier.is_file(), "Notebook hook should persist its SHA-256 frontier");
    }
    if frontier.exists() {
        fs::remove_file(&frontier).unwrap();
    }
    git_ok(&repo, &home, &["config", "bolt.notebook", "false"]);
    git_ok(&repo, &home, &["branch", "cache-probe"]);
    git_ok(&repo, &home, &["config", "bolt.notebook", "true"]);
    if cfg!(any(unix, windows)) {
        let bytes = fs::read(&frontier).unwrap();
        let mut key = vec![32];
        key.extend_from_slice(repo.join(".git").canonicalize().unwrap().as_os_str().as_encoded_bytes());
        blake3_servil_core::initialize();
        let context = blake3_servil_core::throughput::context_key("git-bolt frontier repository v1");
        let expected = blake3_servil_core::convenience::hash_with(blake3_servil_core::Mode::DeriveKeyWith(&context), &key);
        assert_eq!(&bytes[..8], b"GBFR\0\0\0\x06");
        assert_eq!(&bytes[8..40], expected.as_bytes());
    } else {
        assert!(!frontier.exists());
    }

    // Fetch verification: honest fetch succeeds, forged bolt-tree fetch MUST be rejected!
    let clone = root.join("clone");
    fs::create_dir_all(&clone).unwrap();
    git_ok(&clone, &home, &["init", "--object-format=sha256", "-b", "main"]);
    bolt_ok(&clone, &home, &["enable", "--local", "--stamp-commits"]);
    bolt_ok(&clone, &home, &["policy", "--missing", "error", "--local"]);
    git_ok(&clone, &home, &["remote", "add", "origin", repo.to_str().unwrap()]);
    git_ok(&clone, &home, &["fetch", "origin", "main"]);

    // Forge a SHA-256 commit with a tampered bolt-tree digest on a new branch in `repo`
    let mut grepo = GitRepo::open(Some(&repo)).unwrap();
    assert_eq!(grepo.object_format, ObjectFormat::Sha256);
    let head_oid = grepo.rev_parse_oid("HEAD").unwrap();
    let (_, raw_head) = grepo.read_object_oid(&head_oid).unwrap();
    let parsed = parse_commit_oid(raw_head.clone(), ObjectFormat::Sha256).unwrap();
    let forged_rec = LinkRecord::new(
        (parsed.tree, H3Digest::from_hex(&"de".repeat(32)).unwrap()),
        vec![(parsed.parents[0], H3Digest::from_hex(&"aa".repeat(32)).unwrap())],
        H3GitlinkMap::new(),
    )
    .unwrap();
    let forged = insert_link_record(&raw_head, &forged_rec).unwrap();
    let forged_oid = grepo.hash_object_write_oid(ObjKind::Commit, &forged).unwrap();
    let plant = Command::new("git")
        .args(["update-ref", "refs/heads/forged", &forged_oid.to_hex()])
        .current_dir(&repo)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .output()
        .unwrap();
    assert!(plant.status.success());

    let bad_fetch = git_cmd(&clone, &home, &["fetch", "origin", "forged"]);
    assert!(!bad_fetch.status.success(), "fetch of forged SHA-256 commit MUST be rejected by reference-transaction hook");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn sha256_repo_signed_commit_resigns_gpgsig_sha256() {
    let root = temp_dir("signed-sha256");
    let home = root.join("home");
    let repo = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    if !git_supports_native_hooks(&home) {
        return;
    }
    if Command::new("ssh-keygen").arg("-V").output().is_err() {
        return;
    }

    let key_path = root.join("id_ed25519");
    let kg = Command::new("ssh-keygen").args(["-t", "ed25519", "-N", "", "-f", key_path.to_str().unwrap()]).output().unwrap();
    assert!(kg.status.success());
    let pub_key = fs::read_to_string(root.join("id_ed25519.pub")).unwrap();
    let allowed = root.join("allowed_signers");
    fs::write(&allowed, format!("test@example.org {pub_key}")).unwrap();

    git_ok(&repo, &home, &["init", "--object-format=sha256", "-b", "main"]);
    git_ok(&repo, &home, &["config", "gpg.format", "ssh"]);
    git_ok(&repo, &home, &["config", "user.signingkey", root.join("id_ed25519.pub").to_str().unwrap()]);
    git_ok(&repo, &home, &["config", "gpg.ssh.allowedSignersFile", allowed.to_str().unwrap()]);
    bolt_ok(&repo, &home, &["enable", "--local", "--stamp-commits"]);

    fs::write(repo.join("s.txt"), "signed sha256\n").unwrap();
    git_ok(&repo, &home, &["add", "s.txt"]);
    let out = git_cmd(&repo, &home, &["commit", "-S", "-m", "signed sha256 commit"]);
    assert!(out.status.success(), "signed sha256 commit failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("re-signed"), "expected re-signed confirmation in stderr: {}", String::from_utf8_lossy(&out.stderr));

    let raw = git_ok(&repo, &home, &["cat-file", "-p", "HEAD"]);
    assert!(raw.contains("gpgsig-sha256 "), "signed SHA-256 commit must carry gpgsig-sha256: {raw}");
    assert!(raw.contains("bolt-links blake3-v3 sha256 t="), "signed SHA-256 commit must carry bolt-links: {raw}");
    git_ok(&repo, &home, &["verify-commit", "HEAD"]);
    bolt_ok(&repo, &home, &["check", "HEAD", "--strict"]);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn sha1_to_sha256_migration_preserves_canonical_blake3_id_and_continues_stamping() {
    let root = temp_dir("migrate");
    let home = root.join("home");
    let sha1_repo = root.join("sha1");
    let sha256_repo = root.join("sha256");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&sha1_repo).unwrap();
    fs::create_dir_all(&sha256_repo).unwrap();
    if !git_supports_native_hooks(&home) {
        return;
    }

    // 1. Build a carrying SHA-1 repo with git-bolt enabled.
    git_ok(&sha1_repo, &home, &["init", "--object-format=sha1", "-b", "main"]);
    bolt_ok(&sha1_repo, &home, &["enable", "--local", "--stamp-commits"]);
    fs::write(sha1_repo.join("f.txt"), "v1\n").unwrap();
    git_ok(&sha1_repo, &home, &["add", "f.txt"]);
    git_ok(&sha1_repo, &home, &["commit", "-m", "commit 1"]);
    fs::write(sha1_repo.join("f.txt"), "v2\n").unwrap();
    git_ok(&sha1_repo, &home, &["add", "f.txt"]);
    git_ok(&sha1_repo, &home, &["commit", "-m", "commit 2"]);

    let sha1_b3 = bolt_ok(&sha1_repo, &home, &["id", "HEAD"]);
    assert_eq!(sha1_b3.len(), 52);

    // 2. Convert to SHA-256 via `git fast-export --all | git fast-import`.
    git_ok(&sha256_repo, &home, &["init", "--object-format=sha256", "-b", "main"]);
    let exported = git_cmd(&sha1_repo, &home, &["fast-export", "--all"]);
    assert!(exported.status.success());
    let mut imp = Command::new("git")
        .args(["fast-import", "--quiet"])
        .current_dir(&sha256_repo)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    imp.stdin.as_mut().unwrap().write_all(&exported.stdout).unwrap();
    let imp_out = imp.wait_with_output().unwrap();
    assert!(imp_out.status.success(), "fast-import failed: {}", String::from_utf8_lossy(&imp_out.stderr));
    git_ok(&sha256_repo, &home, &["checkout", "-f", "main"]);

    // 3. Canonical BLAKE3 commit ID is IDENTICAL across SHA-1 -> SHA-256 conversion!
    let sha256_b3_before_new_commit = bolt_ok(&sha256_repo, &home, &["id", "HEAD"]);
    assert_eq!(sha256_b3_before_new_commit, sha1_b3, "canonical BLAKE3 commit ID must be identical before and after SHA-1 -> SHA-256 conversion");

    // 4. Enable git-bolt in the converted SHA-256 repo and make a new commit:
    //    its `bolt-links` anchors the converted history by that exact same BLAKE3 ID!
    bolt_ok(&sha256_repo, &home, &["enable", "--local", "--stamp-commits"]);
    fs::write(sha256_repo.join("f.txt"), "v3 after migration\n").unwrap();
    git_ok(&sha256_repo, &home, &["add", "f.txt"]);
    git_ok(&sha256_repo, &home, &["commit", "-m", "commit 3 on sha256"]);

    let sha1_b3_hex = git_bolt::hex::to_hex(&git_bolt::base32::decode_crockford_32(&sha1_b3).unwrap());
    let raw_c3 = git_ok(&sha256_repo, &home, &["cat-file", "-p", "HEAD"]);
    assert!(
        raw_c3.contains(&format!(" p={}:{sha1_b3_hex}", git_ok(&sha256_repo, &home, &["rev-parse", "HEAD^"]))),
        "new SHA-256 commit must anchor migrated parent by its exact original BLAKE3 ID:\n{raw_c3}"
    );
    bolt_ok(&sha256_repo, &home, &["check", "HEAD", "--strict"]);
    bolt_ok(&sha256_repo, &home, &["fsck"]);

    // Direct library check via `verify_commit_chain_oid`
    let mut grepo = GitRepo::open(Some(&sha256_repo)).unwrap();
    let tip = grepo.rev_parse_oid("HEAD").unwrap();
    let rep = verify_commit_chain_oid(&mut grepo, &ContextKeys::new(), &tip, None, false, true).unwrap();
    assert!(rep.tip_carries_lines());
    let (_, raw_tip) = grepo.read_object_oid(&tip).unwrap();
    let (parsed_tip, records) = git_bolt::chain::parse_commit_links_oid(raw_tip, ObjectFormat::Sha256).unwrap();
    assert!(matches!(records.as_slice(), [record] if record.matches(&parsed_tip)));
    assert!(matches!(tip, GitOid::Sha256(_)));

    // Audit RC regression checks:
    // 1. Foreign-format OID lookup must fail closed even when a DigestCache holds a SHA-1 entry
    //    warmed from the SHA-1 repository.
    let mut sha1_grepo = GitRepo::open(Some(&sha1_repo)).unwrap();
    let sha1_tip = sha1_grepo.rev_parse_oid("HEAD").unwrap();
    let mut foreign_cache = git_bolt::chain::DigestCache::memory_only();
    let _ = git_bolt::chain::compute_commit_digest_oid(&mut sha1_grepo, &ContextKeys::new(), &sha1_tip, &mut foreign_cache).unwrap();
    assert!(git_bolt::chain::compute_commit_digest_oid(&mut grepo, &ContextKeys::new(), &sha1_tip, &mut foreign_cache).is_err());
    // 2. `parse_ref_transaction_lines` rejects mixed 64-hex and 40-hex OIDs.
    let zero64 = "0".repeat(64);
    let one40 = "1".repeat(40);
    assert!(git_bolt::hooks::parse_ref_transaction_lines(format!("{zero64} {one40} refs/heads/main\n").as_bytes(), Some(ObjectFormat::Sha1)).is_err());
    assert!(git_bolt::hooks::parse_ref_transaction_lines(format!("{one40} {zero64} refs/heads/main\n").as_bytes(), Some(ObjectFormat::Sha1)).is_err());
    // 3. SHA-256 VerifyReportOid JSON & human formatters report `legacy_sha256_gitlinks` / `legacy-sha256`.
    let mut rep_with_gl = rep.clone();
    rep_with_gl.submodules.legacy_gitlinks = 1;
    let json_gl = git_bolt::hooks::format_inspection_json(&rep_with_gl, None);
    assert!(json_gl.contains("\"legacy_sha256_gitlinks\": 1"), "expected legacy_sha256_gitlinks:\n{json_gl}");
    assert!(!json_gl.contains("legacy_sha1_gitlinks"), "must not emit legacy_sha1_gitlinks for sha256:\n{json_gl}");
    let human_gl = git_bolt::hooks::format_inspection_human("HEAD", &rep_with_gl, None);
    assert!(human_gl.contains("1 legacy-sha256"), "expected legacy-sha256:\n{human_gl}");

    let _ = fs::remove_dir_all(&root);
}
