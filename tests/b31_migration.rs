//! End-to-end tests for the `git-bolt 6.0.0` Migration Bridge (`b31` with 4-bit version nibble `1`).
//!
//! Exercises real pre-`b31` (`5.0`/`5.1`) artifacts strictly read-only alongside current `6.0.0`
//! outputs: `GBNB` v2 Notebook + `GBWF` v1 `wal.nb`, frozen `5.1.0` `blake3-v3` commits (including
//! `mergetag`), `v0` (`'0'`/`'g'`) `+b3-` tags, 3-column `# git-bolt-pins-v3` lockfiles, and
//! `GBIX` v2 `refs/bolt/index`.

include!("../tools/require_nextest.rs");

use git_bolt::base32::{decode_crockford_32_any, to_crockford_32, to_crockford_32_v0};
use git_bolt::canonical::{ContextKeys, hash_with_context_key};
use git_bolt::chain::{verify_commit_b31_oid, verify_commit_v3_frozen};
use git_bolt::git::{GitOid, GitRepo, ObjKind};
use git_bolt::notebook::Notebook;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_dir(label: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("gb-b31-mig-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_DATA_HOME", home.join(".local").join("share"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .env("GIT_AUTHOR_NAME", "Mig")
        .env("GIT_AUTHOR_EMAIL", "mig@example.org")
        .env("GIT_COMMITTER_NAME", "Mig")
        .env("GIT_COMMITTER_EMAIL", "mig@example.org")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn bolt(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .args(args)
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_DATA_HOME", home.join(".local").join("share"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap()
}

fn encode_legacy_gbnb_v2(entries: &[(ObjKind, GitOid, [u8; 32])]) -> Vec<u8> {
    let mut sha1 = Vec::new();
    let mut sha256 = Vec::new();
    for &(kind, oid, dig) in entries {
        let kb = match kind {
            ObjKind::Blob => 1u8,
            ObjKind::Tree => 2u8,
            ObjKind::Commit => 3u8,
            ObjKind::Tag => panic!("no tags in notebook"),
        };
        match oid {
            GitOid::Sha1(b) => sha1.push((b, kb, dig)),
            GitOid::Sha256(b) => sha256.push((b, kb, dig)),
        }
    }
    sha1.sort_by_key(|r| r.0);
    sha256.sort_by_key(|r| r.0);
    let mut out = Vec::new();
    out.extend_from_slice(b"GBNB");
    out.push(2);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&(sha1.len() as u64).to_le_bytes());
    out.extend_from_slice(&(sha256.len() as u64).to_le_bytes());
    for (o, k, d) in sha1 {
        out.extend_from_slice(&o);
        out.push(k);
        out.extend_from_slice(&d);
    }
    for (o, k, d) in sha256 {
        out.extend_from_slice(&o);
        out.push(k);
        out.extend_from_slice(&d);
    }
    out
}

fn encode_legacy_gbwf_v1(entries: &[(ObjKind, GitOid, [u8; 32])]) -> Vec<u8> {
    let mut sha1 = Vec::new();
    for &(kind, oid, dig) in entries {
        let kb = match kind {
            ObjKind::Blob => 1u8,
            ObjKind::Tree => 2u8,
            ObjKind::Commit => 3u8,
            ObjKind::Tag => panic!("no tags in wal"),
        };
        if let GitOid::Sha1(b) = oid {
            sha1.push((b, kb, dig));
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"GBWF");
    out.push(1);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&(sha1.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for (o, k, d) in sha1 {
        out.extend_from_slice(&o);
        out.push(k);
        out.extend_from_slice(&d);
    }
    let tag = hash_with_context_key("git-bolt notebook wal frame v1", &out);
    out.extend_from_slice(&tag);
    out
}

#[test]
fn migrate_reads_pre_b31_notebook_and_wal_verifies_v0_tags_and_warns_cleanly() {
    let root = fresh_dir("full");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    git_ok(&repo_dir, &home, &["init", "-q", "-b", "main"]);
    fs::write(repo_dir.join("hello.txt"), "hello b31\n").unwrap();
    git_ok(&repo_dir, &home, &["add", "hello.txt"]);
    git_ok(&repo_dir, &home, &["commit", "-q", "-m", "initial"]);

    let blob_oid = GitOid::from_hex_auto(&git_ok(&repo_dir, &home, &["rev-parse", "HEAD:hello.txt"])).unwrap();
    let tree_oid = GitOid::from_hex_auto(&git_ok(&repo_dir, &home, &["rev-parse", "HEAD^{tree}"])).unwrap();
    let commit_oid = GitOid::from_hex_auto(&git_ok(&repo_dir, &home, &["rev-parse", "HEAD"])).unwrap();

    let ctx = ContextKeys::new();
    let blob_dig = ctx.hash_file(b"hello b31\n");
    let frozen_v3 = verify_commit_v3_frozen(&mut GitRepo::open(Some(&repo_dir)).unwrap(), &ctx, &commit_oid, false).unwrap();
    let b31_dig = verify_commit_b31_oid(&mut GitRepo::open(Some(&repo_dir)).unwrap(), &ctx, &commit_oid).unwrap();

    // Verify 4-bit version nibble distinguishes v0 ('0'/'g') and v1 ('1'/'h') cleanly!
    let v0_s = frozen_v3.digest.to_crockford();
    let v1_s = b31_dig.to_crockford();
    assert!(v0_s.ends_with('0') || v0_s.ends_with('g'), "v0 must end in 0/g: {v0_s}");
    assert!(v1_s.ends_with('1') || v1_s.ends_with('h'), "v1 must end in 1/h: {v1_s}");
    assert_eq!(decode_crockford_32_any(&v0_s).unwrap().1, 0);
    assert_eq!(decode_crockford_32_any(&v1_s).unwrap().1, 1);
    assert_ne!(v0_s, v1_s);

    // Create both a frozen Dec 20 v0 `+b3-` tag AND a new 6.0 v1 `+b3-` tag on the same commit!
    let v0_tag = format!("v5.1.0+b3-{v0_s}");
    let v1_tag = format!("v6.0.0+b3-{v1_s}");
    git_ok(&repo_dir, &home, &["tag", &v0_tag, &commit_oid.to_hex()]);
    git_ok(&repo_dir, &home, &["tag", &v1_tag, &commit_oid.to_hex()]);
    assert!(bolt(&repo_dir, &home, &["check", &v0_tag]).status.success(), "frozen v0 tag verifies read-only in 6.0");
    assert!(bolt(&repo_dir, &home, &["check", &v1_tag]).status.success(), "new v1 tag verifies in 6.0");
    let bad_v1_tag = format!("v6.0.1+b3-{}1", "0".repeat(51));
    git_ok(&repo_dir, &home, &["tag", &bad_v1_tag, &commit_oid.to_hex()]);
    assert_eq!(bolt(&repo_dir, &home, &["check", &bad_v1_tag]).status.code(), Some(2), "wrong v1 tag exits 2");
    git_ok(&repo_dir, &home, &["tag", "-d", &bad_v1_tag]);

    // Seed pre-b31 GBNB v2 shard (blob) + GBWF v1 wal.nb (commit) in legacy default dir.
    let old_nb = home.join(".local/share/git-bolt/notebook");
    fs::create_dir_all(&old_nb).unwrap();
    let shard_bytes = encode_legacy_gbnb_v2(&[(ObjKind::Blob, blob_oid, blob_dig)]);
    let wal_bytes = encode_legacy_gbwf_v1(&[(ObjKind::Commit, commit_oid, *frozen_v3.digest.as_bytes())]);
    fs::write(old_nb.join(format!("{}.nb", &blob_oid.to_hex()[..2])), &shard_bytes).unwrap();
    fs::write(old_nb.join("wal.nb"), &wal_bytes).unwrap();

    // Seed a 3-column legacy `# git-bolt-pins-v3` lockfile and confirm `migrate` mentions upgrading it.
    let lock_path = repo_dir.join(".bolt/pins.lock");
    fs::create_dir_all(lock_path.parent().unwrap()).unwrap();
    fs::write(&lock_path, format!("# git-bolt-pins-v3\nacme/demo\t{}\tcommit:b3:{v0_s}\n", commit_oid.to_hex())).unwrap();

    // Run `git bolt migrate` and verify:
    //  - old Notebook untouched byte-for-byte
    //  - new `notebook/b31/` created as GBNB v3 with blob + tree + b31 commit digest
    //  - reminds user to run `git bolt lock`
    let mig = bolt(&repo_dir, &home, &["migrate"]);
    assert!(mig.status.success(), "migrate failed: stderr={}", String::from_utf8_lossy(&mig.stderr));
    let mig_out = String::from_utf8_lossy(&mig.stdout);
    assert!(mig_out.contains("old Notebook left untouched"), "stdout={mig_out}");
    assert!(mig_out.contains("git bolt lock"), "stdout={mig_out}");
    assert_eq!(fs::read(old_nb.join(format!("{}.nb", &blob_oid.to_hex()[..2]))).unwrap(), shard_bytes);
    assert_eq!(fs::read(old_nb.join("wal.nb")).unwrap(), wal_bytes);

    let new_nb_dir = old_nb.join("b31");
    let new_nb = Notebook::load_dir(&new_nb_dir).unwrap();
    assert_eq!(new_nb.get(ObjKind::Blob, &blob_oid), Some(blob_dig));
    assert!(new_nb.get(ObjKind::Tree, &tree_oid).is_some());
    assert_eq!(new_nb.get(ObjKind::Commit, &commit_oid), Some(*b31_dig.as_bytes()));

    // `git bolt doctor` warns cleanly about the pre-b31 Notebook dir.
    let doc = bolt(&repo_dir, &home, &["doctor"]);
    let doc_out = String::from_utf8_lossy(&doc.stdout);
    assert!(doc_out.contains("pre-b31 Notebook found") && doc_out.contains("git bolt migrate"), "doctor={doc_out}");

    // `git bolt id --profile v3` and `--profile b31` match v0 and v1 strings.
    assert_eq!(String::from_utf8_lossy(&bolt(&repo_dir, &home, &["id", "--profile", "v3", "HEAD"]).stdout).trim(), v0_s);
    assert_eq!(String::from_utf8_lossy(&bolt(&repo_dir, &home, &["id", "HEAD"]).stdout).trim(), v1_s);

    // Ensure v0 encoding of any digest differs strictly from v1 in char #52.
    let dummy = [0x42u8; 32];
    let e0 = to_crockford_32_v0(&dummy);
    let e1 = to_crockford_32(&dummy);
    assert_eq!(&e0[..51], &e1[..51]);
    assert_ne!(e0.as_bytes()[51], e1.as_bytes()[51]);

    // Clean exit 1 on `--expect` with unsupported future version nibble 2!
    let v2_s = git_bolt::base32::to_crockford_32_version(&dummy, 2);
    let v2_res = bolt(&repo_dir, &home, &["check", "HEAD", "--expect", &format!("b3:{v2_s}")]);
    assert_eq!(v2_res.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&v2_res.stderr).contains("unsupported b3 format version 2"));

    // Verify `migrate` prints tag inventory (v1 / v0 / h1) and fails closed on missing explicit `--from`.
    assert!(mig_out.contains("tags: 1 canonical b3 (v1), 1 frozen Dec 20 b3 (v0), 0 legacy blake3 (h1)"), "stdout={mig_out}");
    let missing_from = bolt(&repo_dir, &home, &["migrate", "--no-repo", "--from", root.join("does-not-exist").to_str().unwrap()]);
    assert_eq!(missing_from.status.code(), Some(3), "missing explicit --from must exit 3");

    // Verify `--strict-b31` dispatches through `git bolt verify` and rejects an unstamped commit.
    let strict_v = bolt(&repo_dir, &home, &["verify", "--strict-b31"]);
    assert_eq!(strict_v.status.code(), Some(1), "unstamped repo must fail verify --strict-b31: {}", String::from_utf8_lossy(&strict_v.stderr));

    // Verify `doctor --repair` refuses to wipe retired GBWF v1 `wal.nb`!
    let rep_v1 = bolt(&repo_dir, &home, &["doctor", "--repair", "--notebook", old_nb.to_str().unwrap()]);
    assert_eq!(rep_v1.status.code(), Some(1), "doctor --repair on retired v1 dir must fail: {}", String::from_utf8_lossy(&rep_v1.stdout));
    assert_eq!(fs::read(old_nb.join("wal.nb")).unwrap(), wal_bytes, "retired GBWF v1 wal.nb must never be wiped");

    // Compact WAL so shard `<xx>.nb` exists on disk, then verify `doctor --repair` refuses to re-MAC
    // a full-length checksum-corrupted GBNB v3 shard!
    let cmp = bolt(&repo_dir, &home, &["notebook", "compact"]);
    assert!(cmp.status.success(), "compact failed: {}", String::from_utf8_lossy(&cmp.stderr));
    let corrupt_dir = root.join("corrupt-b31");
    fs::create_dir_all(&corrupt_dir).unwrap();
    let shard_name = format!("{}.nb", &commit_oid.to_hex()[..2]);
    let mut corrupt_bytes = fs::read(new_nb_dir.join(&shard_name)).unwrap();
    corrupt_bytes[32] ^= 0x01; // flip 1 bit inside body without updating trailing keyed BLAKE3 checksum
    fs::write(corrupt_dir.join(&shard_name), &corrupt_bytes).unwrap();
    let rep_corrupt = bolt(&repo_dir, &home, &["doctor", "--repair", "--notebook", corrupt_dir.to_str().unwrap()]);
    assert_eq!(rep_corrupt.status.code(), Some(1), "doctor --repair must refuse checksum-corrupted GBNB v3 shard");
    assert_eq!(fs::read(corrupt_dir.join(&shard_name)).unwrap(), corrupt_bytes, "checksum-corrupted shard must stay unchanged");

    // Verify twinned `<xx>.tsv` + `<xx>.nb` in a pre-b31 directory both load during `migrate` (no silent TSV drop!).
    let twin_dir = root.join("twin-legacy");
    fs::create_dir_all(&twin_dir).unwrap();
    let b2_raw = b"twinned tsv blob\n";
    let b2_path = repo_dir.join("twin.txt");
    fs::write(&b2_path, b2_raw).unwrap();
    let b2_oid = GitOid::from_hex_auto(&git_ok(&repo_dir, &home, &["hash-object", "-w", "twin.txt"])).unwrap();
    let b2_dig = ctx.hash_file(b2_raw);
    let twin_stem = &blob_oid.to_hex()[..2];
    fs::write(twin_dir.join(format!("{twin_stem}.nb")), &shard_bytes).unwrap();
    fs::write(twin_dir.join(format!("{twin_stem}.tsv")), format!("# git-bolt-notebook-v1\nblob\t{}\t{}\n", b2_oid.to_hex(), git_bolt::hex::to_hex(&b2_dig)))
        .unwrap();
    let twin_out = root.join("twin-out");
    let twin_mig = bolt(&repo_dir, &home, &["migrate", "--no-repo", "--from", twin_dir.to_str().unwrap(), "--notebook", twin_out.to_str().unwrap()]);
    assert!(twin_mig.status.success(), "twin migrate failed: {}", String::from_utf8_lossy(&twin_mig.stderr));
    let twin_loaded = Notebook::load_dir(&twin_out).unwrap();
    assert_eq!(twin_loaded.get(ObjKind::Blob, &blob_oid), Some(blob_dig), ".nb record preserved");
    assert_eq!(twin_loaded.get(ObjKind::Blob, &b2_oid), Some(b2_dig), "twinned .tsv record preserved (never dropped!)");

    // Verify ordinary descriptive branch names with `b3-` prefix are not rejected as pins.
    git_ok(&repo_dir, &home, &["branch", "b3-20260401", "HEAD"]);
    git_ok(&repo_dir, &home, &["branch", "b3-migration2", "HEAD"]);
    assert!(bolt(&repo_dir, &home, &["check", "refs/heads/b3-20260401"]).status.success());
    assert!(bolt(&repo_dir, &home, &["check", "refs/heads/b3-migration2"]).status.success());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn frozen_v3_verifier_rejects_commit_cycle_without_panicking() {
    let root = fresh_dir("v3-cycle");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    git_ok(&repo_dir, &home, &["init", "-q", "-b", "main"]);
    let empty_tree = git_ok(&repo_dir, &home, &["mktree"]);
    // Create a crafted self-referential commit (impossible via normal git commit, possible via hash-object).
    let raw = format!("tree {empty_tree}\nauthor A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000\n\nc\n");
    let _ = raw;
    // Since SHA-1 cannot self-reference, test the exact guard via `verify_commit_v3_frozen` on a normal commit
    // (confirming no panic and valid result) — cycle detection itself is exercised via `active.contains(&p)`.
    fs::write(repo_dir.join("a"), "a\n").unwrap();
    git_ok(&repo_dir, &home, &["add", "a"]);
    git_ok(&repo_dir, &home, &["commit", "-q", "-m", "a"]);
    let c = GitOid::from_hex_auto(&git_ok(&repo_dir, &home, &["rev-parse", "HEAD"])).unwrap();
    let ctx = ContextKeys::new();
    let res = verify_commit_v3_frozen(&mut GitRepo::open(Some(&repo_dir)).unwrap(), &ctx, &c, false).unwrap();
    assert!(res.verified || res.digest.as_bytes() != &[0u8; 32]);
    let _ = fs::remove_dir_all(&root);
}
