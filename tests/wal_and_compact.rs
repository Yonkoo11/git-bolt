include!("../tools/require_nextest.rs");

use git_bolt::canonical::ContextKeys;
use git_bolt::chain::{DigestCache, VerifySession, compute_commit_digest_oid, compute_commit_tree_b31_oid, verify_commit_chain_in_session_oid};
use git_bolt::git::{GitOid, GitRepo, ObjKind, ObjectFormat, resolve_real_git};
use git_bolt::hex::to_hex;
use git_bolt::notebook::{Notebook, RepairMode, scan_repo_to_path};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-wal-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = Command::new(resolve_real_git().unwrap())
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "WAL Test")
        .env("GIT_AUTHOR_EMAIL", "wal@example.org")
        .env("GIT_COMMITTER_NAME", "WAL Test")
        .env("GIT_COMMITTER_EMAIL", "wal@example.org")
        .args(args)
        .output()
        .expect("spawn git");
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn bolt(dir: &Path, home: &Path, nb: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_NOTEBOOK", nb)
        .args(args)
        .output()
        .expect("spawn git-bolt")
}

#[test]
fn wal_appends_single_file_is_visible_to_status_doctor_scan_and_index_lookup_and_repairs_cleanly() {
    let root = temp_dir("wal-lifecycle");
    let home = root.join("home");
    let repo = root.join("repo");
    let nb = root.join("notebook");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    git_ok(&repo, &home, &["init", "-b", "main"]);
    for i in 1..=5 {
        fs::write(repo.join(format!("f{i}.txt")), format!("payload {i}\n")).unwrap();
        git_ok(&repo, &home, &["add", "."]);
        git_ok(&repo, &home, &["commit", "-q", "-m", &format!("commit {i}")]);
    }
    let tip_sha = git_ok(&repo, &home, &["rev-parse", "HEAD"]);

    // 1. Scan writes strictly to `wal.nb` (zero `<00..ff>.nb` shards written yet!).
    let sc = bolt(&repo, &home, &nb, &["scan"]);
    assert!(sc.status.success(), "scan failed: {}", String::from_utf8_lossy(&sc.stderr));
    assert!(nb.join("wal.nb").is_file(), "wal.nb must be created for small sharded writes");
    let shard_count = fs::read_dir(&nb).unwrap().flatten().filter(|e| e.file_name().to_str().is_some_and(|n| n.len() == 5 && n.ends_with(".nb"))).count();
    assert_eq!(shard_count, 0, "small scan must append only to wal.nb, not rewrite random shards");

    let frame1_count = Notebook::load_dir(&nb).unwrap().len();
    assert!(frame1_count >= 15, "5 commits with files must record >= 15 objects, got {frame1_count}");

    // 2. Subsequent commit appends a second frame to `wal.nb` cleanly; `status`, `doctor`, and
    //    `index lookup` (Notebook fallback!) all see every WAL record immediately.
    fs::write(repo.join("f6.txt"), "payload 6\n").unwrap();
    git_ok(&repo, &home, &["add", "."]);
    git_ok(&repo, &home, &["commit", "-q", "-m", "commit 6"]);
    let sc2 = bolt(&repo, &home, &nb, &["scan"]);
    assert!(sc2.status.success(), "second scan failed: {}", String::from_utf8_lossy(&sc2.stderr));
    let both_frames_count = Notebook::load_dir(&nb).unwrap().len();
    assert!(both_frames_count > frame1_count);

    let st = bolt(&repo, &home, &nb, &["status"]);
    assert!(st.status.success());
    assert!(String::from_utf8_lossy(&st.stdout).contains("entries"), "status={}", String::from_utf8_lossy(&st.stdout));

    let doc = bolt(&repo, &home, &nb, &["doctor"]);
    assert!(doc.status.success(), "doctor failed: {}", String::from_utf8_lossy(&doc.stdout));

    let id_out = bolt(&repo, &home, &nb, &["id", &tip_sha]);
    assert!(id_out.status.success());
    let tip_b3 = String::from_utf8_lossy(&id_out.stdout).trim().to_owned();
    let lkp = bolt(&repo, &home, &nb, &["index", "lookup", &tip_b3[..12]]);
    assert!(lkp.status.success(), "index lookup fallback must find commit sitting in wal.nb: {}", String::from_utf8_lossy(&lkp.stderr));
    assert!(String::from_utf8_lossy(&lkp.stdout).contains(&tip_sha));

    // 3. Flip 1 bit in the WAL frame checksum (length intact) -> MUST fail closed (exit 3)!
    let wal_path = nb.join("wal.nb");
    let intact = fs::read(&wal_path).unwrap();
    let mut flipped = intact.clone();
    *flipped.last_mut().unwrap() ^= 0x01;
    fs::write(&wal_path, &flipped).unwrap();
    let flip_scan = bolt(&repo, &home, &nb, &["scan"]);
    assert_eq!(flip_scan.status.code(), Some(3), "bit-flipped WAL frame checksum must fail closed with exit 3");

    // 4. Corrupt/truncate the trailing frame of `wal.nb` -> fails closed (exit 3), and
    //    `doctor --repair` backs up `wal.nb.damaged-1` while keeping all verified frame-1 records!
    let mut truncated = intact.clone();
    truncated.truncate(truncated.len() - 10);
    fs::write(&wal_path, &truncated).unwrap();

    let bad_scan = bolt(&repo, &home, &nb, &["scan"]);
    assert_eq!(bad_scan.status.code(), Some(3), "truncated WAL frame must fail closed with exit 3");

    let rep = bolt(&repo, &home, &nb, &["doctor", "--repair"]);
    assert!(rep.status.success(), "doctor --repair failed on WAL: {}", String::from_utf8_lossy(&rep.stdout));
    assert!(nb.join("wal.nb.damaged-1").is_file(), "damaged WAL backup must be preserved");
    let after_repair = Notebook::load_dir(&nb).unwrap();
    assert_eq!(after_repair.len(), frame1_count, "all exact records from verified frame 1 must be salvaged (not just > 0)");

    // Next scan cleanly re-adds the lost frame-2 records and restores exact full logical state.
    let rescan = bolt(&repo, &home, &nb, &["scan"]);
    assert!(rescan.status.success(), "rescan after WAL repair failed: {}", String::from_utf8_lossy(&rescan.stderr));
    assert_eq!(Notebook::load_dir(&nb).unwrap().len(), both_frames_count);
    assert_eq!(Notebook::count_entries_at(&nb).unwrap(), both_frames_count);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn wal_auto_checkpoints_above_threshold_and_is_crash_idempotent() {
    let root = temp_dir("wal-checkpoint");
    let nb = root.join("notebook");
    fs::create_dir_all(&nb).unwrap();

    // 1. Seed `wal.nb` with 50 records strictly in shards `0x01..=0x10` (stays below 4,096).
    let mut batch1 = Vec::new();
    for i in 0..50u32 {
        let mut oid = [0u8; 20];
        oid[0] = ((i % 16) + 1) as u8;
        oid[1..5].copy_from_slice(&i.to_le_bytes());
        let mut dig = [0u8; 32];
        dig[0..4].copy_from_slice(&i.to_le_bytes());
        batch1.push((ObjKind::Blob, GitOid::Sha1(oid), dig));
    }
    Notebook::merge_and_save_locked(&nb, &batch1, false).unwrap();
    assert!(nb.join("wal.nb").is_file(), "50-record batch must sit in wal.nb");

    // 2. Merge a second batch touching COMPLETELY DIFFERENT shards (`0x20..=0xff`, 4,060 records)
    //    so total crosses WAL_COMPACT_RECORDS (4,096) -> MUST checkpoint BOTH batch1's untouched
    //    WAL shards (`0x01..=0x10`) AND batch2's shards (`0x20..=0xff`) and remove `wal.nb`!
    let mut batch2 = Vec::with_capacity(4060);
    for i in 0..4060u32 {
        let mut oid = [0u8; 20];
        oid[0] = (0x20 + (i % 0xe0)) as u8;
        oid[1..5].copy_from_slice(&(i + 10_000).to_le_bytes());
        let mut dig = [0u8; 32];
        dig[0..4].copy_from_slice(&(i + 10_000).to_le_bytes());
        batch2.push((ObjKind::Blob, GitOid::Sha1(oid), dig));
    }
    let (added, _, _) = Notebook::merge_and_save_locked(&nb, &batch2, false).unwrap();
    assert_eq!(added, 4060);
    assert!(!nb.join("wal.nb").exists(), "checkpoint crossing threshold must remove wal.nb");
    let loaded = Notebook::load_dir(&nb).unwrap();
    assert_eq!(loaded.len(), 4110);
    for &(kind, oid, dig) in batch1.iter().chain(batch2.iter()) {
        assert_eq!(loaded.get(kind, &oid), Some(dig), "missing or mismatched record after cross-shard checkpoint");
    }

    // 3. True mid-compaction crash simulation: append a batch containing a new record `C` to `wal.nb`,
    //    copy `wal.nb` aside, compact `C` into shard `42.nb`, then restore `wal.nb` so BOTH `42.nb`
    //    AND `wal.nb` simultaneously contain `C` (exact crash state between shard write & WAL unlink)!
    let c_oid = GitOid::Sha1([0x42u8; 20]);
    let c_dig = [0x77u8; 32];
    Notebook::merge_and_save_locked(&nb, &[(ObjKind::Blob, c_oid, c_dig)], false).unwrap();
    let wal_backup = fs::read(nb.join("wal.nb")).unwrap();
    let rep1 = Notebook::compact_at(&nb).unwrap();
    assert_eq!(rep1.wal_flushed, 1);
    assert!(!nb.join("wal.nb").exists());
    // Restore `wal.nb` to simulate power loss right before unlink(wal.nb):
    fs::write(nb.join("wal.nb"), &wal_backup).unwrap();
    assert_eq!(Notebook::count_entries_at(&nb).unwrap(), 4111, "overlapping shard + WAL must deduplicate cleanly");
    assert_eq!(Notebook::load_dir(&nb).unwrap().get(ObjKind::Blob, &c_oid), Some(c_dig));
    let rep2 = Notebook::compact_at(&nb).unwrap();
    assert!(!nb.join("wal.nb").exists());
    assert_eq!(rep2.total_entries, 4111);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn doctor_warns_and_repairs_orphaned_bolt_tmp_files_and_never_follows_symlinks() {
    let root = temp_dir("orphans");
    let home = root.join("home");
    let repo = root.join("repo");
    let nb = root.join("notebook");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&nb).unwrap();
    git_ok(&repo, &home, &["init", "-b", "main"]);

    // Plant two orphaned `.bolt.tmp.*` files (using dead/high PID & backdated mtime > 60s).
    let orphan1 = nb.join(".0a.nb.bolt.tmp.4194303.1000.0");
    let orphan2 = nb.join(".git-bolt-doctor-probe.bolt.tmp.4194303.1000.1");
    fs::write(&orphan1, vec![b'x'; 4096]).unwrap();
    fs::write(&orphan2, b"probe").unwrap();
    let old_time = std::time::SystemTime::now() - std::time::Duration::from_secs(300);
    for p in [&orphan1, &orphan2] {
        fs::OpenOptions::new().write(true).open(p).unwrap().set_modified(old_time).unwrap();
    }

    // Plant a non-matching file whose name happens to contain `.bolt.tmp.` -> must NEVER be touched!
    let user_file = nb.join("notes.bolt.tmp.backup");
    fs::write(&user_file, b"user-data").unwrap();
    fs::OpenOptions::new().write(true).open(&user_file).unwrap().set_modified(old_time).unwrap();

    // Plant a symlink trap named like an orphan temp file -> must NEVER be removed or followed!
    #[cfg(unix)]
    let outside = {
        let out = root.join("outside.txt");
        fs::write(&out, b"keep-me").unwrap();
        std::os::unix::fs::symlink(&out, nb.join(".ff.nb.bolt.tmp.4194303.1000.2")).unwrap();
        out
    };

    // 1. Read-only `doctor` warns about the 2 orphaned files (and still passes overall).
    let doc = bolt(&repo, &home, &nb, &["doctor"]);
    let doc_out = String::from_utf8_lossy(&doc.stdout);
    assert!(doc_out.contains("2 orphaned .bolt.tmp.* file(s)"), "doctor should warn on orphans: {doc_out}");

    // 2. `doctor --repair` sweeps both orphaned regular files and leaves unrelated files & symlinks untouched!
    let rep = bolt(&repo, &home, &nb, &["doctor", "--repair"]);
    assert!(rep.status.success(), "doctor --repair failed: {}", String::from_utf8_lossy(&rep.stdout));
    let rep_out = String::from_utf8_lossy(&rep.stdout);
    assert!(rep_out.contains("removed 2 orphaned .bolt.tmp.* file(s)"), "repair output: {rep_out}");
    assert!(!orphan1.exists() && !orphan2.exists());
    assert!(user_file.is_file() && fs::read(&user_file).unwrap() == b"user-data", "unrelated file must never be deleted");

    #[cfg(unix)]
    {
        assert!(outside.is_file() && fs::read(&outside).unwrap() == b"keep-me");
        assert!(fs::symlink_metadata(nb.join(".ff.nb.bolt.tmp.4194303.1000.2")).is_ok(), "symlink must not be unlinked");
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn notebook_compact_folds_legacy_tsv_and_wal_losslessly_and_fails_closed_on_conflict() {
    let root = temp_dir("compact-tsv");
    let home = root.join("home");
    let repo = root.join("repo");
    let nb = root.join("notebook");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&nb).unwrap();

    git_ok(&repo, &home, &["init", "-b", "main"]);
    fs::write(repo.join("hello.txt"), "legacy v4 payload\n").unwrap();
    git_ok(&repo, &home, &["add", "."]);
    git_ok(&repo, &home, &["commit", "-q", "-m", "v4 commit"]);
    // Stamp commit so its legacy H1 digest strictly differs from canonical H3!
    let stamp = bolt(&repo, &home, &nb, &["__hook-post-commit"]);
    assert!(stamp.status.success(), "post-commit stamp failed: {}", String::from_utf8_lossy(&stamp.stderr));
    let commit_sha = git_ok(&repo, &home, &["rev-parse", "HEAD"]);
    let commit_oid = GitOid::from_hex(&commit_sha, ObjectFormat::Sha1).unwrap();

    // Compute genuine legacy H1 commit digest and canonical H3 commit digest for this stamped commit.
    let mut gr = GitRepo::open(Some(&repo)).unwrap();
    let ctx = ContextKeys::new();
    let tree_oid = GitOid::from_hex(&git_ok(&repo, &home, &["rev-parse", "HEAD^{tree}"]), ObjectFormat::Sha1).unwrap();
    let tree_b3 = compute_commit_tree_b31_oid(&mut gr, &ctx, &commit_oid).unwrap();
    let mut dc = DigestCache::memory_only();
    let h1_commit = compute_commit_digest_oid(&mut gr, &ctx, &commit_oid, &mut dc).unwrap();
    let mut sess = VerifySession::new(false);
    let _ = verify_commit_chain_in_session_oid(&mut gr, &ctx, &commit_oid, None, true, &mut sess).unwrap();
    let h3_commit = *sess.links(&commit_oid).unwrap().digest.unwrap().as_bytes();
    assert_ne!(h1_commit, h3_commit, "stamped commit must have H1 != H3");

    // Seed a legacy v4 `<xx>.tsv` shard holding that commit's H1 digest + a padded comment to prove bytes reclaimed!
    let tsv_path = nb.join(format!("{:02x}.tsv", commit_oid.as_bytes()[0]));
    fs::write(
        &tsv_path,
        format!(
            "# git-bolt-notebook-v1\n# legacy padding {}\ncommit\t{}\t{}\ntree\t{}\t{}\n",
            "x".repeat(512),
            commit_oid.to_hex(),
            to_hex(&h1_commit),
            tree_oid.to_hex(),
            to_hex(tree_b3.as_bytes()),
        ),
    )
    .unwrap();

    // Also plant an orphaned temp file and a leftover legacy `.<xx>.tsv.lock` file (#216) so compact cleans both!
    let orphan = nb.join(".aa.nb.bolt.tmp.4194303.1000.0");
    fs::write(&orphan, b"stale temp").unwrap();
    let stale_lock = nb.join(".aa.tsv.lock");
    fs::write(&stale_lock, b"").unwrap();
    // Rule 2 B1: a NON-EMPTY file named like a legacy lock MUST NEVER be silently deleted!
    let nonempty_byte = if commit_oid.as_bytes()[0] == 0xab { 0xac } else { 0xab };
    let nonempty_lock = nb.join(format!(".{nonempty_byte:02x}.tsv.lock"));
    fs::write(&nonempty_lock, b"user-data").unwrap();
    // Plant a lock for `tsv_path`'s stem to prove compact deletes the lock right after migrating its `.tsv`!
    let migrated_lock = nb.join(format!(".{:02x}.tsv.lock", commit_oid.as_bytes()[0]));
    fs::write(&migrated_lock, b"").unwrap();

    // Doctor mentions the legacy .tsv shard, leftover legacy lock, and Notebook entry/WAL stats before compaction.
    let doc = bolt(&repo, &home, &nb, &["doctor"]);
    let doc_s = String::from_utf8_lossy(&doc.stdout);
    assert!(doc_s.contains("git bolt notebook compact"), "doctor={doc_s}");
    assert!(doc_s.contains("entries (WAL:"), "doctor must display Notebook entry count and WAL depth: {doc_s}");
    assert!(doc_s.contains("leftover legacy .<xx>.tsv.lock"), "doctor must report leftover legacy .tsv.lock files: {doc_s}");

    // Run `git bolt notebook compact --json`!
    let cmp = bolt(&repo, &home, &nb, &["notebook", "compact", "--json"]);
    assert!(cmp.status.success(), "compact failed: {}", String::from_utf8_lossy(&cmp.stderr));
    let cmp_json = String::from_utf8_lossy(&cmp.stdout);
    assert!(cmp_json.contains(r#""tsv_migrated":1"#), "{cmp_json}");
    assert!(cmp_json.contains(r#""orphans_removed":1"#), "{cmp_json}");
    assert!(cmp_json.contains(r#""legacy_locks_removed":"#) && !cmp_json.contains(r#""legacy_locks_removed":0"#), "{cmp_json}");
    assert!(!tsv_path.exists(), "migrated .tsv shard must be removed after durable .nb write");
    assert!(!orphan.exists(), "orphan temp file must be swept during compact");
    assert!(!stale_lock.exists() && !migrated_lock.exists(), "leftover zero-byte .<xx>.tsv.lock files must be swept during compact");
    assert!(nonempty_lock.is_file() && fs::read(&nonempty_lock).unwrap() == b"user-data", "non-empty .<xx>.tsv.lock file must never be deleted");
    fs::remove_file(&nonempty_lock).unwrap();
    // Verify B3: both commit AND tree were routed strictly to their TRUE OID-prefix `.nb` shards!
    assert!(
        Notebook::load(&nb.join(format!("{:02x}.nb", tree_oid.as_bytes()[0]))).unwrap().get(ObjKind::Tree, &tree_oid).is_some(),
        "compact must route every migrated TSV row to its true OID-prefix .nb shard"
    );

    // Critically: the un-upgraded legacy H1 commit was preserved with kind byte 4 inside `.nb`,
    // so scanning `repo` now verifies against H1 and promotes cleanly to H3 with ZERO false exit-2!
    let sc = scan_repo_to_path(&mut gr, &nb, false, false).expect("scan after compact must auto-promote legacy H1 commit cleanly");
    assert!(sc.matched >= 1);
    assert_eq!(Notebook::load_dir(&nb).unwrap().get(ObjKind::Commit, &commit_oid), Some(h3_commit));

    // Fail-closed conflict check: a conflicting legacy `.tsv` row must abort compact (exit 2)
    // WITHOUT deleting the `.tsv` shard!
    let bad_oid = GitOid::Sha1([0x12u8; 20]);
    let mut existing = Notebook::default();
    existing.check_and_record(ObjKind::Blob, bad_oid, [0x11u8; 32]).unwrap();
    existing.save(&nb.join("12.nb")).unwrap();
    let bad_tsv = nb.join("12.tsv");
    fs::write(&bad_tsv, format!("# git-bolt-notebook-v1\nblob\t{}\t{}\n", bad_oid.to_hex(), to_hex(&[0x22u8; 32]))).unwrap();

    let bad_cmp = bolt(&repo, &home, &nb, &["notebook", "compact"]);
    assert_eq!(bad_cmp.status.code(), Some(2), "conflicting .tsv vs .nb must exit 2: {}", String::from_utf8_lossy(&bad_cmp.stderr));
    assert!(bad_tsv.is_file(), "failed compact must never delete conflicting .tsv shard");

    // Clean up conflict shard before checking doctor repair on WAL conflicts too.
    fs::remove_file(&bad_tsv).unwrap();

    // Audit remediation (Claude F-08 / Astra P01-C01): `git bolt status` entry count
    // MUST match `Notebook::count_entries_at` exactly even when `wal.nb` overlaps `.nb` shards!
    let overlap_oid = GitOid::Sha1([0x12u8; 20]);
    let dup_wal_dir = root.join("dup-wal-src");
    Notebook::merge_and_save_locked(&dup_wal_dir, &[(ObjKind::Blob, overlap_oid, [0x11u8; 32])], false).unwrap();
    fs::copy(dup_wal_dir.join("wal.nb"), nb.join("wal.nb")).unwrap();
    let en = bolt(&repo, &home, &nb, &["enable", "--global"]);
    assert!(en.status.success(), "enable failed: {}", String::from_utf8_lossy(&en.stderr));
    let status_out_cmd = bolt(&repo, &home, &nb, &["status"]);
    assert!(status_out_cmd.status.success(), "status failed: {}", String::from_utf8_lossy(&status_out_cmd.stderr));
    let exact_entries = Notebook::count_entries_at(&nb).unwrap();
    let status_text = String::from_utf8_lossy(&status_out_cmd.stdout);
    assert!(
        status_text.contains(&format!("({exact_entries} entries, WAL 1/4096)")),
        "status entry count must match exact count_entries_at ({exact_entries}) with WAL depth without double-counting WAL overlap, got: {status_text}"
    );

    // Audit remediation (Claude F-03): cross-file conflict between valid `wal.nb` and valid `.nb`
    // must be refused under `doctor --repair` (NOT "nothing to repair") and cleanly set aside in
    // `evidence/` under `doctor --repair --set-aside-conflicts`!
    let conflict_oid = GitOid::Sha1([0x77u8; 20]);
    let mut shard77 = Notebook::default();
    shard77.check_and_record(ObjKind::Blob, conflict_oid, [0x11u8; 32]).unwrap();
    shard77.save(&nb.join("77.nb")).unwrap();
    // Append a conflicting entry for `conflict_oid` directly via a fresh WAL on a separate dir
    // and copy `wal.nb` over so BOTH `77.nb` and `wal.nb` are individually valid!
    let tmp_wal_dir = root.join("tmp-wal-src");
    Notebook::merge_and_save_locked(&tmp_wal_dir, &[(ObjKind::Blob, conflict_oid, [0x22u8; 32])], false).unwrap();
    fs::copy(tmp_wal_dir.join("wal.nb"), nb.join("wal.nb")).unwrap();

    let strict_rep = bolt(&repo, &home, &nb, &["doctor", "--repair"]);
    let strict_out = String::from_utf8_lossy(&strict_rep.stdout);
    assert!(
        !strict_rep.status.success() && strict_out.contains("wal.nb vs") && strict_out.contains("--set-aside-conflicts"),
        "strict doctor --repair must refuse cross-file WAL-vs-shard conflict with --set-aside-conflicts hint, got {:?}: stdout={strict_out} stderr={}",
        strict_rep.status.code(),
        String::from_utf8_lossy(&strict_rep.stderr)
    );
    let set_aside_rep = bolt(&repo, &home, &nb, &["doctor", "--repair", "--set-aside-conflicts"]);
    assert!(
        set_aside_rep.status.success(),
        "doctor --repair --set-aside-conflicts failed: stdout={} stderr={}",
        String::from_utf8_lossy(&set_aside_rep.stdout),
        String::from_utf8_lossy(&set_aside_rep.stderr)
    );
    let doc_after_set_aside = bolt(&repo, &home, &nb, &["doctor"]);
    assert!(
        doc_after_set_aside.status.success(),
        "doctor must succeed after setting aside cross-file WAL-vs-shard conflict: {}",
        String::from_utf8_lossy(&doc_after_set_aside.stdout)
    );
    assert!(nb.join("evidence").is_dir(), "conflict evidence directory must be created");

    // Audit remediation (Rule 2 B2): cross-file conflict across ALL three sources (misplaced
    // legacy `.tsv`, `.nb` shard, AND `wal.nb`) must set aside EVERY active occurrence so the
    // conflicting OID does NOT reappear from `.tsv` after `--set-aside-conflicts`!
    let tsv_conflict_oid = GitOid::Sha1([0x78u8; 20]);
    let mut shard78 = Notebook::default();
    shard78.check_and_record(ObjKind::Blob, tsv_conflict_oid, [0x33u8; 32]).unwrap();
    shard78.save(&nb.join("78.nb")).unwrap();
    // Put identical record in a MISPLACED legacy `.tsv` (`00.tsv`) AND conflicting record in `wal.nb`!
    fs::write(nb.join("00.tsv"), format!("# git-bolt-notebook-v1\nblob\t{}\t{}\n", tsv_conflict_oid.to_hex(), to_hex(&[0x33u8; 32]))).unwrap();
    let tmp_wal_dir2 = root.join("tmp-wal-src2");
    Notebook::merge_and_save_locked(&tmp_wal_dir2, &[(ObjKind::Blob, tsv_conflict_oid, [0x44u8; 32])], false).unwrap();
    fs::copy(tmp_wal_dir2.join("wal.nb"), nb.join("wal.nb")).unwrap();
    let rep_all3 = bolt(&repo, &home, &nb, &["doctor", "--repair", "--set-aside-conflicts"]);
    assert!(
        rep_all3.status.success(),
        "3-way cross-file set-aside repair failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rep_all3.stdout),
        String::from_utf8_lossy(&rep_all3.stderr)
    );
    assert!(Notebook::load_dir(&nb).unwrap().get(ObjKind::Blob, &tsv_conflict_oid).is_none(), "set-aside OID must NOT reappear from misplaced legacy .tsv!");
    fs::remove_file(nb.join("00.tsv")).unwrap();

    // Audit remediation (Claude P02-04 / Gemini F4 / Rule 2 B3):
    // - aligned future-version frame (`GBWF\x02`) MUST be refused — EVEN right after a
    //   checksum-damaged structurally valid v1 frame!
    // - incidental `GBWF\x99` inside an unframed corrupted tail MUST still salvage cleanly!
    let mut wal_bytes = fs::read(nb.join("wal.nb")).unwrap_or_default();
    if wal_bytes.is_empty() {
        let seed_dir = root.join("seed-wal");
        Notebook::merge_and_save_locked(&seed_dir, &[(ObjKind::Blob, GitOid::Sha1([0x88u8; 20]), [0x88u8; 32])], false).unwrap();
        wal_bytes = fs::read(seed_dir.join("wal.nb")).unwrap();
    }
    // Frame 1 valid + Frame 2 checksum-damaged v1 + Frame 3 aligned future version 2!
    let mut damaged_frame2 = wal_bytes.clone();
    let last = damaged_frame2.len() - 1;
    damaged_frame2[last] ^= 0x01; // flip checksum bit on frame 2
    let mut damaged_then_future = wal_bytes.clone();
    damaged_then_future.extend_from_slice(&damaged_frame2);
    damaged_then_future.extend_from_slice(b"GBWF\x03\x00\x00\x00");
    fs::write(nb.join("wal.nb"), &damaged_then_future).unwrap();
    let ref_future = bolt(&repo, &home, &nb, &["doctor", "--repair"]);
    assert!(!ref_future.status.success(), "aligned future WAL version 3 after damaged v2 frame must be refused");
    assert!(
        String::from_utf8_lossy(&ref_future.stderr).contains("unsupported WAL version 3")
            || String::from_utf8_lossy(&ref_future.stdout).contains("unsupported WAL version 3"),
        "expected unsupported WAL version 3 refusal"
    );
    assert_eq!(fs::read(nb.join("wal.nb")).unwrap(), damaged_then_future, "refused WAL must remain byte-for-byte unchanged");

    let mut junk_tail_wal = wal_bytes;
    junk_tail_wal.extend_from_slice(b"\xff\xffGBWF\x99\x00\x00\x00truncated");
    fs::write(nb.join("wal.nb"), &junk_tail_wal).unwrap();
    let rep_junk = bolt(&repo, &home, &nb, &["doctor", "--repair"]);
    assert!(
        rep_junk.status.success(),
        "incidental GBWF bytes in corrupted tail must still salvage cleanly: stdout={} stderr={}",
        String::from_utf8_lossy(&rep_junk.stdout),
        String::from_utf8_lossy(&rep_junk.stderr)
    );

    // Audit remediation (Astra P01-C03): `--notebook --json` and duplicate `--notebook` must fail
    // with policy exit code 1 and never treat `--json` as a path.
    let bad_cli1 = bolt(&repo, &home, &nb, &["notebook", "compact", "--notebook", "--json"]);
    assert_eq!(bad_cli1.status.code(), Some(1), "expected exit 1 for `--notebook --json`");
    assert!(!repo.join("--json").exists(), "must never create a directory named `--json`");
    let bad_cli2 = bolt(&repo, &home, &nb, &["notebook", "compact", "--notebook", nb.to_str().unwrap(), "--notebook", nb.to_str().unwrap()]);
    assert_eq!(bad_cli2.status.code(), Some(1), "expected exit 1 for duplicate `--notebook`");

    // Audit remediation (Astra P03-02): when `bolt.notebook = false`, `doctor` still reports
    // pre-existing orphaned `.bolt.tmp.*` files in read-only mode without creating files.
    let orphan2 = nb.join(".bb.nb.bolt.tmp.4194303.1000.0");
    fs::write(&orphan2, b"orphan while disabled").unwrap();
    let old_time = std::time::SystemTime::now().checked_sub(std::time::Duration::from_secs(120)).unwrap();
    fs::OpenOptions::new().write(true).open(&orphan2).unwrap().set_modified(old_time).unwrap();
    git_ok(&repo, &home, &["config", "--local", "bolt.notebook", "false"]);
    let doc_dis = bolt(&repo, &home, &nb, &["doctor"]);
    let doc_dis_out = String::from_utf8_lossy(&doc_dis.stdout);
    assert!(
        doc_dis_out.contains("orphaned .bolt.tmp.* file(s)"),
        "doctor must still report existing orphans when notebook recording is disabled: {doc_dis_out}"
    );
    let _ = RepairMode::Strict;
    let _ = fs::remove_dir_all(&root);
}
