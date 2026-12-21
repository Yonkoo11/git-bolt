use git_bolt::evidence::{EvidenceIndex, evidence_dir_for_notebook, save_watch_note};
use git_bolt::git::{GitOid, ObjKind, ObjectFormat};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn bolt_bin() -> &'static str {
    env!("CARGO_BIN_EXE_git-bolt")
}

fn fresh_dir(label: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("git-bolt-ev-test-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Evidence Test")
        .env("GIT_AUTHOR_EMAIL", "ev@example.com")
        .env("GIT_COMMITTER_NAME", "Evidence Test")
        .env("GIT_COMMITTER_EMAIL", "ev@example.com")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn bolt(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(bolt_bin())
        .current_dir(dir)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .unwrap()
}

fn make_commit_repo(root: &Path, name: &str, home: &Path, payload: &[u8]) -> (PathBuf, GitOid, GitOid) {
    let repo = root.join(name);
    fs::create_dir_all(&repo).unwrap();
    git_ok(&repo, home, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("data.txt"), payload).unwrap();
    git_ok(&repo, home, &["add", "data.txt"]);
    git_ok(&repo, home, &["commit", "-q", "-m", "init"]);
    let commit = GitOid::from_hex(git_ok(&repo, home, &["rev-parse", "HEAD"]).trim(), ObjectFormat::Sha1).unwrap();
    let blob = GitOid::from_hex(git_ok(&repo, home, &["rev-parse", "HEAD:data.txt"]).trim(), ObjectFormat::Sha1).unwrap();
    (repo, commit, blob)
}

fn poison_notebook_entry(nb_file: &Path, target_oid: &GitOid) {
    let mut bytes = fs::read(nb_file).unwrap();
    let needle = target_oid.as_bytes();
    let pos = bytes.windows(needle.len()).position(|w| w == needle).unwrap_or_else(|| panic!("oid {} not found in {}", target_oid.to_hex(), nb_file.display()));
    // Binary GBNB v3 row layout: oid (20|32 B) + kind (1 B) + blake3 (32 B), plus 32-byte trailer checksum.
    bytes[pos + needle.len() + 1] ^= 0xff;
    let payload_end = bytes.len() - 32;
    let tag = git_bolt::canonical::hash_with_context_key("git-bolt notebook gbnb v3", &bytes[..payload_end]);
    bytes[payload_end..].copy_from_slice(&tag);
    fs::write(nb_file, &bytes).unwrap();
}

#[test]
fn notebook_disagreement_saves_evidence_in_scan_and_hook_before_advising_prune() {
    let root = fresh_dir("nb-save");
    let home = root.join("home");
    fs::create_dir_all(&home).unwrap();
    let payload = b"exact raw blob bytes to preserve\n";
    let (repo, _commit, blob) = make_commit_repo(&root, "repo", &home, payload);

    // 1. Single-file Notebook (`book.tsv` -> `book.tsv.evidence/`) via `git bolt scan`.
    let book = root.join("book.tsv");
    let out = bolt(&repo, &home, &["scan", "--notebook", book.to_str().unwrap()]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    poison_notebook_entry(&book, &blob);

    let bad = bolt(&repo, &home, &["scan", "--notebook", book.to_str().unwrap()]);
    assert_eq!(bad.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.starts_with("git-bolt: error: YOUR NOTEBOOK AND THESE BYTES DISAGREE\n"), "{stderr}");
    let saved_pos = stderr.find("saved evidence: blob ").expect("missing saved evidence line");
    let clear_pos = stderr.find("before clearing unreachable objects").expect("missing clear note after save");
    assert!(saved_pos < clear_pos, "save notice must precede clear note:\n{stderr}");

    let ev_dir = evidence_dir_for_notebook(&book);
    let idx = EvidenceIndex::load(&ev_dir).unwrap();
    let saved = idx.objects_for(&blob);
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].kind, ObjKind::Blob);
    assert_eq!(fs::read(&saved[0].path).unwrap(), payload);

    // 2. Sharded Notebook via the `reference-transaction` hook during `git fetch`.
    let clone = root.join("clone");
    git_ok(&root, &home, &["clone", "-q", repo.to_str().unwrap(), clone.to_str().unwrap()]);
    let en = bolt(&clone, &home, &["enable", "--local"]);
    assert!(en.status.success(), "{}", String::from_utf8_lossy(&en.stderr));

    // Seed the default sharded notebook with the poisoned blob entry, then push a new commit upstream and fetch.
    let default_nb = home.join(".local/share/git-bolt/notebook/b31");
    let seed = bolt(&repo, &home, &["scan"]);
    assert!(seed.status.success(), "{}", String::from_utf8_lossy(&seed.stderr));
    git_bolt::notebook::Notebook::compact_at(&default_nb).unwrap();
    let shard = default_nb.join(format!("{:02x}.nb", blob.as_bytes()[0]));
    poison_notebook_entry(&shard, &blob);

    fs::write(repo.join("more.txt"), b"second commit\n").unwrap();
    git_ok(&repo, &home, &["add", "more.txt"]);
    git_ok(&repo, &home, &["commit", "-q", "-m", "second"]);

    let fetch = Command::new("git")
        .current_dir(&clone)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["fetch", "origin"])
        .output()
        .unwrap();
    assert!(!fetch.status.success(), "hook must reject poisoned blob on fetch");
    let fetch_err = String::from_utf8_lossy(&fetch.stderr);
    assert!(fetch_err.contains("YOUR NOTEBOOK AND THESE BYTES DISAGREE"), "{fetch_err}");
    assert!(fetch_err.contains("saved evidence: "), "{fetch_err}");
    assert!(fetch_err.contains("before clearing unreachable objects"), "{fetch_err}");

    let hook_idx = EvidenceIndex::load(&default_nb.join("evidence")).unwrap();
    let hook_saved = hook_idx.objects_for(&blob);
    assert_eq!(hook_saved.len(), 1);
    assert_eq!(fs::read(&hook_saved[0].path).unwrap(), payload);

    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn unsaved_evidence_reports_not_saved_and_never_advises_pruning() {
    use std::os::unix::fs::PermissionsExt;
    let root = fresh_dir("unsaved");
    let home = root.join("home");
    fs::create_dir_all(&home).unwrap();
    let (repo, _commit, blob) = make_commit_repo(&root, "repo", &home, b"cannot save into readonly dir\n");

    let nb = root.join("nb");
    let out = bolt(&repo, &home, &["scan", "--notebook", nb.to_str().unwrap()]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    git_bolt::notebook::Notebook::compact_at(&nb).unwrap();
    let shard = nb.join(format!("{:02x}.nb", blob.as_bytes()[0]));
    poison_notebook_entry(&shard, &blob);

    // Make `<nb>/evidence` read-only so saving fails cleanly.
    let ev_dir = nb.join("evidence");
    fs::create_dir_all(&ev_dir).unwrap();
    fs::set_permissions(&ev_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let bad = bolt(&repo, &home, &["scan", "--notebook", nb.to_str().unwrap()]);
    let _ = fs::set_permissions(&ev_dir, fs::Permissions::from_mode(0o755));

    assert_eq!(bad.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.starts_with("git-bolt: error: YOUR NOTEBOOK AND THESE BYTES DISAGREE\n"), "{stderr}");
    assert!(stderr.contains("evidence NOT saved for "), "{stderr}");
    assert!(stderr.contains("Do NOT prune"), "{stderr}");
    assert!(!stderr.contains("before clearing unreachable objects"), "must not advise clearing when save failed:\n{stderr}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn stated_digest_disagreements_save_evidence_for_check_tag_and_pins() {
    let root = fresh_dir("stated");
    let home = root.join("home");
    fs::create_dir_all(&home).unwrap();
    let (repo, commit, _blob) = make_commit_repo(&root, "repo", &home, b"stated digest payload\n");
    let tree = GitOid::from_hex(git_ok(&repo, &home, &["rev-parse", "HEAD^{tree}"]).trim(), ObjectFormat::Sha1).unwrap();
    let ev_dir = home.join(".local/share/git-bolt/notebook/b31/evidence");

    // 1. `git bolt check --expect <wrong>` saves both the commit and its root tree.
    let wrong_b3 = format!("{}1", "0".repeat(51));
    let wrong_hex = "0".repeat(64);
    let chk = bolt(&repo, &home, &["check", "HEAD", "--expect", &wrong_b3]);
    assert_eq!(chk.status.code(), Some(2));
    let chk_err = String::from_utf8_lossy(&chk.stderr);
    assert!(chk_err.starts_with("git-bolt: error: A STATED DIGEST AND THESE BYTES DISAGREE\n"), "{chk_err}");
    assert!(chk_err.contains("saved evidence: commit ") && chk_err.contains("saved evidence: tree "), "{chk_err}");
    let idx = EvidenceIndex::load(&ev_dir).unwrap();
    assert_eq!(idx.objects_for(&commit).len(), 1);
    assert_eq!(idx.objects_for(&tree).len(), 1);

    // 2. `git bolt verify tag <bad-tag> --allow-unsigned` saves the commit and its root tree.
    let home2 = root.join("home2");
    fs::create_dir_all(&home2).unwrap();
    git_ok(&repo, &home2, &["tag", "-a", "v1.0-bad", "-m", &format!("v1.0\n\nBolt-Commit: b3:{wrong_b3}")]);
    let vt = bolt(&repo, &home2, &["verify", "tag", "v1.0-bad", "--allow-unsigned"]);
    assert_eq!(vt.status.code(), Some(2));
    let vt_err = String::from_utf8_lossy(&vt.stderr);
    assert!(vt_err.starts_with("git-bolt: error: A STATED DIGEST AND THESE BYTES DISAGREE\n"), "{vt_err}");
    assert!(vt_err.contains("saved evidence: commit ") && vt_err.contains("saved evidence: tree "), "{vt_err}");
    let idx2 = EvidenceIndex::load(&home2.join(".local/share/git-bolt/notebook/b31/evidence")).unwrap();
    assert_eq!(idx2.objects_for(&commit).len(), 1);
    assert_eq!(idx2.objects_for(&tree).len(), 1);
    let _ = wrong_hex;

    // 3. `git bolt verify pins` (tree scope) saves BOTH the fetched commit and root tree before temp repo disappears.
    let home3 = root.join("home3");
    fs::create_dir_all(&home3).unwrap();
    let consumer = root.join("consumer");
    fs::create_dir_all(consumer.join(".github/workflows")).unwrap();
    fs::create_dir_all(consumer.join(".bolt")).unwrap();
    git_ok(&consumer, &home3, &["init", "-q", "-b", "main"]);
    fs::write(consumer.join(".github/workflows/ci.yml"), format!("jobs:\n  build:\n    steps:\n      - uses: acme/act@{}\n", commit.to_hex())).unwrap();
    fs::write(consumer.join(".bolt/pins.lock"), format!("# git-bolt-pins-v4\nacme/act\t{}\ttree\tb3:{wrong_b3}\n", commit.to_hex())).unwrap();
    let vp = bolt(&consumer, &home3, &["verify", "pins", "--map", &format!("acme/act={}", repo.display())]);
    assert_eq!(vp.status.code(), Some(2));
    let vp_err = String::from_utf8_lossy(&vp.stderr);
    assert!(vp_err.starts_with("git-bolt: error: A STATED DIGEST AND THESE BYTES DISAGREE\n"), "{vp_err}");
    assert!(vp_err.contains("saved evidence: commit ") && vp_err.contains("saved evidence: tree "), "{vp_err}");
    let idx3 = EvidenceIndex::load(&home3.join(".local/share/git-bolt/notebook/b31/evidence")).unwrap();
    assert_eq!(idx3.objects_for(&commit).len(), 1);
    assert_eq!(idx3.objects_for(&commit)[0].kind, ObjKind::Commit);
    assert_eq!(idx3.objects_for(&tree).len(), 1);
    assert_eq!(idx3.objects_for(&tree)[0].kind, ObjKind::Tree);

    // 4. `git bolt verify --read-only` on the same pin mismatch does NOT write to evidence/ yet reports read-only mode cleanly.
    let home4 = root.join("home4");
    fs::create_dir_all(&home4).unwrap();
    let nb4 = root.join("nb4");
    let v_ro = bolt(&consumer, &home4, &["verify", "--read-only", "--notebook", nb4.to_str().unwrap(), "--map", &format!("acme/act={}", repo.display())]);
    assert_eq!(v_ro.status.code(), Some(2));
    let vro_err = String::from_utf8_lossy(&v_ro.stderr);
    assert!(vro_err.contains("evidence NOT saved for ") && vro_err.contains("read-only mode"), "{vro_err}");
    assert!(!nb4.join("evidence").exists(), "--read-only verify must not create evidence/");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn watched_id_saves_on_first_read_stays_quiet_on_repeat_and_warns_on_readonly_mount() {
    let root = fresh_dir("watch");
    let home = root.join("home");
    fs::create_dir_all(&home).unwrap();
    let (repo, commit, _blob) = make_commit_repo(&root, "repo", &home, b"watched payload\n");
    let nb = root.join("nb");
    let ev_dir = nb.join("evidence");

    // Pre-seed a watch-only entry (the seam #184 --set-aside-conflicts uses).
    save_watch_note(&ev_dir, commit, "set aside conflict\n").unwrap();

    // First scan captures raw bytes and prints one notice.
    let s1 = bolt(&repo, &home, &["scan", "--notebook", nb.to_str().unwrap()]);
    assert!(s1.status.success(), "{}", String::from_utf8_lossy(&s1.stderr));
    let err1 = String::from_utf8_lossy(&s1.stderr);
    assert!(err1.contains(&format!("saved watched object commit {}", commit.to_hex())), "{err1}");
    assert_eq!(EvidenceIndex::load(&ev_dir).unwrap().objects_for(&commit).len(), 1);

    // Repeat scan of the exact same bytes stays quiet.
    let s2 = bolt(&repo, &home, &["scan", "--notebook", nb.to_str().unwrap()]);
    assert!(s2.status.success(), "{}", String::from_utf8_lossy(&s2.stderr));
    assert!(String::from_utf8_lossy(&s2.stderr).trim().is_empty(), "repeat scan should be quiet: {}", String::from_utf8_lossy(&s2.stderr));

    // Read-only mount edge case (#184 review): `--read-only` warns on stderr without failing the audit.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        save_watch_note(&ev_dir, _blob, "second watched id\n").unwrap();
        fs::set_permissions(&ev_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let ro = bolt(&repo, &home, &["scan", "--read-only", "--notebook", nb.to_str().unwrap()]);
        let _ = fs::set_permissions(&ev_dir, fs::Permissions::from_mode(0o755));
        assert!(ro.status.success(), "--read-only must not fail on read-only evidence dir: {}", String::from_utf8_lossy(&ro.stderr));
        assert!(String::from_utf8_lossy(&ro.stderr).contains("warning: could not save watched object"), "{}", String::from_utf8_lossy(&ro.stderr));
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn evidence_list_and_find_search_named_repos_idempotently() {
    let root = fresh_dir("find");
    let home = root.join("home");
    fs::create_dir_all(&home).unwrap();
    let (repo1, _c1, _b1) = make_commit_repo(&root, "repo1", &home, b"repo one content\n");
    let (repo2, _c2, blob2) = make_commit_repo(&root, "repo2", &home, b"repo two target bytes\n");
    let nb = root.join("nb");
    let ev_dir = nb.join("evidence");

    // Empty evidence dir: both list and find succeed cleanly.
    let empty_list = bolt(&root, &home, &["evidence", "list", "--notebook", nb.to_str().unwrap()]);
    assert!(empty_list.status.success());
    assert!(String::from_utf8_lossy(&empty_list.stdout).contains("(empty"));
    let empty_find = bolt(&root, &home, &["evidence", "find", "--notebook", nb.to_str().unwrap(), repo1.to_str().unwrap()]);
    assert!(empty_find.status.success());
    assert!(String::from_utf8_lossy(&empty_find.stdout).contains("no saved evidence"));

    // Watch blob2 (which exists only in repo2), then search repo1 + repo2.
    save_watch_note(&ev_dir, blob2, "search target\n").unwrap();
    let list_before = bolt(&root, &home, &["evidence", "--notebook", nb.to_str().unwrap()]);
    assert!(list_before.status.success());
    assert!(String::from_utf8_lossy(&list_before.stdout).contains("[watched, no raw bytes saved yet]"));

    let find1 = bolt(&root, &home, &["evidence", "find", "--notebook", nb.to_str().unwrap(), repo1.to_str().unwrap(), repo2.to_str().unwrap()]);
    assert!(find1.status.success(), "{}", String::from_utf8_lossy(&find1.stderr));
    let out1 = String::from_utf8_lossy(&find1.stdout);
    assert!(out1.contains("checked 1 watched ID(s) across 2 repo(s) (1 newly saved"), "{out1}");
    let idx = EvidenceIndex::load(&ev_dir).unwrap();
    assert_eq!(idx.objects_for(&blob2).len(), 1);
    assert_eq!(fs::read(&idx.objects_for(&blob2)[0].path).unwrap(), b"repo two target bytes\n");

    // Second search is idempotent: 0 newly saved.
    let find2 = bolt(&root, &home, &["evidence", "find", "--notebook", nb.to_str().unwrap(), repo2.to_str().unwrap()]);
    assert!(find2.status.success());
    assert!(String::from_utf8_lossy(&find2.stdout).contains("(0 newly saved"), "{}", String::from_utf8_lossy(&find2.stdout));

    let list_after = bolt(&root, &home, &["evidence", "list", "--notebook", nb.to_str().unwrap()]);
    assert!(list_after.status.success());
    assert!(String::from_utf8_lossy(&list_after.stdout).contains(&blob2.to_hex()));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn read_only_never_writes_evidence_even_on_writable_notebook_dir() {
    let root = fresh_dir("ro-writable");
    let home = root.join("home");
    fs::create_dir_all(&home).unwrap();
    let (repo, commit, blob) = make_commit_repo(&root, "repo", &home, b"readonly check payload\n");

    // 1. Notebook disagreement with `--read-only` on a WRITABLE Notebook dir: must not create evidence/.
    let nb = root.join("nb");
    assert!(bolt(&repo, &home, &["scan", "--notebook", nb.to_str().unwrap()]).status.success());
    git_bolt::notebook::Notebook::compact_at(&nb).unwrap();
    let shard = nb.join(format!("{:02x}.nb", blob.as_bytes()[0]));
    poison_notebook_entry(&shard, &blob);

    let ro_bad = bolt(&repo, &home, &["scan", "--read-only", "--notebook", nb.to_str().unwrap()]);
    assert_eq!(ro_bad.status.code(), Some(2));
    let err = String::from_utf8_lossy(&ro_bad.stderr);
    assert!(err.starts_with("git-bolt: error: YOUR NOTEBOOK AND THESE BYTES DISAGREE\n"), "{err}");
    assert!(err.contains("evidence NOT saved for ") && err.contains("read-only mode"), "{err}");
    assert!(err.contains("Do NOT prune"), "{err}");
    assert!(!err.contains("before clearing unreachable objects"), "{err}");
    assert!(!nb.join("evidence").exists(), "--read-only must not create evidence/ on writable Notebook dir");

    // 2. Watched ID with `--read-only` on a WRITABLE evidence/ dir: must warn and write ZERO object files.
    let nb2 = root.join("nb2");
    assert!(bolt(&repo, &home, &["scan", "--notebook", nb2.to_str().unwrap()]).status.success());
    let ev2 = nb2.join("evidence");
    save_watch_note(&ev2, commit, "watched while read-only\n").unwrap();

    let ro_watch = bolt(&repo, &home, &["scan", "--read-only", "--notebook", nb2.to_str().unwrap()]);
    assert!(ro_watch.status.success(), "{}", String::from_utf8_lossy(&ro_watch.stderr));
    assert!(String::from_utf8_lossy(&ro_watch.stderr).contains("(read-only mode)"), "{}", String::from_utf8_lossy(&ro_watch.stderr));
    assert!(EvidenceIndex::load(&ev2).unwrap().objects_for(&commit).is_empty(), "--read-only must not write watched object files");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fsck_captures_stated_digest_evidence_and_verify_cli_help_and_flags() {
    let root = fresh_dir("fsck-evidence-and-verify-cli");
    let home = root.join("home");
    let repo = root.join("repo");
    let nb = root.join("notebook");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    git_ok(&repo, &home, &["init", "-b", "main"]);
    fs::write(repo.join("f.txt"), "honest\n").unwrap();
    git_ok(&repo, &home, &["add", "f.txt"]);
    git_ok(&repo, &home, &["commit", "-m", "init"]);

    // 1. `verify pins --help` and `verify tag --help` exit 0 with subcommand help;
    //    `verify --read-only HEAD` fails closed instead of silently dropping `HEAD`.
    let pins_help = bolt(&repo, &home, &["verify", "pins", "--help"]);
    assert!(pins_help.status.success(), "stderr: {}", String::from_utf8_lossy(&pins_help.stderr));
    assert!(String::from_utf8_lossy(&pins_help.stdout).contains("verify pins"));

    let tag_help = bolt(&repo, &home, &["verify", "tag", "--help"]);
    assert!(tag_help.status.success(), "stderr: {}", String::from_utf8_lossy(&tag_help.stderr));
    assert!(String::from_utf8_lossy(&tag_help.stdout).contains("verify tag"));

    let bad_mix = bolt(&repo, &home, &["verify", "--read-only", "HEAD"]);
    assert_eq!(bad_mix.status.code(), Some(1), "mixed flag + rev must fail closed: {}", String::from_utf8_lossy(&bad_mix.stderr));

    // `--notebook --read-only` must fail closed and never create a file named `--read-only`.
    let bad_nb = bolt(&repo, &home, &["scan", "--notebook", "--read-only"]);
    assert_eq!(bad_nb.status.code(), Some(1), "option-like --notebook value must fail closed: {}", String::from_utf8_lossy(&bad_nb.stderr));
    assert!(!repo.join("--read-only").exists(), "--notebook --read-only must never write a file named --read-only");

    // 2. `fsck` on a repo with a forged carrying commit captures evidence in `<notebook>/evidence/`.
    let mut grepo = git_bolt::git::GitRepo::open(Some(&repo)).unwrap();
    let head = grepo.rev_parse_oid("HEAD").unwrap();
    let (_, raw) = grepo.read_object_oid(&head).unwrap();
    let parsed = git_bolt::chain::parse_commit_oid(raw.clone(), ObjectFormat::Sha1).unwrap();
    let forged_rec = git_bolt::chain::LinkRecord::new(
        (parsed.tree, git_bolt::canonical::B31Digest::from_hex(&"00".repeat(32)).unwrap()),
        vec![],
        git_bolt::chain::B31GitlinkMap::new(),
    )
    .unwrap();
    let forged_bytes = git_bolt::chain::insert_link_record(&raw, &forged_rec).unwrap();
    let forged_oid = grepo.hash_object_write_oid(ObjKind::Commit, &forged_bytes).unwrap();
    git_ok(&repo, &home, &["update-ref", "refs/heads/forged", &forged_oid.to_hex()]);

    let fsck = Command::new(bolt_bin())
        .args(["fsck"])
        .current_dir(&repo)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_NOTEBOOK", &nb)
        .output()
        .unwrap();
    assert_eq!(fsck.status.code(), Some(2), "forged carrying commit must exit 2: {}", String::from_utf8_lossy(&fsck.stderr));
    let ev = nb.join("evidence");
    let idx = EvidenceIndex::load(&ev).unwrap();
    assert!(!idx.objects_for(&forged_oid).is_empty(), "fsck must capture conflicting commit bytes into evidence/");

    let _ = fs::remove_dir_all(&root);
}
