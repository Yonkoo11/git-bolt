include!("../tools/require_nextest.rs");

use git_bolt::git::resolve_real_git;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-notebook-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn git(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(resolve_real_git().unwrap())
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Notebook User")
        .env("GIT_AUTHOR_EMAIL", "nb@example.org")
        .env("GIT_COMMITTER_NAME", "Notebook User")
        .env("GIT_COMMITTER_EMAIL", "nb@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = git(dir, home, args);
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn bolt(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn scan_records_plain_repo_without_mutating_git_and_catches_simulated_collision() {
    let root = temp_dir("collision");
    let home = root.join("home");
    let repo = root.join("repo");
    let nb_path = root.join("notebook.tsv");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    // Plain repo with ZERO git-bolt hooks enabled (works on any Git version!).
    git_ok(&repo, &home, &["init", "-b", "main"]);
    fs::write(repo.join("hello.txt"), b"honest content\n").unwrap();
    git_ok(&repo, &home, &["add", "hello.txt"]);
    git_ok(&repo, &home, &["commit", "-m", "initial"]);
    let head_before = git_ok(&repo, &home, &["rev-parse", "HEAD"]);
    let raw_before = git_ok(&repo, &home, &["cat-file", "commit", "HEAD"]);
    assert!(!raw_before.contains("bolt-tree") && !raw_before.contains("bolt-links"), "repo must stay plain");

    // 1. `--help` works on scan.
    let help = bolt(&repo, &home, &["scan", "--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("usage: git bolt scan"));

    // 2. `--read-only` checks without creating/writing the notebook file.
    let ro = bolt(&repo, &home, &["scan", "--notebook", nb_path.to_str().unwrap(), "--read-only"]);
    assert!(ro.status.success(), "read-only scan failed: {}", String::from_utf8_lossy(&ro.stderr));
    assert!(!nb_path.exists(), "--read-only must not write notebook file");

    // 3. First real scan records commit, tree, and blob without touching .git.
    let first = bolt(&repo, &home, &["scan", "--notebook", nb_path.to_str().unwrap()]);
    let first_out = String::from_utf8_lossy(&first.stdout);
    assert!(first.status.success(), "first scan failed: {}", String::from_utf8_lossy(&first.stderr));
    assert!(first_out.contains("1 commit(s), 1 tree(s), 1 blob(s) checked (+3 new, 0 matched"), "stdout={first_out}");
    assert_eq!(git_ok(&repo, &home, &["rev-parse", "HEAD"]), head_before, "scan must never mutate HEAD");
    assert_eq!(git_ok(&repo, &home, &["cat-file", "commit", "HEAD"]), raw_before, "scan must never mutate commit");

    // 4. Second scan matches all 3 recorded entries cleanly (+0 new, 3 matched).
    let second = bolt(&repo, &home, &["scan", "--notebook", nb_path.to_str().unwrap()]);
    let second_out = String::from_utf8_lossy(&second.stdout);
    assert!(second.status.success(), "second scan failed: {}", String::from_utf8_lossy(&second.stderr));
    assert!(second_out.contains("(+0 new, 3 matched"), "stdout={second_out}");

    // 5. Simulate a SHA1DC-evading collision on the blob: replace the recorded BLAKE3
    //    digest for the blob OID in the binary Notebook with all-zero bytes.
    let orig_nb = git_bolt::notebook::Notebook::load(&nb_path).unwrap();
    let (blob_oid, _) = orig_nb.iter().find(|(k, _, _)| *k == git_bolt::git::ObjKind::Blob).map(|(_, o, d)| (o, d)).unwrap();
    let mut tampered = fs::read(&nb_path).unwrap();
    let pos = tampered.windows(blob_oid.as_bytes().len()).position(|w| w == blob_oid.as_bytes()).unwrap();
    let fake_bytes = [0u8; 32];
    tampered[pos + blob_oid.as_bytes().len() + 1..pos + blob_oid.as_bytes().len() + 33].copy_from_slice(&fake_bytes);
    let payload_end = tampered.len() - 32;
    let tag = git_bolt::canonical::hash_with_context_key("git-bolt notebook gbnb v3", &tampered[..payload_end]);
    tampered[payload_end..].copy_from_slice(&tag);
    fs::write(&nb_path, &tampered).unwrap();

    // Add a second commit too so we also verify no partial entries are saved on collision.
    fs::write(repo.join("second.txt"), b"extra file\n").unwrap();
    git_ok(&repo, &home, &["add", "second.txt"]);
    git_ok(&repo, &home, &["commit", "-m", "second"]);

    let alarm = bolt(&repo, &home, &["scan", "--notebook", nb_path.to_str().unwrap()]);
    let alarm_err = String::from_utf8_lossy(&alarm.stderr);
    assert!(!alarm.status.success(), "scan MUST fail closed on collision");
    assert!(alarm_err.contains("YOUR NOTEBOOK AND THESE BYTES DISAGREE\nblob ") && alarm_err.contains("the Notebook recorded b3:"), "stderr={alarm_err}");
    assert_eq!(alarm.status.code(), Some(2), "a Notebook record against the bytes exits 2");
    let alarm_without_root = alarm_err.replace(&root.display().to_string(), "<tmp>");
    assert!(!alarm_without_root.to_lowercase().contains("collision"), "one byte string and one record are no proof of a collision: {alarm_err}");
    assert!(alarm_err.contains(&format!("{}1", "0".repeat(51))), "stderr must include recorded b3: {alarm_err}");
    // Notebook on disk must remain untouched (no partial new commits).
    assert_eq!(fs::read(&nb_path).unwrap(), tampered, "collision must not overwrite or partially mutate notebook");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn scan_works_on_native_sha256_repo() {
    let root = temp_dir("sha256");
    let home = root.join("home");
    let repo = root.join("repo");
    let nb_path = root.join("notebook.nb");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    git_ok(&repo, &home, &["init", "--object-format=sha256", "-b", "main"]);
    fs::write(repo.join("f.txt"), b"sha256 repo\n").unwrap();
    git_ok(&repo, &home, &["add", "f.txt"]);
    git_ok(&repo, &home, &["commit", "-m", "init sha256"]);

    let res = bolt(&repo, &home, &["scan", "--notebook", nb_path.to_str().unwrap()]);
    assert!(res.status.success(), "sha256 scan failed: {}", String::from_utf8_lossy(&res.stderr));
    let nb = git_bolt::notebook::Notebook::load(&nb_path).unwrap();
    assert!(nb.iter().any(|(k, oid, _)| k == git_bolt::git::ObjKind::Commit && oid.to_hex().len() == 64));

    let _ = fs::remove_dir_all(&root);
}

/// `git bolt doctor --repair` (#181), over a one-file Notebook and a sharded one. A file
/// that does not load is refused by every command; the repair keeps each record that
/// parses, leaves the damaged bytes in a backup beside the file, and rewrites no file that
/// loads. A Git ID under two records and a file that cannot be read are reported and left
/// exactly as they were.
#[test]
fn doctor_repair_keeps_parseable_records_backs_up_the_damage_and_refuses_what_is_no_damage() {
    for flat in [true, false] {
        let root = temp_dir(if flat { "repair-flat" } else { "repair-shards" });
        let (home, repo, dir) = (root.join("home"), root.join("repo"), root.join("notebook"));
        for d in [&home, &repo, &dir] {
            fs::create_dir_all(d).unwrap();
        }
        let book = if flat { dir.join("book.tsv") } else { dir.clone() };
        git_ok(&repo, &home, &["init", "-b", "main"]);
        for name in ["one", "two", "three"] {
            fs::write(repo.join(name), name).unwrap();
            git_ok(&repo, &home, &["add", name]);
            git_ok(&repo, &home, &["commit", "-m", name]);
        }
        let run = |args: &[&str]| {
            let out = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
                .current_dir(&repo)
                .env("HOME", &home)
                .env("USERPROFILE", &home)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_BOLT_NOTEBOOK", &book)
                .env_remove("GIT_BOLT_NO_NOTEBOOK")
                .args(args)
                .output()
                .unwrap();
            (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr))
        };
        // Each file's name, bytes and (on Unix) inode: a file written anew, even with the
        // same bytes, has another inode.
        let files = || -> Vec<(String, Vec<u8>, u64)> {
            let mut all: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.is_file() && !p.file_name().unwrap().to_str().unwrap().starts_with('.'))
                .map(|p| {
                    #[cfg(unix)]
                    let inode = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&p).unwrap());
                    #[cfg(not(unix))]
                    let inode = 0;
                    (p.file_name().unwrap().to_str().unwrap().to_owned(), fs::read(&p).unwrap(), inode)
                })
                .collect();
            all.sort();
            all
        };
        assert!(run(&["scan"]).0);
        if !flat {
            assert!(run(&["notebook", "compact"]).0);
        }
        let sound = files();
        assert_eq!(sound.len() == 1, flat, "one file, or the records in several shards");
        let (ok, said) = run(&["doctor", "--repair"]);
        assert!(ok && said.contains("nothing to repair"), "{said}");
        assert_eq!(files(), sound, "a Notebook that loads is not rewritten");

        // The file with the most records (pure-binary GBNB v2).
        let (name, whole, _) = sound.iter().max_by_key(|(_, bytes, _)| bytes.len()).unwrap().clone();
        let target = dir.join(&name);
        let orig_nb = git_bolt::notebook::Notebook::parse_bytes(&whole).unwrap();
        let records = orig_nb.len();
        assert!(!flat || records == 9, "{records} records in the one file");
        let damages: [(&str, Vec<u8>, usize, usize, &str); 2] = [
            ("emptied", Vec::new(), 0, 0, "an empty file"),
            ("cut", whole[..whole.len() - 32 - 20].to_vec(), records - 1, 1, "truncated trailing SHA-1 record"),
        ];
        for (n, (label, damaged, kept, dropped, cause)) in damages.into_iter().enumerate() {
            fs::write(&target, &damaged).unwrap();
            let (ok, said) = run(&["scan"]);
            assert!(!ok && said.contains(&name), "{label}: a damaged file is refused: {said}");
            let (ok, said) = run(&["doctor", "--repair"]);
            let backup = dir.join(format!("{name}.damaged-{}", n + 1));
            let line = format!("kept {kept} record(s), dropped {dropped} line(s) ({cause}); the damaged file is unchanged at {}", backup.display());
            assert!(ok && said.contains("REPAIRED notebook: ") && said.contains(&line), "{label}: {said}");
            assert_eq!(fs::read(&backup).unwrap(), damaged, "{label}: the backup is the damaged file, unchanged");
            let now = files();
            for other in sound.iter().filter(|(f, ..)| *f != name) {
                assert!(now.contains(other), "{label}: {} was rewritten", other.0);
            }
            let (ok, said) = run(&["scan"]);
            assert!(ok && said.contains(&format!("+{} new", records - kept)), "{label}: {said}");
            if !flat {
                assert!(run(&["notebook", "compact"]).0);
            }
            assert_eq!(fs::read(&target).unwrap(), whole, "{label}: the file holds its records again");
        }

        // A Git ID under two digests or two kinds is no damage (both legacy TSV and binary v2):
        // both records are printed and nothing changes.
        let before = files();
        let (first_kind, first_oid, first_dig) = orig_nb.iter().next().unwrap();
        let kind = first_kind.as_str();
        let id = first_oid.to_hex();
        let digest_b3 = git_bolt::base32::to_crockford_32(&first_dig);
        let digest_hex = git_bolt::hex::to_hex(&first_dig);
        let other_bytes = if first_dig[0] == 0 { [0x11u8; 32] } else { [0u8; 32] };
        let other_b3 = git_bolt::base32::to_crockford_32(&other_bytes);
        let other_hex = git_bolt::hex::to_hex(&other_bytes);
        let other_kind = if kind == "blob" { "tree" } else { "blob" };
        let mut base_tsv = String::from("# git-bolt-notebook-v1\n");
        for (k, o, d) in orig_nb.iter() {
            base_tsv.push_str(&format!("{}\t{}\t{}\n", k.as_str(), o.to_hex(), git_bolt::hex::to_hex(&d)));
        }
        for (extra, second_kind, second_hex, second_b3) in [
            ("", kind, other_hex.as_str(), other_b3.as_str()),
            ("", other_kind, digest_hex.as_str(), digest_b3.as_str()),
            ("not a record\n", kind, other_hex.as_str(), other_b3.as_str()),
        ] {
            let conflicting = format!("{base_tsv}{extra}{second_kind}\t{id}\t{second_hex}\n");
            fs::write(&target, conflicting.as_bytes()).unwrap();
            let (ok, said) = run(&["doctor", "--repair"]);
            let both = format!("one Git ID under two records: {kind} {id} b3:{digest_b3} and {second_kind} {id} b3:{second_b3}");
            assert!(!ok && said.contains("FAIL notebook: ") && said.contains(&both) && said.contains("nothing in it was changed"), "{said}");
            assert!(said.contains("HINT notebook: run `git bolt doctor --repair --set-aside-conflicts`"), "{said}");
            assert_eq!(fs::read(&target).unwrap(), conflicting.as_bytes());
            let names = |all: &[(String, Vec<u8>, u64)]| all.iter().map(|(f, ..)| f.clone()).collect::<Vec<_>>();
            assert_eq!(names(&files()), names(&before), "no backup of a file that was not repaired");
        }
        fs::write(&target, &whole).unwrap();

        // A file that cannot be read: its owner and mode are reported and nothing changes.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let before = files();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o000)).unwrap();
            // Root reads any file; the case is then no case.
            if fs::File::open(&target).is_err() {
                let (ok, said) = run(&["doctor", "--repair"]);
                assert!(!ok && said.contains("FAIL notebook: ") && said.contains("(owner uid ") && said.contains(", mode 0000)"), "{said}");
                assert!(said.contains("nothing in it was changed"), "{said}");
            }
            fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(files(), before);
        }
        let _ = fs::remove_dir_all(&root);
    }
}

/// Each finding about a Notebook file has its own first line and exit code (#185). A record
/// against the bytes exits 2 under its line (the scan test above); one Git ID under two
/// records exits 2 under another; a file that does not parse exits 3. None is proof of a
/// hash collision, and none says the word.
#[test]
fn notebook_findings_have_their_own_first_lines_and_exit_codes() {
    let root = temp_dir("findings");
    let (home, repo, book) = (root.join("home"), root.join("repo"), root.join("book.tsv"));
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    git_ok(&repo, &home, &["init", "-b", "main"]);
    fs::write(repo.join("file"), "contents").unwrap();
    git_ok(&repo, &home, &["add", "file"]);
    git_ok(&repo, &home, &["commit", "-m", "one"]);
    let scan = || {
        let out = bolt(&repo, &home, &["scan", "--notebook", book.to_str().unwrap()]);
        (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    assert_eq!(scan().0, Some(0));
    let nb = git_bolt::notebook::Notebook::load(&book).unwrap();
    let (k, oid, d) = nb.iter().next().unwrap();
    let other_bytes = if d[0] == 0 { [0x11u8; 32] } else { [0u8; 32] };
    let digest_b3 = git_bolt::base32::to_crockford_32(&d);
    let other_b3 = git_bolt::base32::to_crockford_32(&other_bytes);
    let mut tsv = String::from("# git-bolt-notebook-v1\n");
    for (rk, ro, rd) in nb.iter() {
        tsv.push_str(&format!("{}\t{}\t{}\n", rk.as_str(), ro.to_hex(), git_bolt::hex::to_hex(&rd)));
    }
    tsv.push_str(&format!("{}\t{}\t{}\n", k.as_str(), oid.to_hex(), git_bolt::hex::to_hex(&other_bytes)));

    fs::write(&book, &tsv).unwrap();
    let (code, said) = scan();
    assert_eq!(code, Some(2), "{said}");
    assert!(said.starts_with("git-bolt: error: YOUR NOTEBOOK HOLDS TWO RECORDS FOR ONE GIT ID\n"), "{said}");
    assert!(said.contains(": one Git ID under two records: ") && said.contains(&digest_b3) && said.contains(&other_b3), "{said}");
    assert!(said.trim_end().ends_with("This alone does not show which, and no bytes are in hand."), "{said}");

    fs::write(&book, &tsv[..tsv.len() - 20]).unwrap();
    let (code, damaged) = scan();
    assert_eq!(code, Some(3), "{damaged}");
    assert!(damaged.starts_with("git-bolt: error: ONE OF GIT-BOLT'S OWN FILES IS DAMAGED OR CANNOT BE READ\n"), "{damaged}");
    assert!(damaged.contains("invalid blake3 digest") && damaged.contains("`git bolt doctor --repair` repairs a damaged Notebook file."), "{damaged}");

    let help = String::from_utf8(bolt(&repo, &home, &["help"]).stdout).unwrap();
    assert!(
        help.contains("2 = a record or a stated digest disagrees with the bytes")
            && help.contains("3 = one of git-bolt's own files")
            && help.contains("4 = proof of a hash collision"),
        "{help}"
    );
    for text in [said, damaged] {
        assert!(!text.to_lowercase().contains("collision"), "{text}");
    }
    let _ = fs::remove_dir_all(&root);
}

/// `git bolt doctor --repair --set-aside-conflicts` (#184) over both a single-file Notebook
/// and a sharded one: rejects invalid flag combinations, copies the conflicting file unchanged
/// into `evidence/`, writes watch notes for every conflicting Git ID, rewrites the active file
/// without guessing a winner, and lets subsequent scans / `evidence find` resume and watch.
#[test]
fn doctor_repair_set_aside_conflicts_preserves_evidence_watches_and_resumes_work() {
    for flat in [true, false] {
        let root = temp_dir(if flat { "setaside-file" } else { "setaside-dir" });
        let (home, repo) = (root.join("home"), root.join("repo"));
        let book = if flat { root.join("notebook.tsv") } else { root.join("notebook") };
        let ev_dir = git_bolt::evidence::evidence_dir_for_notebook(&book);
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&repo).unwrap();
        git_ok(&repo, &home, &["init", "-b", "main"]);
        for n in 1..=3 {
            fs::write(repo.join(format!("f{n}")), format!("payload-{n}\n")).unwrap();
            git_ok(&repo, &home, &["add", "."]);
            git_ok(&repo, &home, &["commit", "-m", &format!("c{n}")]);
        }
        let run = |args: &[&str]| {
            let out = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
                .current_dir(&repo)
                .env("HOME", &home)
                .env("USERPROFILE", &home)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_BOLT_NOTEBOOK", &book)
                .args(args)
                .output()
                .unwrap();
            let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            (out.status.code(), combined)
        };

        // Flag validation: --set-aside-conflicts requires --repair, and refuses --json.
        let (code, err) = run(&["doctor", "--set-aside-conflicts"]);
        assert_eq!(code, Some(1), "{err}");
        assert!(err.contains("requires `--repair`"), "{err}");
        let (code, err) = run(&["doctor", "--repair", "--set-aside-conflicts", "--json"]);
        assert_eq!(code, Some(1), "{err}");
        assert!(err.contains("cannot be combined"), "{err}");

        assert_eq!(run(&["scan"]).0, Some(0));
        if !flat {
            assert_eq!(run(&["notebook", "compact"]).0, Some(0));
        }
        let target = if flat {
            book.clone()
        } else {
            fs::read_dir(&book)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("nb"))
                .max_by_key(|p| fs::metadata(p).unwrap().len())
                .unwrap()
        };
        let orig_nb = git_bolt::notebook::Notebook::load(&target).unwrap();
        let orig_records = orig_nb.len();
        let (first_k, first_oid, first_dig) = orig_nb.iter().next().unwrap();
        let kind = first_k.as_str();
        let id = first_oid.to_hex();
        let digest = git_bolt::base32::to_crockford_32(&first_dig);
        let other_bytes = if first_dig[0] == 0 { [0x11u8; 32] } else { [0u8; 32] };
        let other_digest = git_bolt::base32::to_crockford_32(&other_bytes);

        // Inject BOTH a conflicting record for `id` AND a malformed line (legacy TSV salvage path).
        let mut conflicting_str = String::from("# git-bolt-notebook-v1\n");
        for (rk, ro, rd) in orig_nb.iter() {
            conflicting_str.push_str(&format!("{}\t{}\t{}\n", rk.as_str(), ro.to_hex(), git_bolt::hex::to_hex(&rd)));
        }
        conflicting_str.push_str(&format!("malformed garbage line\n{kind}\t{id}\t{}\n", git_bolt::hex::to_hex(&other_bytes)));
        let conflicting = conflicting_str.into_bytes();
        fs::write(&target, &conflicting).unwrap();

        // Plain `--repair` refuses with hint; `--repair --set-aside-conflicts` succeeds.
        let (code, plain) = run(&["doctor", "--repair"]);
        assert_eq!(code, Some(1), "{plain}");
        assert!(plain.contains("HINT notebook: run `git bolt doctor --repair --set-aside-conflicts`"), "{plain}");
        assert!(!ev_dir.exists(), "plain --repair must not create evidence/");

        let (code, repaired) = run(&["doctor", "--repair", "--set-aside-conflicts"]);
        assert_eq!(code, Some(0), "{repaired}");
        assert!(
            repaired.contains(&format!("kept {} record(s), dropped 1 line(s), set aside 1 conflicting ID(s)", orig_records - 1))
                && repaired.contains(&ev_dir.display().to_string()),
            "{repaired}"
        );

        // 1. Unchanged snapshot saved in evidence/ (byte-for-byte identical to conflicting file).
        let snapshots: Vec<PathBuf> = fs::read_dir(&ev_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().and_then(|s| s.to_str()).is_some_and(|n| n.starts_with("notebook-")))
            .collect();
        assert_eq!(snapshots.len(), 1, "expected exactly 1 notebook snapshot in evidence/: {snapshots:?}");
        assert_eq!(fs::read(&snapshots[0]).unwrap(), conflicting);

        // 2. Watch note saved in evidence/ recording BOTH conflicting digests for `id`.
        let watch_files: Vec<PathBuf> = fs::read_dir(&ev_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().and_then(|s| s.to_str()).is_some_and(|n| n.contains("-watch-")))
            .collect();
        assert_eq!(watch_files.len(), 1, "expected 1 watch note: {watch_files:?}");
        let note_txt = fs::read_to_string(&watch_files[0]).unwrap();
        assert!(note_txt.contains(&id) && note_txt.contains(&digest) && note_txt.contains(&other_digest), "{note_txt}");

        // 3. Active Notebook file loads cleanly, keeps unrelated records, and does NOT hold `id`.
        let active_nb = git_bolt::notebook::Notebook::load(&target).unwrap();
        assert!(active_nb.get(first_k, &first_oid).is_none(), "conflicting ID must be absent from active shard");
        assert_eq!(active_nb.len(), orig_records - 1);

        // 4. `evidence list` shows the set-aside ID as watched with no raw bytes yet.
        let (code, listed) = run(&["evidence", "list"]);
        assert_eq!(code, Some(0), "{listed}");
        assert!(listed.contains(&id) && listed.contains("[watched, no raw bytes saved yet]"), "{listed}");

        // 5. Next `scan` resumes immediately, captures raw bytes into evidence/ with one notice,
        //    and stays quiet on repeat scan of identical bytes.
        let (code, s1) = run(&["scan"]);
        assert_eq!(code, Some(0), "{s1}");
        assert!(s1.contains(&format!("saved watched object {kind} {id}")), "{s1}");
        let (code, s2) = run(&["scan"]);
        assert_eq!(code, Some(0), "{s2}");
        assert!(!s2.contains("saved watched object"), "repeat scan should stay quiet: {s2}");

        // 6. Unreadable file is still refused even with `--set-aside-conflicts` (and never prints the hint).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::File::open(&target).is_err() {
                let (code, unrd) = run(&["doctor", "--repair", "--set-aside-conflicts"]);
                assert_eq!(code, Some(1), "{unrd}");
                assert!(unrd.contains("FAIL notebook: ") && unrd.contains("nothing in it was changed") && !unrd.contains("HINT"), "{unrd}");
            }
            fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let _ = fs::remove_dir_all(&root);
    }
}

#[test]
fn scan_preserves_exit_3_and_exit_2_on_untouched_sibling_shard_and_cross_kind_mismatch() {
    let root = temp_dir("scan-untouched-shard");
    let home = root.join("home");
    let repo = root.join("repo");
    let nb = root.join("notebook");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    git_ok(&repo, &home, &["init", "-b", "main"]);
    fs::write(repo.join("a.txt"), "hello\n").unwrap();
    git_ok(&repo, &home, &["add", "a.txt"]);
    git_ok(&repo, &home, &["commit", "-m", "init"]);

    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .args(args)
            .current_dir(&repo)
            .env("HOME", &home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_BOLT_NOTEBOOK", &nb)
            .output()
            .unwrap()
    };

    assert!(run(&["scan"]).status.success());
    // Pick a shard prefix that does NOT exist yet so `merge_and_save_locked` does not touch it.
    let untouched = (0u8..=255).map(|b| (b, nb.join(format!("{b:02x}.tsv")))).find(|(_, p)| !p.exists()).expect("empty shard prefix must exist");

    // 1. Damaged untouched sibling shard -> scan must exit 3 (OwnFiles), NOT exit 1!
    fs::write(&untouched.1, "# git-bolt-notebook-v1\nbroken-line\n").unwrap();
    let out3 = run(&["scan"]);
    assert_eq!(out3.status.code(), Some(3), "damaged untouched shard must exit 3: {}", String::from_utf8_lossy(&out3.stderr));

    // 2. Conflicting untouched sibling shard -> scan must exit 2 (TwoRecords), NOT exit 1!
    let oid = format!("{:02x}{}", untouched.0, "ab".repeat(19));
    fs::write(&untouched.1, format!("# git-bolt-notebook-v1\nblob\t{oid}\t{}\nblob\t{oid}\t{}\n", "11".repeat(32), "22".repeat(32))).unwrap();
    let out2 = run(&["scan"]);
    assert_eq!(out2.status.code(), Some(2), "conflicting untouched shard must exit 2: {}", String::from_utf8_lossy(&out2.stderr));

    // 3. Cross-kind RecordMismatch displays both recorded kind and observed kind.
    let mut mem = git_bolt::notebook::Notebook::default();
    let test_oid = git_bolt::git::GitOid::Sha1([0x42; 20]);
    mem.merge_observations(&[(git_bolt::git::ObjKind::Blob, test_oid, [0x11; 32])]).unwrap();
    let err = mem.merge_observations(&[(git_bolt::git::ObjKind::Commit, test_oid, [0x22; 32])]).unwrap_err();
    assert_eq!(err.kind(), git_bolt::error::FailureKind::NotebookRecord);
    assert!(
        err.message().contains("recorded a blob") && err.message().contains("these bytes are a commit"),
        "cross-kind RecordMismatch must name both kinds: {}",
        err.message()
    );

    let _ = fs::remove_dir_all(&root);
}
