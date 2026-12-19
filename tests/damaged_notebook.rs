include!("../tools/require_nextest.rs");

use git_bolt::git::resolve_real_git;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-damaged-nb-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn git(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(resolve_real_git().unwrap())
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("XDG_DATA_HOME")
        .env("GIT_BOLT_NOTEBOOK", home.join("notebook"))
        .env_remove("GIT_BOLT_NO_NOTEBOOK")
        .env_remove("GIT_CONFIG_GLOBAL")
        .env_remove("GIT_DIR")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Notebook Test")
        .env("GIT_AUTHOR_EMAIL", "nb@example.org")
        .env("GIT_COMMITTER_NAME", "Notebook Test")
        .env("GIT_COMMITTER_EMAIL", "nb@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn bolt(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("XDG_DATA_HOME")
        .env("GIT_BOLT_NOTEBOOK", home.join("notebook"))
        .env_remove("GIT_BOLT_NO_NOTEBOOK")
        .env_remove("GIT_CONFIG_GLOBAL")
        .env_remove("GIT_DIR")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A home with git-bolt enabled and a repository whose two commits have filled the Notebook.
struct Fixture {
    home: PathBuf,
    repo: PathBuf,
    notebook: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let root = temp_dir(label);
        let home = root.join("home");
        let repo = root.join("repo");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&repo).unwrap();
        assert!(bolt(&root, &home, &["enable"]).status.success());
        assert!(git(&repo, &home, &["init", "-q"]).status.success());
        for name in ["a", "b"] {
            fs::write(repo.join(name), name).unwrap();
            assert!(git(&repo, &home, &["add", name]).status.success());
            let commit = git(&repo, &home, &["-c", "commit.gpgsign=false", "commit", "-q", "-m", name]);
            assert!(commit.status.success(), "setup commit failed: {}", text(&commit.stderr));
        }
        let notebook = home.join("notebook");
        Self { home, repo, notebook }
    }

    /// Every shard the commits created, in a stable order.
    fn shards(&self) -> Vec<PathBuf> {
        let mut shards: Vec<PathBuf> =
            fs::read_dir(&self.notebook).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|x| x == "nb")).collect();
        shards.sort();
        assert!(!shards.is_empty(), "the setup commits should have written Notebook shards");
        shards
    }

    fn commit(&self) -> Output {
        git(&self.repo, &self.home, &["-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "probe"])
    }
}

/// What the user must be told, whichever way the file is damaged: the command that repairs it, and the two switches that
/// skip the Notebook without touching the file. Nothing that deletes or moves it, and nothing that swaps in an empty Notebook.
fn assert_recovery_hint(msg: &str, what: &str) {
    for needed in ["git bolt doctor --repair", "GIT_BOLT_NO_NOTEBOOK=1", "git bolt disable", "--local"] {
        assert!(msg.contains(needed), "{what}: no `{needed}` in:\n{msg}");
    }
    for banned in ["delete", "move it aside", "GIT_BOLT_NOTEBOOK="] {
        assert!(!msg.contains(banned), "{what}: the hint must not mention {banned:?}:\n{msg}");
    }
}

fn check_damaged(label: &str, damage: impl Fn(&Path)) {
    let fx = Fixture::new(label);
    // Every shard, so the probe commit is sure to reach a damaged one whatever Git IDs the setup commits got.
    for shard in fx.shards() {
        damage(&shard);
    }

    let commit = fx.commit();
    assert_eq!(commit.status.code(), Some(128), "{label}: a damaged Notebook must still fail closed");
    let stderr = text(&commit.stderr);
    assert_recovery_hint(&stderr, &format!("{label}: git commit"));
    assert_eq!(stderr.matches("GIT_BOLT_NO_NOTEBOOK=1").count(), 1, "{label}: several damaged shards must give the hint once:\n{stderr}");

    let doctor = bolt(&fx.repo, &fx.home, &["doctor"]);
    let doctor_out = text(&doctor.stdout);
    assert!(!doctor.status.success(), "{label}: doctor must exit non-zero:\n{doctor_out}");
    assert!(doctor_out.lines().any(|l| l.contains("FAIL notebook:")), "{label}: no `FAIL notebook:` line in:\n{doctor_out}");
}

#[test]
fn an_emptied_shard_gets_a_recovery_hint_and_doctor_fails() {
    check_damaged("emptied", |shard| fs::write(shard, b"").unwrap());
}

#[test]
fn a_cut_off_last_line_gets_a_recovery_hint_and_doctor_fails() {
    check_damaged("cut", |shard| {
        let bytes = fs::read(shard).unwrap();
        fs::write(shard, &bytes[..bytes.len() - 20]).unwrap();
    });
}

#[cfg(unix)]
#[test]
fn an_unreadable_shard_gets_a_recovery_hint_and_doctor_fails() {
    use std::os::unix::fs::PermissionsExt;
    let probe = temp_dir("root-probe").join("f");
    fs::write(&probe, b"x").unwrap();
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&probe).is_ok() {
        eprintln!("skipping: this user can read a mode 000 file (running as root)");
        return;
    }
    check_damaged("unreadable", |shard| fs::set_permissions(shard, fs::Permissions::from_mode(0o000)).unwrap());
}

#[test]
fn a_healthy_notebook_still_passes_doctor() {
    let fx = Fixture::new("healthy");
    let doctor = bolt(&fx.repo, &fx.home, &["doctor"]);
    let out = text(&doctor.stdout);
    assert!(doctor.status.success(), "healthy doctor must exit 0:\n{out}");
    assert!(out.lines().any(|l| l.contains("PASS notebook:") && l.contains("(writable)")), "no PASS notebook line in:\n{out}");
}
