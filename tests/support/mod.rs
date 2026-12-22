//! What the tests have in common: a directory of its own for each, with a home in it, where no setting
//! of the user's and no repository around it can interfere.
#![allow(dead_code)]

use git_bolt::chain::{Record as Stamp, Verifier, add_record, stamp_commit};
use git_bolt::digest::{B3Digest, Digest, Format, Scope};
use git_bolt::git::{GitOid, GitRepo, ObjKind, ObjectFormat, resolve_real_git};
use git_bolt::notebook::{Notebook, Record, Recorded, Writer};
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

// Each test needs a process of its own.
#[test]
fn aaa_require_nextest() {
    assert!(std::env::var_os("NEXTEST").is_some(), "run the tests with `cargo nextest run`");
}

/// The first lines of the reports with exit code 2 and 3.
pub const STATED: &str = "A STATED DIGEST AND THESE BYTES DISAGREE";
pub const RECORDED: &str = "YOUR NOTEBOOK AND THESE BYTES DISAGREE";
pub const DAMAGED: &str = "ONE OF GIT-BOLT'S OWN FILES IS DAMAGED, OR CANNOT BE READ OR WRITTEN";

pub const BOLT: &str = env!("CARGO_BIN_EXE_git-bolt");

/// `b3:` and 52 characters that are the digest of nothing.
pub fn wrong_digest() -> String {
    Digest::new([0; 32]).to_string()
}

/// What a program said.
#[derive(Debug)]
pub struct Said {
    pub code: Option<i32>,
    pub out: String,
    pub err: String,
}

impl Said {
    pub fn by(command: &mut Command) -> Self {
        Self::of(command.stdin(Stdio::null()).output().unwrap())
    }

    pub fn by_with_input(command: &mut Command, input: &[u8]) -> Self {
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        std::thread::scope(|threads| {
            threads.spawn(move || drop(stdin.write_all(input)));
            Self::of(child.wait_with_output().unwrap())
        })
    }

    fn of(out: Output) -> Self {
        let text = |raw: Vec<u8>| String::from_utf8_lossy(&raw).into_owned();
        Self { code: out.status.code(), out: text(out.stdout), err: text(out.stderr) }
    }

    /// What it printed, if it succeeded.
    #[track_caller]
    pub fn ok(self) -> String {
        assert_eq!(self.code, Some(0), "{}{}", self.out, self.err);
        self.out.trim_end().to_owned()
    }

    /// What it wrote to stderr, if it exited with this code.
    #[track_caller]
    pub fn fails(self, code: i32) -> String {
        assert_eq!(self.code, Some(code), "{}{}", self.out, self.err);
        self.err
    }

    /// The same for a Git command that a hook stopped.
    #[track_caller]
    pub fn is_refused(self) -> String {
        assert!(self.code.is_some_and(|code| code != 0), "{}{}", self.out, self.err);
        self.err
    }
}

/// All of these texts have to be in it.
#[track_caller]
pub fn assert_has(text: &str, parts: &[&str]) {
    for part in parts {
        assert!(text.contains(part), "{part:?} is not in\n{text}");
    }
}

pub struct Sandbox {
    pub root: PathBuf,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // What a failed test leaves behind can be looked at.
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

impl Sandbox {
    pub fn new() -> Self {
        let name = std::thread::current().name().unwrap_or("test").replace("::", "-");
        let name: String = name.chars().take(40).collect();
        let root = std::env::temp_dir().join(format!("git-bolt-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home")).unwrap();
        // On a Mac, /tmp and /var are symbolic links. The path is needed as Git prints it.
        let root = fs::canonicalize(&root).unwrap();
        let root = root.to_str().unwrap().strip_prefix(r"\\?\").map_or(root.clone(), PathBuf::from);
        Self { root }
    }

    pub fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    pub fn command(&self, program: impl AsRef<OsStr>, dir: &Path) -> Command {
        let mut cmd = Command::new(program);
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("GIT_") {
                cmd.env_remove(name);
            }
        }
        let home = self.home();
        // Git 3 has other defaults.
        cmd.env("GIT_DEFAULT_HASH", "sha1").env("GIT_DEFAULT_REF_FORMAT", "files");
        cmd.current_dir(dir).env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_TERMINAL_PROMPT", "0").env("GIT_BOLT_REAL_GIT", git_program());
        for (name, path) in
            [("HOME", ""), ("USERPROFILE", ""), ("XDG_CONFIG_HOME", ".config"), ("XDG_DATA_HOME", ".local/share"), ("LOCALAPPDATA", ".local/share")]
        {
            cmd.env(name, home.join(path));
        }
        for who in ["AUTHOR", "COMMITTER"] {
            cmd.env(format!("GIT_{who}_NAME"), "A U Thor")
                .env(format!("GIT_{who}_EMAIL"), "a@example.org")
                .env(format!("GIT_{who}_DATE"), "2026-01-02T03:04:05Z");
        }
        cmd
    }

    pub fn git(&self, dir: &Path, args: &[&str]) -> Said {
        Said::by(self.command(git_program(), dir).args(args))
    }

    pub fn bolt(&self, dir: &Path, args: &[&str]) -> Said {
        Said::by(self.command(BOLT, dir).args(args))
    }

    /// A new repository with a branch `main`, in the format of its IDs.
    pub fn repo_in(&self, name: &str, format: &str) -> Repo<'_> {
        self.git(&self.root, &["init", "-q", "-b", "main", &format!("--object-format={format}"), name]).ok();
        self.at(name)
    }

    pub fn repo(&self, name: &str) -> Repo<'_> {
        self.repo_in(name, "sha1")
    }

    /// The repository that is there under this name already.
    pub fn at(&self, name: &str) -> Repo<'_> {
        Repo { sandbox: self, dir: self.root.join(name) }
    }

    /// Makes a key for SSH signatures. It is that of `who` for everyone in here.
    pub fn ssh_key(&self, file: &str, who: &str) -> PathBuf {
        let key = self.root.join(file);
        Said::by(self.command("ssh-keygen", &self.root).args(["-q", "-t", "ed25519", "-N", "", "-C", who, "-f"]).arg(&key)).ok();
        let known = fs::read_to_string(self.signers()).unwrap_or_default();
        fs::write(self.signers(), format!("{known}{who} {}", fs::read_to_string(self.root.join(format!("{file}.pub"))).unwrap())).unwrap();
        key
    }

    fn signers(&self) -> PathBuf {
        self.root.join("allowed_signers")
    }

    pub fn clone_of(&self, from: &str, name: &str) -> Repo<'_> {
        self.git(&self.root, &["clone", "-q", from, name]).ok();
        self.at(name)
    }
}

/// The Git that the tests use. `GIT_BOLT_REAL_GIT` can name another one.
pub fn git_program() -> PathBuf {
    resolve_real_git().unwrap()
}

/// Whether that Git runs hooks from its configuration (2.54+). A run with an older one, which leaves out
/// what is about these hooks, has to say so.
pub fn runs_configured_hooks() -> bool {
    let said = Said::of(Command::new(git_program()).args(["hook", "list", "-h"]).output().unwrap());
    let it_does = (said.out + &said.err).contains("git hook list");
    assert!(it_does || std::env::var_os("GIT_BOLT_TEST_OLD_GIT").is_some(), "these tests need Git 2.54+; GIT_BOLT_TEST_OLD_GIT=1 leaves some out");
    it_does
}

/// Makes a program from a script for `sh`.
#[cfg(unix)]
pub fn script(path: &Path, text: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, format!("#!/bin/sh\n{text}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    path.to_owned()
}

pub struct Repo<'a> {
    pub sandbox: &'a Sandbox,
    pub dir: PathBuf,
}

impl Deref for Repo<'_> {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.dir
    }
}

impl Repo<'_> {
    /// Runs Git, which has to succeed, and returns what it prints.
    #[track_caller]
    pub fn git(&self, args: &[&str]) -> String {
        self.sandbox.git(&self.dir, args).ok()
    }

    pub fn try_git(&self, args: &[&str]) -> Said {
        self.sandbox.git(&self.dir, args)
    }

    pub fn bolt(&self, args: &[&str]) -> Said {
        self.sandbox.bolt(&self.dir, args)
    }

    pub fn command(&self, program: impl AsRef<OsStr>) -> Command {
        self.sandbox.command(program, &self.dir)
    }

    pub fn write(&self, file: &str, content: impl AsRef<[u8]>) {
        let path = self.dir.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    /// Commits everything that is there, and returns the ID.
    #[track_caller]
    pub fn commit_all(&self, message: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", message]);
        self.id("HEAD")
    }

    /// Writes a file and commits it.
    #[track_caller]
    pub fn commit(&self, file: &str, content: &str) -> String {
        self.write(file, content);
        self.commit_all(&format!("write {file}"))
    }

    #[track_caller]
    pub fn id(&self, rev: &str) -> String {
        self.git(&["rev-parse", "--verify", rev])
    }

    pub fn oid(&self, rev: &str) -> GitOid {
        GitOid::from_hex_auto(&self.id(rev)).unwrap()
    }

    pub fn open(&self) -> GitRepo {
        GitRepo::open(Some(&self.dir)).unwrap()
    }

    pub fn git_dir(&self) -> PathBuf {
        PathBuf::from(self.git(&["rev-parse", "--path-format=absolute", "--git-common-dir"]))
    }

    /// The digest of a commit, as `git bolt id` computes it.
    #[track_caller]
    pub fn digest(&self, rev: &str) -> Digest {
        self.digest_as(rev, Scope::Commit, Format::B31)
    }

    #[track_caller]
    pub fn digest_as(&self, rev: &str, scope: Scope, format: Format) -> Digest {
        let bytes = Verifier::new(&mut self.open(), true).digest(&self.oid(rev), scope, format).unwrap();
        Digest { format, bytes }
    }

    /// Writes an object as it is, whatever Git thinks of it.
    #[track_caller]
    pub fn write_object(&self, kind: &str, raw: &[u8]) -> String {
        let mut cmd = self.command(git_program());
        Said::by_with_input(cmd.args(["hash-object", "-w", "--literally", "-t", kind, "--stdin"]), raw).ok()
    }

    pub fn raw(&self, id: &str) -> String {
        let raw = self.open().read_object(&GitOid::from_hex_auto(id).unwrap()).unwrap().1;
        String::from_utf8(raw).unwrap()
    }

    /// A copy of a commit with a complete stamp. No ref leads to it.
    #[track_caller]
    pub fn stamped(&self, rev: &str) -> String {
        stamp_commit(&mut self.open(), &self.oid(rev)).unwrap().to_hex()
    }

    /// A copy of a commit with a stamp that gives this digest for its directory, and also for its parents.
    #[track_caller]
    pub fn forged(&self, rev: &str) -> String {
        let (id, parents) = (self.oid(rev), self.git(&["log", "-1", "--format=%P", rev]));
        let parents = parents.split_whitespace().map(|parent| (GitOid::from_hex_auto(parent).unwrap(), [7; 32])).collect();
        let stamp = Stamp::new((self.oid(&format!("{rev}^{{tree}}")), [7; 32]), parents).unwrap();
        let (_, raw) = self.open().read_object(&id).unwrap();
        self.write_object("commit", &add_record(&raw, &stamp).unwrap())
    }

    /// Has Git sign with this key in here, and know whose keys are good.
    pub fn sign_with(&self, key: &str) {
        for (name, value) in [("gpg.format", "ssh"), ("user.signingkey", key), ("gpg.ssh.allowedSignersFile", self.sandbox.signers().to_str().unwrap())] {
            self.git(&["config", name, value]);
        }
    }

    pub fn refs(&self) -> String {
        self.git(&["for-each-ref", "--format=%(refname) %(objectname)"])
    }

    pub fn format(&self) -> ObjectFormat {
        self.open().object_format
    }

    pub fn book(&self) -> Notebook {
        Notebook::open(&self.git_dir(), self.format()).unwrap()
    }

    /// Records something about an object, as if it had been that when it was first seen.
    pub fn record(&self, kind: ObjKind, id: &str, digest: B3Digest) {
        let record = Record { oid: GitOid::from_hex_auto(id).unwrap(), kind, digest };
        assert_eq!(Writer::open(&self.git_dir(), self.format()).unwrap().record(&[record]).unwrap(), Recorded::New(1));
    }

    /// Whether the Notebook has an object already.
    pub fn is_recorded(&self, kind: ObjKind, id: &str, digest: B3Digest) -> bool {
        let record = Record { oid: GitOid::from_hex_auto(id).unwrap(), kind, digest };
        let (new, different) = self.book().compare(&[record]).unwrap();
        new.is_empty() && different.is_empty()
    }
}
