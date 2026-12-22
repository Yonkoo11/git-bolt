//! A repository can be converted from SHA-1 to SHA-256 IDs. The digests stay the same, except where there are
//! submodules, whose IDs they cover (`SPEC.md §3.5`).

mod support;
use git_bolt::git::GitOid;
use git_bolt::hex::to_hex;
use std::collections::BTreeMap;
use std::process::{Command, Stdio};
use support::*;

fn run(cmd: &mut Command) -> Vec<u8> {
    let out = cmd.stdin(Stdio::null()).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

/// Every kind of commit whose header has IDs or signatures in it: signed ones, and merges of signed tags, also
/// of one without a message and of a tag on a tag.
fn history(repo: &Repo<'_>) {
    repo.sign_with(repo.sandbox.ssh_key("key", "a@example.org").to_str().unwrap());
    repo.commit("dir/a.txt", "a\n");
    repo.git(&["commit", "-q", "--allow-empty", "-S", "-m", "signed"]);
    for (n, message) in [(1, "a message"), (2, ""), (3, "inner")] {
        repo.git(&["checkout", "-q", "-b", &format!("side-{n}"), "main~1"]);
        repo.commit("side.txt", &format!("{n}\n"));
        repo.git(&["tag", "-s", "-m", message, &format!("t{n}")]);
        repo.git(&["checkout", "-q", "main"]);
    }
    repo.git(&["tag", "-s", "-m", "outer", "t4", "t3"]);
    repo.git(&["merge", "-q", "--no-ff", "-m", "first", "t1"]);
    for name in ["t2", "t4"] {
        repo.try_git(&["merge", "-q", "--no-ff", "-m", "more", name]);
        repo.write("side.txt", format!("{name}\n"));
        repo.git(&["add", "side.txt"]);
        repo.git(&["commit", "-q", "-m", &format!("merge {name}")]);
    }
    assert_eq!(repo.git(&["log", "--format=%B%N", "-1", "main"]), "merge t4");
    assert_eq!(repo.git(&["cat-file", "commit", "main"]).matches("\nmergetag object ").count(), 1);
    repo.commit("b.txt", "after\n");
}

/// Writes the objects of one repository into another, with the IDs of that one in the place of the first.
struct Converter<'a> {
    from: &'a Repo<'a>,
    to: &'a Repo<'a>,
    ids: BTreeMap<String, String>,
}

impl Converter<'_> {
    fn object(&mut self, kind: &str, id: &str) -> String {
        if let Some(new) = self.ids.get(id) {
            return new.clone();
        }
        let raw = run(self.from.command(git_program()).args(["cat-file", kind, id]));
        let new = match kind {
            "tree" => {
                let (mut rest, mut new) = (&raw[..], Vec::new());
                while let Some(end) = rest.iter().position(|&b| b == 0) {
                    let kind = if rest.starts_with(b"40000 ") { "tree" } else { "blob" };
                    let target = self.object(kind, &to_hex(&rest[end + 1..end + 21]));
                    new.extend_from_slice(&rest[..=end]);
                    new.extend_from_slice(GitOid::from_hex_auto(&target).unwrap().as_bytes());
                    rest = &rest[end + 21..];
                }
                new
            }
            "commit" => {
                let text = String::from_utf8(raw).unwrap();
                let (header, message) = text.split_once("\n\n").unwrap();
                let mut lines: Vec<String> = header.lines().map(str::to_owned).collect();
                for line in &mut lines {
                    for (field, kind) in [("tree ", "tree"), ("parent ", "commit")] {
                        if let Some(id) = line.strip_prefix(field) {
                            *line = format!("{field}{}", self.object(kind, id));
                        }
                    }
                }
                format!("{}\n\n{message}", lines.join("\n")).into_bytes()
            }
            _ => raw,
        };
        let new = self.to.write_object(kind, &new);
        self.ids.insert(id.to_owned(), new.clone());
        new
    }
}

#[test]
fn a_commit_has_the_same_digest_with_ids_of_either_length() {
    let sandbox = Sandbox::new();
    let (short, long) = (sandbox.repo("short"), sandbox.repo_in("long", "sha256"));
    history(&short);
    // A stamp has IDs in it. It is left out of the digest, and in the other repository it is about nothing.
    short.git(&["update-ref", "HEAD", &short.stamped("HEAD")]);
    let mut converter = Converter { from: &short, to: &long, ids: BTreeMap::new() };
    let commits = short.git(&["rev-list", "--all"]);
    assert!(commits.lines().count() > 8);
    for commit in commits.lines() {
        let converted = converter.object("commit", commit);
        assert_eq!(long.digest(&converted), short.digest(commit), "{}", short.raw(commit));
    }
    let tip = converter.object("commit", &short.id("HEAD"));
    long.git(&["update-ref", "refs/heads/main", &tip]);
    assert_has(&long.bolt(&["check"]).ok(), &["stamp:      none"]);
    // The next one has a stamp again, which rests on the digests from before.
    let next = long.stamped(&long.git(&["commit-tree", "HEAD^{tree}", "-p", &tip, "-m", "next"]));
    assert_has(&long.raw(&next), &[&format!(" p={tip}:{}", short.digest("HEAD").text())]);
    long.bolt(&["check", "--strict", &next]).ok();
}

/// People convert with this today. It drops the stamps.
#[test]
fn export_and_import_keep_the_digests() {
    let sandbox = Sandbox::new();
    let (short, long) = (sandbox.repo("short"), sandbox.repo_in("long", "sha256"));
    short.commit("a.txt", "one\n");
    short.git(&["update-ref", "HEAD", &short.stamped("HEAD")]);
    short.git(&["checkout", "-q", "-b", "side"]);
    short.commit("b.txt", "side\n");
    short.git(&["checkout", "-q", "main"]);
    short.commit("c.txt", "main\n");
    short.git(&["merge", "-q", "--no-ff", "-m", "merge", "side"]);
    short.git(&["update-ref", "HEAD", &short.stamped("HEAD")]);
    let exported = run(short.command(git_program()).args(["fast-export", "--all"]));
    Said::by_with_input(long.command(git_program()).args(["fast-import", "--quiet"]), &exported).ok();
    for rev in ["main", "main^1", "main^2", "main~2"] {
        assert_eq!(long.digest(rev), short.digest(rev), "{rev}");
    }
    assert!(!long.raw(&long.id("main")).contains("bolt-links"));
}

/// Whether Git can convert by itself (`extensions.compatObjectFormat`). For that it has to be built with Rust,
/// which on Linux it is where our tests run.
fn converts(repo: &Repo<'_>) -> bool {
    repo.git(&["config", "core.repositoryFormatVersion", "1"]);
    repo.git(&["config", "extensions.compatObjectFormat", "sha256"]);
    let said = Said::by_with_input(repo.command(git_program()).args(["hash-object", "-w", "--stdin"]), b"x\n");
    let is_wanted = cfg!(target_os = "linux") && std::env::var_os("GIT_BOLT_TEST_OLD_GIT").is_none();
    assert!(said.code == Some(0) || !is_wanted, "these tests need a Git with Rust; GIT_BOLT_TEST_OLD_GIT=1 leaves some out: {}", said.err);
    said.code == Some(0)
}

#[test]
fn what_git_itself_converts_keeps_its_digest() {
    let sandbox = Sandbox::new();
    let (short, long) = (sandbox.repo("short"), sandbox.repo_in("long", "sha256"));
    if !converts(&short) {
        return;
    }
    history(&short);
    let to_long = |id: &str| short.git(&["rev-parse", "--output-object-format=sha256", id]);
    for line in short.git(&["rev-list", "--objects", "--all"]).lines() {
        let id = to_long(&line[..40]);
        let kind = short.git(&["cat-file", "-t", &id]);
        if kind != "tag" {
            assert_eq!(long.write_object(&kind, &run(short.command(git_program()).args(["cat-file", &kind, &id]))), id);
        }
    }
    let commits = short.git(&["rev-list", "--branches"]);
    for commit in commits.lines() {
        assert_eq!(long.digest(&to_long(commit)), short.digest(commit), "{}", short.raw(commit));
    }
    long.git(&["update-ref", "refs/heads/main", &to_long("main")]);
    long.git(&["fsck", "--strict"]);
}

/// In such a repository, Git refuses every commit with a header that it does not know. The commit stays as it
/// was, and both the hook and `git bolt doctor` say why.
#[test]
fn git_refuses_stamps_where_it_converts_and_we_say_so() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    if !converts(&repo) {
        return;
    }
    let head = repo.commit("a.txt", "one\n");
    assert_has(
        &repo.bolt(&["__hook-post-commit"]).fails(1),
        &["with extensions.compatObjectFormat set, Git refuses stamped commits, so this one stays as it is"],
    );
    assert_eq!(repo.id("HEAD"), head);
    if runs_configured_hooks() {
        repo.bolt(&["enable", "--local", "--stamp-commits"]).ok();
        assert_has(&repo.bolt(&["doctor"]).ok(), &["WARN The hooks are to stamp new commits, but Git refuses stamped ones in this repository"]);
    }
}
