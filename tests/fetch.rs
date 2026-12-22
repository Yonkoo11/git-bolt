//! `git bolt fetch`: nothing is written to a ref before it is verified, with every Git that is here.
#![cfg(unix)]

mod support;
use git_bolt::git::ObjKind;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use support::*;

/// A repository to fetch from, and a clone of it as it was with one commit, for one Git.
struct Pair<'a> {
    git: PathBuf,
    up: Repo<'a>,
    down: Repo<'a>,
}

impl<'a> Pair<'a> {
    fn new(sandbox: &'a Sandbox, git: &Path, name: &str) -> Self {
        let up = sandbox.repo(&format!("{name}-up"));
        up.commit("file", "one");
        let down = sandbox.clone_of(&format!("{name}-up"), &format!("{name}-down"));
        fs::create_dir_all(sandbox.root.join("tmp")).unwrap();
        Self { git: git.to_owned(), up, down }
    }

    /// Runs git-bolt in the clone with the Git of this pair.
    fn bolt(&self, args: &[&str]) -> Said {
        let tmp = self.down.sandbox.root.join("tmp");
        let said = Said::by(self.down.command(BOLT).env("GIT_BOLT_REAL_GIT", &self.git).env("TMPDIR", &tmp).args(args));
        assert_eq!(fs::read_dir(tmp).unwrap().count(), 0, "{args:?} left something in TMPDIR");
        said
    }

    fn at(&self, name: &str) -> Option<String> {
        let said = self.down.try_git(&["rev-parse", "--verify", "-q", name]);
        (said.code == Some(0)).then(|| said.out.trim().to_owned())
    }

    /// Whether the clone has a record of this commit, as it is in the other repository.
    fn is_recorded(&self, commit: &str) -> bool {
        self.down.is_recorded(ObjKind::Commit, commit, self.up.digest(commit).bytes)
    }

    fn fetch_head(&self) -> PathBuf {
        self.down.join(".git/FETCH_HEAD")
    }

    fn tag(&self, name: &str, digest: &str) {
        self.up.git(&["tag", "-a", name, "-m", &format!("{name}\n\nBolt-Commit: {digest}")]);
    }
}

/// The Git that is used, and the one of the system if that is another.
fn gits() -> Vec<PathBuf> {
    let mut gits = vec![git_program()];
    let system = PathBuf::from("/usr/bin/git");
    let works = || Command::new(&system).arg("version").output().is_ok_and(|out| out.status.success());
    if fs::canonicalize(&system).is_ok_and(|path| path != fs::canonicalize(&gits[0]).unwrap()) && works() {
        gits.push(system);
    }
    gits
}

#[test]
fn what_is_fetched_is_verified_and_recorded() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        let pair = Pair::new(&sandbox, git, &n.to_string());
        let symbolic = || pair.down.git(&["symbolic-ref", "refs/remotes/origin/HEAD"]);
        assert_eq!(symbolic(), "refs/remotes/origin/main");
        let two = pair.up.commit("file", "two");
        assert_has(&pair.bolt(&["fetch"]).ok(), &["git-bolt fetch: OK"]);
        assert!(pair.at("origin/main") == Some(two.clone()) && pair.is_recorded(&two));
        assert_eq!(symbolic(), "refs/remotes/origin/main");
        assert_has(&pair.bolt(&["fetch"]).ok(), &["git-bolt fetch: OK"]);

        // Only into FETCH_HEAD, and with arguments after `--`.
        pair.up.git(&["checkout", "-q", "-b", "request"]);
        let three = pair.up.commit("file", "three");
        pair.up.git(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
        pair.bolt(&["fetch", "--quiet", "--", "origin", &three]).ok();
        assert!(pair.at("FETCH_HEAD") == Some(three.clone()) && pair.is_recorded(&three));

        // What Git does not accept, and what is not there, fails as with Git.
        for args in [&["fetch", "--no-such-option"][..], &["fetch", "nowhere"], &["fetch", "origin", "nothing"]] {
            assert_has(&pair.bolt(args).fails(1), &["git fetch failed ("]);
        }
        assert_has(&pair.bolt(&["fetch", "--help"]).ok(), &["usage: git bolt fetch"]);
    }
}

#[test]
fn a_ref_to_something_wrong_is_never_written() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        // A tag that states another digest. The branch may come through: nothing is wrong with it.
        let pair = Pair::new(&sandbox, git, &format!("tag-{n}"));
        let two = pair.up.commit("file", "two");
        pair.tag("v-forged", &wrong_digest());
        let said = pair.bolt(&["fetch", "origin", "--tags"]).fails(2);
        assert_has(&said, &["v-forged", "this fetch was refused"]);
        assert_eq!(said.matches(STATED).count(), 1, "{said}");
        assert!(pair.at("refs/tags/v-forged").is_none() && !pair.fetch_head().exists());
        assert_eq!(pair.is_recorded(&two), pair.at("origin/main") == Some(two), "recorded only if it was accepted");

        // Something else was recorded for the commit, so no ref to it is written, whichever is asked for.
        let pair = Pair::new(&sandbox, git, &format!("record-{n}"));
        pair.down.record(ObjKind::Commit, &pair.up.commit("file", "two"), [7; 32]);
        let before = pair.down.refs();
        for args in [&["fetch"][..], &["fetch", "origin", "main:refs/heads/fetched"], &["fetch", "--all"], &["fetch", "--force", "origin", "main:copy"]] {
            assert_eq!(pair.bolt(args).fails(2).matches(RECORDED).count(), 1, "{args:?}");
            assert_eq!(pair.down.refs(), before, "{args:?}");
            assert!(!pair.fetch_head().exists());
        }
        // No ref, so the hook has nothing to see, and FETCH_HEAD is what is verified.
        let said = pair.bolt(&["fetch", "--refmap=", "origin", "main"]).fails(2);
        assert!(said.contains(RECORDED) && !said.contains("Git did not run the check"), "{said}");
        assert!(pair.down.refs() == before && !pair.fetch_head().exists());
    }
}

/// `git bolt fetch` is what the user typed, so nothing that is about the hooks is about it: not a setting
/// that turns them off (since Git 2.98 that is also about a hook in a directory), nor `bolt.ignorePaths`,
/// nor the hooks that are configured, or in the directory of the repository.
#[test]
fn settings_about_hooks_are_not_about_git_bolt_fetch() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        let pair = Pair::new(&sandbox, git, &n.to_string());
        pair.down.record(ObjKind::Commit, &pair.up.commit("file", "two"), [7; 32]);
        script(&pair.down.join(".git/hooks/reference-transaction"), "echo ran >> own-hook");
        if runs_configured_hooks() {
            pair.down.bolt(&["enable", "--local"]).ok();
        }
        pair.down.git(&["config", "--global", "hook.reference-transaction.enabled", "false"]);
        pair.down.git(&["config", "--global", "bolt.ignorePaths", sandbox.root.to_str().unwrap()]);
        let _ = fs::remove_file(pair.down.join("own-hook"));
        let before = pair.down.refs();
        assert_eq!(pair.bolt(&["fetch"]).fails(2).matches(RECORDED).count(), 1);
        assert!(pair.down.refs() == before && !pair.down.join("own-hook").exists());
        fs::remove_file(sandbox.home().join(".gitconfig")).unwrap();
    }
}

/// The history that was missing comes with the fetch, and then a digest of it can be compared.
#[test]
fn a_shallow_clone_gets_the_rest_of_its_history() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        let mut pair = Pair::new(&sandbox, git, &n.to_string());
        let two = pair.up.commit("file", "two");
        let url = format!("file://{}", pair.up.display());
        sandbox.git(&sandbox.root, &["clone", "-q", "--depth=1", &url, &format!("{n}-cut")]).ok();
        pair.down = sandbox.at(&format!("{n}-cut"));
        pair.up.git(&["tag", &format!("v2+b3-{}", pair.up.digest("HEAD").text())]);
        assert_has(&pair.bolt(&["fetch", "--tags"]).fails(1), &["the history before commit "]);
        pair.bolt(&["fetch", "--tags", "--unshallow"]).ok();
        assert!(pair.is_recorded(&two));
    }
}

/// What a submodule fetches would not be verified, so it is not fetched, whatever Git would do.
#[test]
fn submodules_are_left_as_they_are() {
    let sandbox = Sandbox::new();
    sandbox.git(&sandbox.root, &["config", "--global", "protocol.file.allow", "always"]).ok();
    sandbox.git(&sandbox.root, &["config", "--global", "fetch.recurseSubmodules", "true"]).ok();
    for (n, git) in gits().iter().enumerate() {
        let library = sandbox.repo(&format!("{n}-library"));
        library.commit("lib", "one");
        let pair = Pair::new(&sandbox, git, &n.to_string());
        pair.up.git(&["submodule", "add", "-q", library.to_str().unwrap(), "lib"]);
        pair.up.commit_all("with a submodule");
        pair.down.git(&["pull", "-q"]);
        pair.down.git(&["submodule", "update", "-q", "--init"]);
        let two = library.commit("lib", "two");
        let submodule = Repo { sandbox: &sandbox, dir: pair.down.join("lib") };
        let before = submodule.refs();
        pair.bolt(&["fetch"]).ok();
        pair.bolt(&["fetch", "--recurse-submodules"]).ok();
        assert_eq!(submodule.refs(), before);
        pair.down.git(&["fetch"]);
        assert_eq!(submodule.id("origin/main"), two, "this is about something that Git would fetch");
    }
}

#[test]
fn with_verify_sig_a_tag_that_states_a_digest_needs_a_good_signature() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        let pair = Pair::new(&sandbox, git, &n.to_string());
        pair.up.commit("file", "two");
        pair.up.git(&["tag", "-a", "plain", "-m", "states nothing"]);
        pair.bolt(&["fetch", "--verify-sig", "--tags"]).ok();
        assert!(pair.at("refs/tags/plain").is_some());
        pair.tag("unsigned", &pair.up.digest("HEAD").to_string());
        assert_has(&pair.bolt(&["fetch", "--tags", "--verify-sig"]).fails(1), &["it is not signed"]);
        assert!(pair.at("refs/tags/unsigned").is_none());
        // Git can also fetch it without a tag of that name, and then `git merge FETCH_HEAD` takes it.
        assert_has(&pair.bolt(&["fetch", "--verify-sig", "origin", "refs/tags/unsigned"]).fails(1), &["tag unsigned: it is not signed"]);
        pair.bolt(&["fetch", "--tags"]).ok();
        assert!(pair.at("refs/tags/unsigned").is_some());
    }
}

/// If Git does not run the hook, what it wrote is verified afterwards, and the user is told.
#[test]
fn a_git_that_does_not_run_the_hook_is_noticed() {
    let sandbox = Sandbox::new();
    let real = git_program();
    let text = format!("case \"$*\" in *core.hooksPath=*) set -- fetch origin --tags;; esac\nexec '{}' \"$@\"", real.display());
    let pair = Pair::new(&sandbox, &script(&sandbox.root.join("old-git"), &text), "old");
    pair.up.commit("file", "two");
    let said = pair.bolt(&["fetch"]);
    assert_has(&said.err, &["warning: Git did not run the check before it wrote the refs"]);
    said.ok();
    let said = pair.bolt(&["fetch"]);
    assert!(!said.err.contains("warning"), "nothing was written: {}", said.err);
    said.ok();
    pair.up.commit("file", "three");
    pair.tag("v-forged", &wrong_digest());
    assert_has(&pair.bolt(&["fetch"]).fails(2), &[STATED, "These refs have changed: refs/remotes/origin/HEAD, refs/remotes/origin/main, refs/tags/v-forged"]);
    assert!(!pair.fetch_head().exists());
}

/// `bolt.missing` is about what comes from elsewhere, and with `git bolt fetch` that is all of it,
/// whichever ref it is written to. A hook cannot know that of a local branch.
#[test]
fn an_unstamped_commit_is_refused_on_every_ref_if_it_has_to_be_stamped() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        let pair = Pair::new(&sandbox, git, &n.to_string());
        pair.up.commit("file", "two");
        let before = pair.down.refs();
        pair.down.git(&["config", "bolt.missing", "error"]);
        for args in [&["fetch"][..], &["fetch", "origin", "main:local"], &["fetch", "origin", "main:refs/notes/x"], &["fetch", "--refmap=", "origin", "main"]] {
            assert_has(&pair.bolt(args).fails(1), &["has no stamp (bolt.missing=error)"]);
            assert!(pair.down.refs() == before && !pair.fetch_head().exists(), "{args:?}");
        }
        pair.down.git(&["config", "bolt.missing", "warn"]);
        let said = pair.bolt(&["fetch", "origin", "main:local"]);
        assert_has(&said.err, &["warning: the commit of ref refs/heads/local has no stamp"]);
        said.ok();
    }
}

/// Without a place to write it to, what is fetched is only in `FETCH_HEAD`, with the name that it has over there. A digest
/// in that name was announced, so it has to be right, whatever the server has under it now.
#[test]
fn a_digest_in_a_name_counts_also_if_only_fetch_head_has_it() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        let pair = Pair::new(&sandbox, git, &n.to_string());
        let one = pair.up.digest("HEAD");
        // With its URL, Git writes no remote branch either.
        let url = pair.up.to_str().unwrap();
        let named = |kind: &str| format!("refs/{kind}/v1+b3-{}", one.text());
        for kind in ["tags", "heads", "remotes/x", "changes/1"] {
            pair.up.git(&["update-ref", &named(kind), "HEAD"]);
            pair.bolt(&["fetch", "--no-tags", url, &named(kind)]).ok();
            assert_eq!(pair.at("FETCH_HEAD"), Some(pair.up.id("HEAD")));
        }
        pair.up.commit("file", "two");
        for kind in ["tags", "heads", "remotes/x", "changes/1"] {
            pair.up.git(&["update-ref", &named(kind), "HEAD"]);
            let wrong = format!("ref {} in FETCH_HEAD: its name: commit {} should have {one}, but has ", named(kind), pair.up.id("HEAD"));
            assert_has(&pair.bolt(&["fetch", "--no-tags", url, &named(kind)]).fails(2), &[STATED, &wrong]);
            assert!(!pair.fetch_head().exists());
            // `git fetch` alone verifies nothing then, but `git bolt verify` does.
            pair.down.git(&["fetch", "--no-tags", url, &named(kind)]);
            assert_has(&pair.bolt(&["verify"]).fails(2), &[STATED, &wrong]);
        }
        pair.down.git(&["fetch", "origin"]);
        // A tag that has another name in itself, and one without a signature.
        pair.tag("v3", &pair.up.digest("HEAD").to_string());
        pair.up.git(&["update-ref", "refs/tags/v4", "refs/tags/v3"]);
        assert_has(&pair.bolt(&["fetch", "--no-tags", "origin", "refs/tags/v4"]).fails(1), &["ref refs/tags/v4 in FETCH_HEAD: tag rename mismatch"]);
        pair.bolt(&["fetch", "--no-tags", "origin", "refs/tags/v3"]).ok();
        let right = format!("refs/tags/v2+b3-{}", pair.up.digest("HEAD").text());
        pair.up.git(&["update-ref", &right, "HEAD"]);
        assert_has(&pair.bolt(&["fetch", "--verify-sig", "--no-tags", "origin", &right]).fails(1), &["it is not signed"]);
        pair.bolt(&["fetch", "--no-tags", "origin", &right]).ok();
    }
}

/// `git bolt verify` asks for a stamp of what is in `FETCH_HEAD`, as it does for a remote branch.
#[test]
fn what_is_in_fetch_head_is_no_local_work() {
    let sandbox = Sandbox::new();
    let pair = Pair::new(&sandbox, &git_program(), "x");
    pair.up.commit("file", "two");
    let url = pair.up.to_str().unwrap().to_owned();
    pair.down.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    pair.down.git(&["update-ref", "--no-deref", "-d", "refs/remotes/origin/HEAD"]);
    pair.down.git(&["config", "bolt.missing", "error"]);
    pair.bolt(&["verify"]).ok();
    for (args, name) in [(&["fetch", "-q", &url, "main"][..], "ref refs/heads/main in FETCH_HEAD"), (&["fetch", "-q", &url], "ref FETCH_HEAD")] {
        pair.down.git(args);
        assert_has(&pair.bolt(&["verify"]).fails(1), &[&format!("the commit of {name} has no stamp (bolt.missing=error)")]);
    }
    // A warning is given also when something else is wrong.
    pair.down.git(&["config", "bolt.missing", "warn"]);
    pair.down.git(&["update-ref", "refs/tags/v1+b3-short", "HEAD"]);
    assert_has(&pair.bolt(&["verify"]).fails(1), &["git-bolt: warning: the commit of ref FETCH_HEAD has no stamp\n", "malformed digest in the name"]);
}

/// Then `FETCH_HEAD` is from an earlier fetch, and that is no reason to delete it.
#[test]
fn a_fetch_that_leaves_fetch_head_alone_leaves_it_alone() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        let pair = Pair::new(&sandbox, git, &n.to_string());
        pair.bolt(&["fetch", "-q", "origin", "main"]).ok();
        let before = fs::read(pair.fetch_head()).unwrap();
        pair.up.commit("file", "two");
        pair.tag("v-forged", &wrong_digest());
        for option in ["--no-write-fetch-head", "--no-write-f"] {
            assert_has(&pair.bolt(&["fetch", option, "origin", "--tags"]).fails(2), &["v-forged", "Nothing of it is in FETCH_HEAD."]);
            assert_eq!(fs::read(pair.fetch_head()).unwrap(), before, "{option}");
        }
        pair.bolt(&["fetch", "--no-write-fetch-head", "--write-fetch-head", "origin", "--tags"]).fails(2);
        assert!(!pair.fetch_head().exists());
    }
}
