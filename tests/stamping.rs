//! The hooks that stamp what was just committed, merged or rewritten. `tests/signing.rs` has the signed ones.

mod support;
use git_bolt::digest::Digest;
use support::*;

/// Runs a hook as Git does, in the repository.
fn hook(repo: &Repo<'_>, args: &[&str], input: &str) -> Said {
    Said::by_with_input(repo.command(BOLT).args(args), input.as_bytes())
}

/// Whether the hook gave the last commit a stamp, which has to be complete then.
#[track_caller]
fn stamps_head(repo: &Repo<'_>, args: &[&str], input: &str) -> bool {
    let before = repo.id("HEAD");
    let said = hook(repo, args, input);
    let after = repo.id("HEAD");
    if after != before {
        assert_has(&said.err, &[&format!("git-bolt: {} ({} {})", repo.digest("HEAD"), repo.format().as_str(), &after[..7])]);
        repo.bolt(&["check", "--strict"]).ok();
        assert_eq!(repo.digest(&before), repo.digest(&after));
    } else {
        assert_eq!(said.err, "");
    }
    said.ok();
    after != before
}

#[test]
fn a_new_commit_gets_a_stamp_once() {
    let sandbox = Sandbox::new();
    for format in ["sha1", "sha256"] {
        let repo = sandbox.repo_in(format, format);
        repo.commit("a.txt", "one\n");
        assert!(stamps_head(&repo, &["__hook-post-commit"], ""));
        assert!(!stamps_head(&repo, &["__hook-post-commit"], ""));
        repo.commit("a.txt", "two\n");
        assert!(stamps_head(&repo, &["__hook-post-commit"], ""));
        assert_eq!(repo.raw(&repo.id("HEAD")).matches(" p=").count(), 1);
        repo.git(&["fsck", "--strict"]);
        repo.git(&["checkout", "-q", "--detach"]);
        repo.commit("a.txt", "three\n");
        assert!(stamps_head(&repo, &["__hook-post-commit"], ""), "also without a branch");
        assert_has(&repo.git(&["reflog", "-1"]), &["git-bolt: stamp the commit"]);
    }
}

/// Git runs these after a real `commit`, `merge`, `rebase` and `commit --amend`.
#[test]
fn git_runs_the_hooks_and_gives_them_what_they_need() {
    if !runs_configured_hooks() {
        return;
    }
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.bolt(&["enable", "--local", "--stamp-commits"]).ok();
    let is_stamped = |what: &str| assert!(repo.bolt(&["check", "--strict"]).code == Some(0), "{what}");
    repo.commit("a.txt", "one\n");
    is_stamped("commit");
    repo.git(&["commit", "-q", "--amend", "-m", "amended"]);
    is_stamped("commit --amend");
    repo.git(&["checkout", "-q", "-b", "side"]);
    repo.commit("b.txt", "side\n");
    repo.commit("b.txt", "side again\n");
    repo.git(&["checkout", "-q", "main"]);
    repo.commit("c.txt", "main\n");
    repo.git(&["merge", "-q", "--no-ff", "-m", "merge", "side"]);
    is_stamped("merge");
    repo.git(&["checkout", "-q", "side"]);
    repo.git(&["rebase", "-q", "main~1"]);
    is_stamped("rebase");
    repo.bolt(&["verify"]).ok();
    repo.git(&["config", "bolt.missing", "error"]);
    repo.bolt(&["verify"]).ok();
}

#[test]
fn only_a_merge_that_was_made_here_gets_a_stamp() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("base.txt", "base\n");
    // The name is one that a reflog also has for another kind of merge.
    repo.git(&["checkout", "-q", "-b", "Fast-forward-x"]);
    repo.commit("side.txt", "side\n");
    repo.git(&["checkout", "-q", "main"]);
    repo.commit("main.txt", "main\n");
    repo.git(&["merge", "-q", "--no-ff", "-m", "merge", "Fast-forward-x"]);
    assert!(!stamps_head(&repo, &["__hook-post-merge", "1"], ""), "that is a merge with --squash");
    let plain = repo.id("HEAD");
    assert!(stamps_head(&repo, &["__hook-post-merge", "0"], ""));
    assert_eq!(repo.raw(&repo.id("HEAD")).matches(" p=").count(), 2);

    // Git has other words for a merge that needed only its index.
    repo.git(&["reset", "-q", "--hard", &format!("{plain}~1")]);
    repo.git(&["merge", "-q", "--no-ff", "-s", "resolve", "-m", "mine", "Fast-forward-x"]);
    assert_has(&repo.git(&["log", "-g", "-1", "--format=%gs", "HEAD"]), &[": In-index merge"]);
    assert!(stamps_head(&repo, &["__hook-post-merge", "0"], ""));

    // Somebody else's merge, which the branch was only moved to.
    repo.git(&["reset", "-q", "--hard", &format!("{plain}~1")]);
    repo.git(&["merge", "-q", "--ff-only", &plain]);
    assert!(!stamps_head(&repo, &["__hook-post-merge", "0"], ""));
    repo.git(&["reset", "-q", "--hard", &format!("{plain}~1")]);
    repo.git(&["merge", "-q", "--no-ff", "-m", "mine", "Fast-forward-x"]);
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    assert!(!stamps_head(&repo, &["__hook-post-merge", "0"], ""), "others have it");
    repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    std::fs::remove_dir_all(repo.join(".git/logs")).unwrap();
    assert_has(&hook(&repo, &["__hook-post-merge", "0"], "").err, &["gets no stamp, because there is no reflog"]);
    // One with a single parent is no merge, so there is nothing to say.
    repo.git(&["config", "core.logAllRefUpdates", "false"]);
    repo.commit("a.txt", "one\n");
    assert!(!stamps_head(&repo, &["__hook-post-merge", "0"], ""));
}

#[test]
fn a_rewritten_commit_gets_a_stamp_unless_others_have_it() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let head = repo.commit("a.txt", "one\n");
    let other = "1".repeat(40);
    let rewritten = |old: &str, new: &str| {
        let is_stamped = stamps_head(&repo, &["__hook-post-rewrite", "rebase"], &format!("{old} {new}\n"));
        repo.git(&["reset", "-q", "--hard", &head]);
        is_stamped
    };
    assert!(!rewritten(&head, &head), "it is what it was");
    assert!(!rewritten(&head, &other), "that is about another commit");
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    assert!(!rewritten(&other, &head), "others have it");
    repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    assert!(rewritten(&other, &head));
}

/// Nothing gets a stamp that would vouch for something wrong, or that cannot be complete.
#[test]
fn what_is_wrong_or_not_known_gets_no_stamp() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("a.txt", "one\n");
    let forged = repo.forged("HEAD");
    let above = repo.git(&["commit-tree", "HEAD^{tree}", "-p", &forged, "-m", "above"]);
    repo.git(&["update-ref", "HEAD", &above]);
    assert_has(&hook(&repo, &["__hook-post-commit"], "").fails(2), &[STATED, &forged]);
    assert_eq!(repo.id("HEAD"), above);

    let cut = sandbox.repo("cut");
    cut.commit("a.txt", "one\n");
    let shallow = cut.commit("a.txt", "two\n");
    std::fs::write(cut.join(".git/shallow"), format!("{shallow}\n")).unwrap();
    let head = cut.commit("a.txt", "three\n");
    assert_has(&hook(&cut, &["__hook-post-commit"], "").fails(1), &["the history before commit", "is missing (shallow clone)"]);
    assert_eq!(cut.id("HEAD"), head);
}

/// The digest in the name of a branch is that of its commit. A stamp does not change it, but it changes the
/// digests of earlier versions, which cover the line.
#[test]
fn a_branch_with_a_digest_in_its_name_stays_right() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("a.txt", "one\n");
    let digest: Digest = repo.digest("HEAD");
    repo.git(&["checkout", "-q", "-b", &format!("release+b3-{}", digest.text())]);
    assert!(stamps_head(&repo, &["__hook-post-commit"], ""));
    repo.git(&["checkout", "-q", "main"]);
    let old = repo.digest_as("HEAD", git_bolt::digest::Scope::Commit, git_bolt::digest::Format::H1);
    repo.git(&["checkout", "-q", "-b", &format!("old+blake3-{}", old.text())]);
    let before = repo.id("HEAD");
    assert_has(&hook(&repo, &["__hook-post-commit"], "").fails(2), &[STATED, "the stamped commit does not fit the name of ref refs/heads/old+blake3-"]);
    assert_eq!(repo.id("HEAD"), before);
}

/// Git names the repository when it runs a hook from somewhere else: a bare one with its files elsewhere,
/// for example. The one that is around the current directory is not touched.
#[test]
fn the_repository_is_the_one_that_git_names() {
    let sandbox = Sandbox::new();
    let around = sandbox.repo("around");
    let outer = around.commit("outer.txt", "outer\n");
    let other = sandbox.repo_in("other", "sha256");
    let before = other.commit("f.txt", "data\n");
    Said::by(around.command(BOLT).env("GIT_DIR", other.join(".git")).arg("__hook-post-commit")).ok();
    assert_ne!(other.id("HEAD"), before);
    other.bolt(&["check", "--strict"]).ok();

    let (files, dir) = (around.join("nested"), sandbox.root.join("dot.git"));
    std::fs::create_dir(&files).unwrap();
    std::fs::write(files.join("rc"), "export A=1\n").unwrap();
    sandbox.git(&sandbox.root, &["init", "-q", "--bare", "dot.git"]).ok();
    let elsewhere = ["--git-dir", dir.to_str().unwrap(), "--work-tree", files.to_str().unwrap()];
    for args in [&["add", "rc"][..], &["commit", "-q", "-m", "dotfile"]] {
        sandbox.git(&files, &[&elsewhere, args].concat()).ok();
    }
    Said::by(sandbox.command(BOLT, &files).env("GIT_DIR", &dir).env("GIT_WORK_TREE", &files).arg("__hook-post-commit")).ok();
    sandbox.bolt(&dir, &["check", "--strict"]).ok();
    assert_eq!(around.id("HEAD"), outer);
}

/// Another program can move the branch while the stamped copy is made. What it was moved to must not be lost.
#[cfg(unix)]
#[test]
fn a_branch_that_was_moved_meanwhile_is_left_alone() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("a.txt", "one\n");
    let other = repo.git(&["commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "from another program"]);
    let real = git_program();
    let moves = format!("'{0}' -C '{1}' update-ref refs/heads/main {other}", real.display(), repo.display());
    let text = format!("case \"$*\" in *'update-ref --no-deref -m git-bolt'*) {moves};; esac\nexec '{}' \"$@\"", real.display());
    let git = script(&sandbox.root.join("git"), &text);
    let said = Said::by(repo.command(BOLT).env("GIT_BOLT_REAL_GIT", git).arg("__hook-post-commit")).fails(1);
    assert_has(&said, &["the stamped commit is not in use, because git update-ref failed: "]);
    assert_eq!(repo.id("HEAD"), other);
}
