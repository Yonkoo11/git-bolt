//! What a stamp says about a commit, and what `git bolt check` and `verify` make of it.

mod support;
use git_bolt::base32;
use git_bolt::chain::{Record, Stamp, Verifier, add_record};
use git_bolt::digest::{Digest, Format, Scope};
use git_bolt::git::GitOid;
use std::fs;
use support::*;

const WHO: &str = "author A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000";

/// A repository without files, in which commits are written as they are.
struct Raw<'a> {
    repo: Repo<'a>,
    tree: String,
    /// The digest of a directory without files.
    empty: String,
}

impl<'a> Raw<'a> {
    fn new(sandbox: &'a Sandbox, format: &str) -> Self {
        let repo = sandbox.repo_in(format, format);
        let tree = repo.write_object("tree", b"");
        let raw = Self { repo, tree, empty: String::new() };
        let root = raw.commit(&[], "", "root\n");
        let empty = raw.repo.digest_as(&root, Scope::Tree, Format::B31).text();
        Self { empty, ..raw }
    }

    /// A commit with these fields after `committer`.
    fn commit(&self, parents: &[&str], fields: &str, message: &str) -> String {
        let parents: String = parents.iter().map(|parent| format!("parent {parent}\n")).collect();
        let fields = if fields.is_empty() { String::new() } else { format!("{fields}\n") };
        self.repo.write_object("commit", format!("tree {}\n{parents}{WHO}\n{fields}\n{message}", self.tree).as_bytes())
    }

    /// The line of a stamp for the empty directory and these parents.
    fn line(&self, parents: &[&str]) -> String {
        let parents: String = parents.iter().map(|parent| format!(" p={parent}:{}", self.repo.digest(parent).text())).collect();
        format!("bolt-links b31 {} t={}:{}{parents}", self.repo.format().as_str(), self.tree, self.empty)
    }

    /// The stamp of a commit in which nothing is wrong.
    #[track_caller]
    fn stamp(&self, commit: &str) -> String {
        let json = self.repo.bolt(&["check", "--json", commit]).ok();
        json.lines().find_map(|line| line.trim().strip_prefix(r#""stamp": "#)).unwrap().trim_matches(['"', ',']).to_owned()
    }
}

#[test]
fn a_stamp_is_one_line_and_does_not_change_the_digest() {
    let sandbox = Sandbox::new();
    for format in ["sha1", "sha256"] {
        let raw = Raw::new(&sandbox, format);
        let root = raw.commit(&[], "", "root\n");
        let stamped = raw.repo.stamped(&root);
        assert_eq!(raw.repo.raw(&stamped), format!("tree {}\n{WHO}\n{}\n\nroot\n", raw.tree, raw.line(&[])));
        assert_eq!(raw.repo.stamped(&stamped), stamped, "it has one already");
        assert_eq!(raw.repo.digest(&stamped), raw.repo.digest(&root));
        // By its definition in SPEC.md, §3.2 and §3.3.
        let canonical = |lines: &str| git_bolt::canonical::hash_with_context("git-bolt 2026-12-21 commit b31", lines.as_bytes());
        let empty = git_bolt::canonical::hash_with_context("git-bolt 2026-11-28 directory", b"");
        assert_eq!(raw.empty, base32::encode(&empty, 1));
        let hex = git_bolt::hex::to_hex;
        let digest = canonical(&format!("tree {}\n{WHO}\n\nroot\n", hex(&empty)));
        assert_eq!(raw.repo.digest(&root), Digest::new(digest));

        // The body has no line end, there are other fields, and one parent is there twice.
        let (b, c) = (raw.commit(&[], "", "b"), raw.commit(&[], "", "c"));
        let fields = "custom kept\n goes on\nbolt-links other kept";
        let parents = [b.as_str(), &stamped, &c, &b];
        let merge = raw.repo.stamped(&raw.commit(&parents, fields, "no line end"));
        let lines: String = parents.iter().map(|parent| format!("parent {parent}\n")).collect();
        assert_eq!(raw.repo.raw(&merge), format!("tree {}\n{lines}{WHO}\n{}\n{fields}\n\nno line end", raw.tree, raw.line(&parents)));
        let lines: String = parents.iter().map(|parent| format!("parent {}\n", hex(&raw.repo.digest(parent).bytes))).collect();
        let digest = canonical(&format!("tree {}\n{lines}{WHO}\ncustom kept\n goes on\n\nno line end", hex(&empty)));
        assert_eq!((raw.repo.digest(&merge), raw.stamp(&merge)), (Digest::new(digest), "verified".to_owned()));
    }
}

/// A rebase without our hooks copies the line onto a commit with another directory or other parents. What
/// it says about those is then not about this commit, and nobody can hold it against anything.
#[test]
fn a_copied_line_counts_only_for_what_the_commit_has() {
    let sandbox = Sandbox::new();
    for format in ["sha1", "sha256"] {
        let raw = Raw::new(&sandbox, format);
        let (a, b) = (raw.commit(&[], "", "a"), raw.commit(&[], "", "b"));
        let (one, two) = (raw.line(&[&a]), raw.line(&[&a, &b]));
        assert_eq!(raw.stamp(&raw.commit(&[&a, &b], &two, "merge")), "verified");
        let wrong = base32::encode(&[0; 32], 1);
        for (parents, line) in [
            (vec![&b], one.clone()),
            (vec![&a], two.clone()),
            (vec![&b, &a], two.clone()),
            (vec![&a, &b], one.clone()),
            (vec![], one.clone()),
            // What it says about another directory or another parent is not looked at.
            (vec![&b], one.replace(raw.repo.digest(&a).text().as_str(), &wrong)),
            (vec![&a], one.replacen(&raw.tree, &"3".repeat(raw.tree.len()), 1).replacen(&raw.empty, &wrong, 1)),
        ] {
            let copy = raw.commit(&parents.iter().map(|parent| parent.as_str()).collect::<Vec<_>>(), &line, "copy");
            assert_eq!(raw.stamp(&copy), "copied", "{line}");
            raw.repo.bolt(&["check", "--strict", &copy]).fails(1);
            let fixed = raw.repo.stamped(&copy);
            assert_eq!((raw.stamp(&fixed), raw.repo.raw(&fixed).matches("bolt-links ").count()), ("verified".to_owned(), 1));
            assert_eq!(raw.stamp(&raw.repo.stamped(&raw.commit(&[&copy], "", "above it"))), "verified");
        }
        // But what it says about its own parent has to be right, whatever directory it names.
        let false_parent = one.replacen(&raw.tree, &"4".repeat(raw.tree.len()), 1).replace(raw.repo.digest(&a).text().as_str(), &wrong);
        let liar = raw.commit(&[&a], &false_parent, "liar");
        assert_has(&raw.repo.bolt(&["check", &liar]).fails(2), &[STATED, &format!("the stamp of commit {liar} says b3:{wrong} for its parent {a}")]);
        assert_eq!(raw.stamp(&raw.commit(&[&a], "", "a sibling of it")), "none");

        // Records in other formats are named, and not looked at.
        let (this, other) = if format == "sha1" { ("sha1", "sha256") } else { ("sha256", "sha1") };
        let id = "f".repeat(if this == "sha1" { 64 } else { 40 });
        let line = format!("bolt-links b31 {other} t={id}:{wrong}");
        assert_eq!(raw.stamp(&raw.commit(&[], &line, "converted")), "none");
        assert_eq!(raw.stamp(&raw.commit(&[], &format!("{line}\n{}", raw.line(&[])), "both")), "verified");
        let old = raw.commit(&[], "bolt-links future x\nbolt-tree sha3 y\nbolt-tree blake3 z", "old");
        let said = raw.repo.bolt(&["check", &old]).ok();
        assert_has(&said, &["; 1 commit, 0 with a complete stamp\n  stamp:      none; in other formats, not checked: blake3, future"]);
        assert_eq!(raw.repo.digest(&old), raw.repo.digest(&raw.commit(&[], "", "old")));
    }
}

/// The digest in a stamp is never used in place of a computed one, wherever in the history it is wrong.
#[test]
fn a_false_stamp_is_found_wherever_it_is() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("a.txt", "one\n");
    let forged = repo.forged(&repo.commit("a.txt", "two\n"));
    let tree = repo.id("HEAD^{tree}");
    // A commit without a stamp above it, and one whose stamp gives the right digest for its own directory.
    let above = repo.git(&["commit-tree", &tree, "-p", &forged, "-m", "above"]);
    let digests = |what: &str| format!("{what}:{}", repo.digest_as("HEAD", Scope::Tree, Format::B31).text());
    let signed_off =
        format!("tree {tree}\nparent {forged}\n{WHO}\nbolt-links b31 sha1 t={} p={forged}:{}\n\nx\n", digests(&tree), wrong_digest()[3..].to_owned());
    let signed_off = repo.write_object("commit", signed_off.as_bytes());
    for commit in [&forged, &above, &signed_off] {
        for args in [
            &["check", commit][..],
            &["id", commit],
            &["tag", "v1", commit, "--unsigned"],
            &["tag", "v1", commit, "--format"],
            &["tag", "v1", commit, "--lightweight"],
        ] {
            assert_has(&repo.bolt(args).fails(2), &[STATED, &format!("the stamp of commit {forged} says ")]);
        }
        let said = repo.bolt(&["check", "--expect", &wrong_digest(), commit]).fails(2);
        assert!(said.contains(&format!("the stamp of commit {forged}")), "{said}");
    }
    assert_eq!(repo.git(&["tag"]), "");
    // The digest of the files needs no history, and has nothing to do with the stamp of a parent.
    repo.bolt(&["id", "--tree", &above]).ok();
    // The other object was put in the place of the one that was stamped.
    let stamped = repo.raw(&repo.stamped("HEAD"));
    repo.write("a.txt", "EVIL\n");
    repo.git(&["add", "."]);
    let evil = repo.write_object("commit", stamped.replace(&tree, &repo.git(&["write-tree"])).as_bytes());
    assert_has(&repo.bolt(&["check", &evil]).fails(2), &[STATED, " for its directory "]);

    // And every ref that leads to it is named.
    for name in ["refs/heads/above", "refs/tags/light", "refs/notes/x"] {
        repo.git(&["update-ref", name, &above]);
    }
    let said = repo.bolt(&["verify"]).fails(2);
    assert_has(&said, &["ref refs/heads/above: ", "ref refs/tags/light: ", "ref refs/notes/x: "]);
    assert!(!said.contains("refs/heads/main") && !repo.join(".git/bolt-notebook").exists(), "nothing is recorded: {said}");
}

#[test]
fn a_wrong_statement_about_one_commit_is_not_held_against_it_later() {
    let sandbox = Sandbox::new();
    let raw = Raw::new(&sandbox, "sha1");
    let root = raw.commit(&[], "", "root");
    let liar = raw.commit(&[&root], &raw.line(&[&root]).replace(raw.repo.digest(&root).text().as_str(), &base32::encode(&[0; 32], 1)), "liar");
    let honest = raw.commit(&[&root], "", "honest");
    let id = |hex: &str| GitOid::from_hex_auto(hex).unwrap();
    for order in [[&liar, &honest], [&honest, &liar]] {
        let mut repo = raw.repo.open();
        let mut verifier = Verifier::new(&mut repo, false);
        for commit in order {
            assert_eq!(verifier.commit(&id(commit)).is_err(), commit == &liar);
        }
        assert!(verifier.check(&id(&honest), Scope::Commit, Digest::new([1; 32])).is_err());
        assert_eq!(verifier.commit(&id(&honest)).unwrap().stamp, Stamp::None);
        assert!(verifier.commit(&id(&raw.commit(&[&liar], "", "above"))).is_err());
        assert!(verifier.commit(&GitOid::Sha256([1; 32])).is_err());
    }
}

/// `SPEC.md §4.2`: where the line goes, and what it takes the place of.
#[test]
fn the_line_goes_behind_the_committer_and_replaces_those_of_earlier_versions() {
    let tree = GitOid::Sha1([0x11; 20]);
    let record = Record::new((tree, [2; 32]), vec![]).unwrap();
    let (first, line) = (format!("tree {}\nauthor A <a@e> 1 +0000\n", tree.to_hex()), record.encode());
    let add = |rest: &str| add_record(format!("{first}{rest}").as_bytes(), &record).map(|raw| String::from_utf8(raw).unwrap());
    let ours = format!(
        "bolt-tree blake3 {} {}\nbolt-gitlink blake3 x y\nbolt-links blake3-v3 sha1 t=x:y\n{}\n",
        tree.to_hex(),
        "3".repeat(64),
        line.replace("t=", "t=0")
    );
    let others = "bolt-tree sha3 x\nsignet-tree y\nbolt-links b31x z\nencoding e";
    assert_eq!(
        add(&format!("committer A <a@e> 1 +0000\n goes on\n{others}\n\nmessage\n")).unwrap(),
        format!("{first}committer A <a@e> 1 +0000\n goes on\n{line}\n{others}\n\nmessage\n")
    );
    let replaced = format!("committer A <a@e> 1 +0000\n{}{others}\n\nmessage\n", ours.replace(&line.replace("t=", "t=0"), &line));
    assert_eq!(add(&replaced).unwrap(), format!("{first}committer A <a@e> 1 +0000\n{line}\n{others}\n\nmessage\n"));
    // Without a message, the header still ends in one line end.
    assert_eq!(add("committer A <a@e> 1 +0000\n").unwrap(), format!("{first}committer A <a@e> 1 +0000\n{line}\n"));
    for wrong in [
        "committer A <a@e> 1 +0000",
        "encoding e\n\nno committer",
        "committer A <a@e> 1 +0000\ngpgsig x\n\nsigned",
        "committer A <a@e> 1 +0000\ngpgsig-sha256 x\n\nsigned",
    ] {
        assert!(add(wrong).is_err(), "{wrong:?}");
    }
    let of_another = Record::new((GitOid::Sha1([9; 20]), [2; 32]), vec![]).unwrap();
    assert!(add_record(format!("{first}committer A <a@e> 1 +0000\n\nm").as_bytes(), &of_another).is_err());
    let parent = GitOid::Sha1([5; 20]);
    assert!(Record::new((tree, [2; 32]), vec![(tree, [2; 32])]).is_err(), "a directory is no parent");
    assert!(Record::new((tree, [2; 32]), vec![(parent, [3; 32]), (parent, [4; 32])]).is_err(), "one parent with two digests");
    assert!(Record::new((tree, [2; 32]), vec![(GitOid::Sha256([5; 32]), [3; 32])]).is_err());
}

/// A part of the history is missing: the digest of what comes after it is not known, everything that can be
/// checked is, and a file that is missing for another reason is an error all the same.
#[test]
fn a_shallow_clone_says_what_it_cannot_know() {
    let sandbox = Sandbox::new();
    let source = sandbox.repo("source");
    source.commit("a.txt", "one\n");
    let cut = source.commit("a.txt", "two\n");
    let tip = source.stamped(&source.commit("a.txt", "three\n"));
    source.git(&["update-ref", "refs/heads/main", &tip]);
    sandbox.git(&sandbox.root, &["clone", "-q", "--depth=2", &format!("file://{}", source.display()), "clone"]).ok();
    let repo = sandbox.at("clone");

    let said = repo.bolt(&["check"]).ok();
    assert_has(
        &said,
        &[
            &format!("commit {tip} (HEAD)"),
            "digest:     none, because a part of the history is missing here",
            &format!("history:    the parents of {cut} are missing; 2 commits, 0 with a complete stamp"),
            "stamp:      right as far as it can be checked",
        ],
    );
    let json = repo.bolt(&["check", "--json"]).ok();
    assert_has(&json, &[r#""digest": null"#, r#""stamp": "partial""#, &format!(r#""history_ends_at": "{cut}""#)]);
    repo.bolt(&["verify"]).ok();
    for args in [
        &["check", "--no-shallow"][..],
        &["check", "--strict"],
        &["verify", "--no-shallow"],
        &["id"],
        &["tag", "v1", "--unsigned"],
        &["check", "--expect", &source.digest("HEAD").to_string()],
        &["index", "update"],
    ] {
        let said = repo.bolt(args).fails(1);
        assert!(!said.contains("--no-tags"), "it is not about a tag: {said}");
    }
    assert_eq!(repo.bolt(&["id", "--tree"]).ok(), source.bolt(&["id", "--tree"]).ok());
    // A stamp above the cut would have to state a digest that nobody knows.
    assert!(git_bolt::chain::stamp_commit(&mut repo.open(), &repo.oid(&repo.commit_all("above"))).is_err());
    repo.git(&["reset", "-q", "--hard", &tip]);

    // A false stamp above the cut is found, whichever of two arms is cut.
    for parents in [[&cut, &tip], [&tip, &cut]] {
        let merge = |parent: &str| repo.git(&["commit-tree", "HEAD^{tree}", "-p", parents[0], "-p", parent, "-m", "x"]);
        repo.bolt(&["check", &merge(parents[1])]).ok();
        repo.bolt(&["check", &merge(&repo.forged(&tip))]).fails(2);
    }

    // A file that is missing for another reason is no part of what a shallow clone leaves out.
    let file = repo.id("HEAD:a.txt");
    let pack = fs::read_dir(repo.join(".git/objects/pack")).unwrap().flatten().find(|file| file.path().extension().is_some_and(|end| end == "pack")).unwrap();
    fs::rename(pack.path(), repo.join("pack")).unwrap();
    for file in fs::read_dir(repo.join(".git/objects/pack")).unwrap().flatten() {
        fs::remove_file(file.path()).unwrap();
    }
    Said::by_with_input(repo.command(git_program()).args(["unpack-objects", "-q"]), &fs::read(repo.join("pack")).unwrap()).ok();
    repo.bolt(&["check"]).ok();
    fs::remove_file(repo.join(".git/objects").join(&file[..2]).join(&file[2..])).unwrap();
    for args in [&["check"][..], &["verify"], &["id", "--tree"]] {
        assert_has(&repo.bolt(args).fails(1), &[&format!("missing git object {file}")]);
    }
}

/// The verdict on a commit does not depend on what else was verified before it.
#[test]
fn where_the_history_ends_is_said_for_each_commit_by_itself() {
    let sandbox = Sandbox::new();
    let raw = Raw::new(&sandbox, "sha1");
    let root = raw.commit(&[], "", "root");
    let shared = raw.commit(&[&root], "", "shared");
    let whole = raw.commit(&[&shared], "", "whole");
    let cut = raw.commit(&[&raw.commit(&[], "", "gone")], "", "cut");
    let merge = raw.commit(&[&shared, &cut], "", "merge");
    fs::write(raw.repo.join(".git/shallow"), format!("{cut}\n")).unwrap();
    let id = |hex: &str| GitOid::from_hex_auto(hex).unwrap();
    for order in [[&merge, &whole], [&whole, &merge]] {
        let mut repo = raw.repo.open();
        let mut verifier = Verifier::new(&mut repo, true);
        for commit in order.into_iter().chain(order) {
            let verified = verifier.commit(&id(commit)).unwrap();
            assert_eq!((verified.missing, verified.digest.is_some()), if commit == &merge { (Some(id(&cut)), false) } else { (None, true) });
        }
    }
}

/// What is no commit, or a malformed one, has no digest.
#[test]
fn malformed_commits_are_refused() {
    let sandbox = Sandbox::new();
    let raw = Raw::new(&sandbox, "sha1");
    let tree = &raw.tree;
    let line = raw.line(&[]);
    for (text, why) in [
        (format!("{WHO}\n\nno tree\n"), "commit must begin with tree header"),
        (format!("tree {tree}\ntree {tree}\n{WHO}\n\nx\n"), "commit has duplicate tree headers"),
        (format!("tree {tree}\n goes on\n{WHO}\n\nx\n"), "commit has a continuation line after its tree or parent header"),
        (format!("tree {tree}\n{WHO}\nparent {}\n\nx\n", "1".repeat(40)), "commit has non-contiguous parent header"),
        (format!("tree {tree}\n{WHO}\n{line} \n\nx\n"), "malformed `bolt-links` line: "),
        (format!("tree {tree}\n{WHO}\n{line}\n{line}\n\nx\n"), "there are two for the same format of IDs"),
        (format!("tree {tree}\n{WHO}\nbolt-links b31 sha1 bad\n\nx\n"), "expected t=<ID>:<digest>"),
        (format!("tree {}\n{WHO}\n\nx\n", raw.commit(&[], "", "not a directory")), "is a commit, where there has to be a directory"),
    ] {
        let commit = raw.repo.write_object("commit", text.as_bytes());
        for command in ["check", "id"] {
            assert_has(&raw.repo.bolt(&[command, &commit]).fails(1), &[why]);
        }
        assert!(git_bolt::chain::stamp_commit(&mut raw.repo.open(), &GitOid::from_hex_auto(&commit).unwrap()).is_err());
    }
    assert_has(&raw.repo.bolt(&["check", tree]).fails(1), &["leads to a tree, not to a commit"]);
}
