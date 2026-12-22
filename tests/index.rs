//! `git bolt index`: what is in `refs/bolt/index`, and commits that are found by their digests.

mod support;
use git_bolt::digest::{Digest, Format, Scope};
use git_bolt::git::{GitOid, ObjKind};
use git_bolt::index::{INDEX_REF, IndexRow, encode_shard};
use std::fs;
use support::*;

fn text(repo: &Repo<'_>, rev: &str) -> String {
    repo.digest(rev).text()
}

/// What it says about its result, without the IDs.
fn update(repo: &Repo<'_>) -> (bool, String) {
    let said = repo.bolt(&["index", "update"]).ok();
    let (is_new, rest) = (said.starts_with("OK refs/bolt/index is now "), said.split_once('(').unwrap().1.to_owned());
    assert!(is_new || said.starts_with("OK refs/bolt/index is still "), "{said}");
    (is_new, rest.trim_end_matches(')').to_owned())
}

fn lookup(repo: &Repo<'_>, query: &str) -> Said {
    repo.bolt(&["index", "lookup", query])
}

/// An index with one row, as anyone can make one who can write the ref.
fn write_index(repo: &Repo<'_>, digest: [u8; 32], commit: &str) {
    let shard = encode_shard(repo.format(), digest[0], &[IndexRow { digest, oid: GitOid::from_hex_auto(commit).unwrap() }]).unwrap();
    write_shard(repo, digest[0], &shard);
}

fn write_shard(repo: &Repo<'_>, first_byte: u8, shard: &[u8]) {
    let file = GitOid::from_hex_auto(&repo.write_object("blob", shard)).unwrap();
    let tree = repo.write_object("tree", &[format!("100644 {first_byte:02x}\0").as_bytes(), file.as_bytes()].concat());
    repo.git(&["update-ref", INDEX_REF, &repo.git(&["commit-tree", &tree, "-m", "an index"])]);
}

#[test]
fn the_same_commits_give_the_same_index() {
    let sandbox = Sandbox::new();
    for format in ["sha1", "sha256"] {
        let repo = sandbox.repo_in(format, format);
        // Of a repository without commits, it is an empty directory.
        assert_eq!(update(&repo), (true, "0 commits".to_owned()));
        assert_eq!(update(&repo), (false, "0 commits".to_owned()));
        assert_eq!(repo.id("refs/bolt/index^{tree}"), repo.write_object("tree", b""));

        // A filter for files is not about these.
        repo.git(&["config", "filter.change.clean", "printf CHANGED"]);
        fs::create_dir_all(repo.join(".git/info")).unwrap();
        fs::write(repo.join(".git/info/attributes"), "* text eol=lf filter=change\n").unwrap();
        let ids: Vec<String> = (0..4).map(|n| repo.commit("sub/f.txt", &format!("{n}\n"))).collect();
        repo.git(&["tag", "-a", "v1", "-m", "x", &repo.stamped(&ids[3])]);
        repo.git(&["update-ref", "refs/tags/file", "HEAD:sub/f.txt"]);
        repo.git(&["update-ref", "refs/notes/x", &repo.git(&["commit-tree", "HEAD^{tree}", "-m", "neither a branch nor a tag"])]);
        assert_eq!(update(&repo), (true, "5 commits".to_owned()));
        let index = repo.id(INDEX_REF);
        let who = "git-bolt <git-bolt@localhost> 0 +0000";
        let tree = repo.id("refs/bolt/index^{tree}");
        assert_eq!(repo.raw(&index), format!("tree {tree}\nauthor {who}\ncommitter {who}\n\ngit-bolt index v3 (b31)\n"));
        repo.git(&["update-ref", "-d", INDEX_REF]);
        assert_eq!(
            Said::by(repo.command(BOLT).current_dir(repo.join("sub")).args(["index", "update"])).ok(),
            format!("OK refs/bolt/index is now {index} (5 commits)")
        );
        assert_eq!(repo.git(&["status", "--porcelain"]), "");
        repo.git(&["fsck", "--strict"]);

        for (n, id) in ids.iter().enumerate() {
            let digest = text(&repo, id);
            for query in [digest.clone(), format!("b3:{digest}"), digest[..8].to_owned(), format!("b3:{}", &digest[..20])] {
                let found = lookup(&repo, &query).ok();
                assert!(found == *id || n == 3 && found == repo.id("v1^{commit}"), "{query}: {found}");
            }
        }
        assert_has(&lookup(&repo, &wrong_digest()).fails(1), &["there is no commit b3:0000", " here: neither the Notebook nor the index has it"]);
        for wrong in ["", "b3:", "0123456", "HEAD", &text(&repo, "HEAD").to_uppercase()] {
            assert_has(&lookup(&repo, wrong).fails(1), &["this is no digest, nor the beginning of one: "]);
        }

        // What no branch and no tag leads to any more is not in the next one.
        repo.git(&["tag", "-d", "v1"]);
        repo.git(&["reset", "-q", "--hard", &ids[1]]);
        assert_eq!(update(&repo), (true, "2 commits".to_owned()));
        lookup(&repo, &text(&repo, &ids[3])).fails(1);
    }
}

/// It is a ref like any other: what it leads to is verified and recorded, by the hooks and by `verify`, and
/// nobody asks for a stamp of it.
#[test]
fn the_index_is_no_trouble_in_a_repository_with_hooks() {
    if !runs_configured_hooks() {
        return;
    }
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.bolt(&["enable", "--local", "--stamp-commits"]).ok();
    repo.git(&["config", "bolt.missing", "error"]);
    repo.commit("a.txt", "one\n");
    assert_eq!(update(&repo), (true, "1 commit".to_owned()));
    let index = repo.id(INDEX_REF);
    assert!(repo.is_recorded(ObjKind::Commit, &index, repo.digest(&index).bytes));
    repo.bolt(&["verify"]).ok();
    // The Notebook has the commits that are newer than the index.
    let new = repo.commit("a.txt", "two\n");
    let found = lookup(&repo, &text(&repo, &new)[..12]).ok();
    assert_eq!(repo.digest(&found), repo.digest(&new));
    repo.git(&["update-ref", "-d", INDEX_REF]);
    lookup(&repo, &text(&repo, "HEAD~1")).ok();

    // It travels when somebody asks for it.
    update(&repo);
    sandbox.git(&sandbox.root, &["init", "-q", "--bare", "server"]).ok();
    repo.git(&["push", "-q", "../server", "main", INDEX_REF]);
    let clone = sandbox.clone_of("server", "clone");
    assert!(!clone.refs().contains(INDEX_REF));
    clone.git(&["fetch", "-q", "origin", "refs/bolt/index:refs/bolt/index"]);
    let found = lookup(&clone, &text(&repo, "HEAD~1")).ok();
    assert_eq!(found, repo.id("HEAD~1"));
}

/// Whoever can write the ref can put anything into it. That must not hide what the Notebook knows, and it
/// is no sign that a commit was tampered with.
#[test]
fn what_the_index_says_is_only_a_hint() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let (commit, other) = (repo.commit("f", "one\n"), repo.commit("f", "two\n"));
    let (digest, id) = (repo.digest(&commit).bytes, text(&repo, &commit));
    // Without an index, the Notebook is enough.
    repo.bolt(&["verify"]).ok();
    let said = lookup(&repo, &id);
    assert_eq!((said.err.as_str(), said.out.trim_end()), ("", commit.as_str()));
    // It also has the digests of files and directories.
    let files = repo.digest_as(&commit, Scope::Tree, Format::B31).text();
    assert_has(&lookup(&repo, &files).fails(1), &["neither the Notebook nor the index has it"]);
    fs::remove_dir_all(repo.join(".git/bolt-notebook")).unwrap();
    // The only row is wrong, and then the Notebook knows better.
    write_index(&repo, digest, &other);
    assert_has(&lookup(&repo, &id).fails(1), &[&format!("the index is wrong: commit {other} has {}, not b3:{id}", repo.digest(&other))]);
    repo.bolt(&["verify"]).ok();
    assert_eq!(lookup(&repo, &id).ok(), commit);
    // A row with a digest that begins like the real one makes nothing ambiguous.
    let mut near = digest;
    near[31] ^= 1;
    write_index(&repo, near, &other);
    assert_eq!(lookup(&repo, &id[..12]).ok(), commit);
    // One that names a commit which is not here, or something else.
    fs::remove_dir_all(repo.join(".git/bolt-notebook")).unwrap();
    for id_of_nothing in ["7".repeat(40), repo.id("HEAD^{tree}")] {
        write_index(&repo, digest, &id_of_nothing);
        assert_has(&lookup(&repo, &id).fails(1), &["here: a commit that is not in this repository has it"]);
    }
    // One that cannot be read, here from version 4.
    write_shard(&repo, digest[0], &[b"GBIX\x02\x01\x14".as_slice(), &[digest[0]], &[0; 51]].concat());
    assert_has(
        &lookup(&repo, &id).fails(1),
        &["here: refs/bolt/index cannot be used: it has version 2 of the format, not 3; `git bolt index update` writes it anew"],
    );
    // Then it says nothing either about digests for which it has no file.
    repo.git(&["update-ref", INDEX_REF, &repo.git(&["commit-tree", &format!("{INDEX_REF}^{{tree}}"), "-m", "git-bolt index v2"])]);
    let other_byte = format!("{}{}", if id.starts_with("00") { "zz" } else { "00" }, &id[2..]);
    let of_another = "refs/bolt/index cannot be used: it is of another version; `git bolt index update` writes it anew";
    assert_has(&lookup(&repo, &other_byte).fails(1), &[of_another]);
    let elsewhere = sandbox.repo("elsewhere");
    assert_has(&elsewhere.bolt(&["index", "fetch", "../repo", &other_byte]).fails(1), &[&of_another.replace("index cannot", "index of the remote cannot")]);
    repo.bolt(&["verify"]).ok();
    let said = lookup(&repo, &id);
    assert_has(&said.err, &["git-bolt: warning: refs/bolt/index cannot be used: "]);
    assert_eq!(said.ok(), commit);

    // Of a commit that the Notebook has with another digest, a wrong row is not the explanation.
    fs::remove_dir_all(repo.join(".git/bolt-notebook")).unwrap();
    repo.record(ObjKind::Commit, &other, digest);
    assert_has(&lookup(&repo, &id).fails(2), &[RECORDED, &format!("commit {other}: the Notebook recorded b3:{id}, these bytes have ")]);
}

/// The digests of these two commits begin alike. It took a search for them.
#[test]
fn a_beginning_that_fits_two_digests_is_too_short() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let who = "A <a@e> 1 +0000";
    let tree = repo.write_object("tree", b"");
    let ids = ["1723503", "332035"].map(|text| repo.write_object("commit", format!("tree {tree}\nauthor {who}\ncommitter {who}\n\n{text}\n").as_bytes()));
    for (n, id) in ids.iter().enumerate() {
        repo.git(&["update-ref", &format!("refs/heads/{n}"), id]);
    }
    // The index knows them, and then the Notebook does too.
    for command in [&["index", "update"][..], &["verify"]] {
        repo.bolt(command).ok();
        let said = lookup(&repo, "2dzrwwa4").fails(1);
        assert_has(&said, &["b3:2dzrwwa44h2aas", " and ", "b3:2dzrwwa4f3rzfr", ", so more characters are needed than 2dzrwwa4"]);
        assert_eq!([lookup(&repo, "2dzrwwa44").ok(), lookup(&repo, "2dzrwwa4f").ok()], ids);
    }
}

/// One commit with a false stamp cannot be taken out of a published history, so it must not keep everyone
/// from having an index of the rest (F-03).
#[test]
fn a_commit_with_a_false_stamp_is_left_out() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let good = repo.commit("f", "one\n");
    let forged = repo.forged("HEAD");
    repo.git(&["update-ref", "refs/heads/upstream", &repo.git(&["commit-tree", "HEAD^{tree}", "-p", &forged, "-m", "merged since"])]);
    repo.git(&["update-ref", "refs/tags/odd", &repo.write_object("tag", format!("object {good}\ntype blob\ntag odd\n\nx\n").as_bytes())]);
    let said = repo.bolt(&["index", "update"]);
    assert_has(&said.out, &["(1 commit)"]);
    assert_has(&said.err, &["warning: commits and tags that are not in it, because something in their history is wrong: 3. The first: "]);
    said.ok();
    assert_eq!(lookup(&repo, &text(&repo, &good)).ok(), good);
    // What is missing is another matter.
    let file = repo.id("HEAD:f");
    let loose = repo.join(".git/objects").join(&file[..2]).join(&file[2..]);
    let moved = sandbox.root.join("moved");
    fs::rename(&loose, &moved).unwrap();
    assert_has(&repo.bolt(&["index", "update"]).fails(1), &[&format!("missing git object {file}")]);
    fs::rename(&moved, &loose).unwrap();
    fs::write(repo.join(".git/shallow"), format!("{good}\n")).unwrap();
    assert_has(&repo.bolt(&["index", "update"]).fails(1), &["a shallow clone cannot have an index"]);
}

#[test]
fn a_commit_is_fetched_by_its_digest() {
    let sandbox = Sandbox::new();
    for format in ["sha1", "sha256"] {
        let source = sandbox.repo_in(&format!("{format}-source"), format);
        let ids: Vec<String> = (0..3).map(|n| source.commit("a.txt", &format!("{n}\n"))).collect();
        update(&source);
        source.git(&["config", "uploadpack.allowFilter", "true"]);
        source.git(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
        let repo = sandbox.repo_in(&format!("{format}-repo"), format);
        let remote = format!("../{format}-source");
        let fetch = |remote: &str, digest: &str| repo.bolt(&["index", "fetch", remote, digest]);
        let digest = text(&source, &ids[0]);
        let config = fs::read(repo.join(".git/config")).unwrap();
        assert_eq!(fetch(&remote, &digest).ok(), ids[0]);
        assert_eq!(repo.digest(&ids[0]).text(), digest);
        // Nothing else is different: no ref, no FETCH_HEAD, and it is no partial clone now.
        assert!(repo.refs().is_empty() && !repo.join(".git/FETCH_HEAD").exists() && fs::read(repo.join(".git/config")).unwrap() == config);
        assert_eq!(fetch(&remote, &format!("b3:{digest}")).ok(), ids[0]);

        // By the name of a remote, from a directory in the repository. A relative path is from the top of it.
        repo.git(&["remote", "add", "origin", &remote]);
        fs::create_dir(repo.join("sub")).unwrap();
        let in_sub = |remote: &str| Said::by(repo.command(BOLT).current_dir(repo.join("sub")).args(["index", "fetch", remote, &text(&source, &ids[2])]));
        assert_eq!(in_sub("origin").ok(), ids[2]);
        assert_eq!(in_sub(&format!("../{remote}")).ok(), ids[2]);
        // A server that can neither leave out files nor hand out a single commit.
        source.git(&["config", "uploadpack.allowFilter", "false"]);
        assert_eq!(fetch("origin", &text(&source, &ids[1])).ok(), ids[1]);

        for (remote, digest, why) in [
            ("origin", &digest[..12], "all 52 characters of the digest are needed, not 12"),
            ("origin", &wrong_digest(), "refs/bolt/index of the remote has no commit b3:0000"),
            ("../nowhere", &digest, "refs/bolt/index of the remote cannot be used: git fetch failed: "),
            ("--option", &digest, "there is no option --option"),
            ("", &digest, "refs/bolt/index of the remote cannot be used: git fetch failed: "),
        ] {
            assert_has(&fetch(remote, digest).fails(1), &[why]);
        }
        // One that is too large for an index is not read to its end.
        let index = source.id(INDEX_REF);
        let entries = (0..8000).flat_map(|n| [format!("100644 {n:05}\0").as_bytes(), GitOid::from_hex_auto(&ids[0]).unwrap().as_bytes()].concat());
        let tree = source.write_object("tree", &entries.collect::<Vec<u8>>());
        source.git(&["update-ref", INDEX_REF, &source.git(&["commit-tree", &tree, "-m", "x"])]);
        assert_has(&fetch("origin", &digest).fails(1), &["it sent more than 262144 bytes"]);
        source.git(&["update-ref", INDEX_REF, &index]);
        // The index of the remote names another commit.
        write_index(&source, source.digest(&ids[0]).bytes, &ids[2]);
        assert_has(&fetch("origin", &digest).fails(1), &[&format!("the index is wrong: commit {} has ", ids[2])]);
        source.git(&["update-ref", "-d", INDEX_REF]);
        fetch("origin", &digest).fails(1);
    }
}

/// The hooks that the user has for all repositories are not about what is only fetched to be looked at.
#[cfg(unix)]
#[test]
fn no_hook_of_the_user_runs_for_it() {
    let sandbox = Sandbox::new();
    let (source, repo) = (sandbox.repo("source"), sandbox.repo("repo"));
    let id = source.commit("a.txt", "one\n");
    update(&source);
    let (hooks, ran) = (sandbox.root.join("hooks"), sandbox.root.join("ran"));
    script(&hooks.join("reference-transaction"), &format!("echo \"$1\" >> '{}'\nexit 1", ran.display()));
    repo.git(&["config", "--global", "core.hooksPath", hooks.to_str().unwrap()]);
    assert_eq!(repo.bolt(&["index", "fetch", "../source", &text(&source, "HEAD")]).ok(), id);
    assert!(!ran.exists());
}

/// A Notebook mismatch on one candidate must not be hidden by another commit that matches the same digest,
/// and an exit-2 mismatch must beat an exit-1 policy error when no candidate succeeds.
#[test]
fn a_wrong_notebook_record_is_not_hidden_by_another_commit() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let first = repo.commit("a.txt", "one\n");
    let digest = repo.digest(&first);
    // Two commits with the same b31 digest (differing only in gpgsig).
    let raw = repo.raw(&first);
    let signed = raw.replace("\n\n", "\ngpgsig -----BEGIN SSH SIGNATURE-----\n x\n -----END SSH SIGNATURE-----\n\n");
    let second = repo.write_object("commit", signed.as_bytes());
    assert_ne!(first, second);
    assert_eq!(repo.digest(&second), digest);
    // Record the first commit under a different digest (as if its bytes changed), and the second honestly.
    repo.record(ObjKind::Commit, &first, digest.bytes);
    repo.record(ObjKind::Commit, &second, digest.bytes);
    // Now tamper with what is recorded for `first` by putting a wrong commit under `digest` in the Notebook:
    // record a third commit `other` in the Notebook under `digest`, while `second` genuinely has `digest`.
    let other = repo.commit("a.txt", "two\n");
    repo.record(ObjKind::Commit, &other, digest.bytes);
    let said = repo.bolt(&["index", "lookup", &digest.text()]).fails(2);
    assert_has(&said, &[RECORDED, &other]);

    // A URL starting with `--` is passed safely to `git config --`, not parsed as a flag of `git config`.
    let inside = sandbox.repo("inside");
    assert_has(&inside.bolt(&["index", "fetch", "--", "--list", &digest.text()]).fails(1), &["git fetch failed"]);

    // Put a wrong hint (exit 1) AND a forged commit (exit 2) under the same digest in `dash`.
    // Also test when `forged` is already local (so checked first -> exit 2) and `good` is fetched second (matches): exit 2 wins.
    let dash = sandbox.repo("dash-remote");
    let good = dash.commit("b.txt", "good\n");
    let forged = dash.forged("HEAD");
    let want = dash.digest(&good).bytes;
    let wrong_commit = dash.commit("b.txt", "other\n");
    for (extra, pre_fetch_forged) in [(&wrong_commit, false), (&good, true)] {
        let client = sandbox.repo(if pre_fetch_forged { "client-good" } else { "client-wrong" });
        if pre_fetch_forged {
            client.git(&["fetch", "-q", "../dash-remote", &forged]);
        }
        let mut rows = vec![IndexRow { digest: want, oid: dash.oid(extra) }, IndexRow { digest: want, oid: dash.oid(&forged) }];
        rows.sort();
        let shard = encode_shard(dash.format(), want[0], &rows).unwrap();
        let blob = dash.write_object("blob", &shard);
        let tree = dash.write_object("tree", &[format!("100644 {:02x}\0", want[0]).as_bytes(), dash.oid(&blob).as_bytes()].concat());
        dash.git(&["update-ref", INDEX_REF, &dash.git(&["commit-tree", &tree, "-m", "index\n\ngit-bolt index v3 (b31)\n"])]);
        assert_has(&client.bolt(&["index", "fetch", "../dash-remote", &Digest::new(want).text()]).fails(2), &[STATED, &forged]);
    }
}
