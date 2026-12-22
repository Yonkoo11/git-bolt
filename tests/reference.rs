//! All digests and stamps of a repository by their definition in `SPEC.md`, without the economies of the program and with nothing
//! of git-bolt's but BLAKE3 and Base32. What the program computes, and what it records, has to be the same.

mod support;
use git_bolt::base32;
use git_bolt::canonical::hash_with_context;
use git_bolt::chain::{Stamp, Verified, Verifier};
use git_bolt::git::{GitOid, ObjKind};
use git_bolt::hex::to_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use support::*;

type Bytes = [u8; 32];

struct Reference<'a> {
    /// The kind and the content of each object that is there.
    objects: &'a BTreeMap<String, (String, Vec<u8>)>,
    /// The commits at which a shallow clone ends.
    cut: BTreeSet<String>,
    /// Everything that has a digest.
    all: BTreeMap<String, (ObjKind, Bytes)>,
    /// Two parents can have the same history, and then it need not be followed twice.
    commits: BTreeMap<String, Verified>,
}

/// All objects at once: a process for each would take minutes on Windows.
fn objects(repo: &Repo<'_>) -> BTreeMap<String, (String, Vec<u8>)> {
    let out = repo.command(git_program()).args(["cat-file", "--batch-all-objects", "--batch"]).output().unwrap().stdout;
    let (mut rest, mut objects) = (&out[..], BTreeMap::new());
    while let Some(end) = rest.iter().position(|&b| b == b'\n') {
        let words: Vec<&str> = std::str::from_utf8(&rest[..end]).unwrap().split(' ').collect();
        let [id, kind, size] = words[..] else { panic!("{words:?}") };
        let (raw, after) = rest[end + 1..].split_at(size.parse().unwrap());
        objects.insert(id.to_owned(), (kind.to_owned(), raw.to_vec()));
        rest = &after[1..];
    }
    objects
}

impl Reference<'_> {
    fn read(&self, kind: &str, id: &str) -> Vec<u8> {
        let (is, raw) = &self.objects[id];
        assert_eq!(is, kind);
        raw.clone()
    }

    fn file(&mut self, id: &str) -> Bytes {
        let digest = hash_with_context("git-bolt 2026-11-28 file", &self.read("blob", id));
        self.all.insert(id.to_owned(), (ObjKind::Blob, digest));
        digest
    }

    fn directory(&mut self, id: &str) -> Bytes {
        let (raw, id_len) = (self.read("tree", id), id.len() / 2);
        let (mut rest, mut hashed) = (&raw[..], Vec::new());
        while !rest.is_empty() {
            let end = rest.iter().position(|&b| b == 0).unwrap();
            let (entry, target) = (&rest[..end], &rest[end + 1..end + 1 + id_len]);
            rest = &rest[end + 1 + id_len..];
            hashed.extend_from_slice(entry);
            hashed.push(0);
            match entry.split(|&b| b == b' ').next().unwrap() {
                b"40000" => hashed.extend(self.directory(&to_hex(target))),
                b"160000" => hashed.extend([&[if id_len == 20 { 1 } else { 3 }], target].concat()),
                _ => hashed.extend(self.file(&to_hex(target))),
            }
        }
        let digest = hash_with_context("git-bolt 2026-11-28 directory", &hashed);
        self.all.insert(id.to_owned(), (ObjKind::Tree, digest));
        digest
    }

    fn commit(&mut self, id: &str) -> Verified {
        if let Some(known) = self.commits.get(id) {
            return *known;
        }
        let raw = String::from_utf8(self.read("commit", id)).unwrap();
        let (header, message) = raw.split_once("\n\n").unwrap();
        let ids = |name: &str| header.lines().filter_map(|line| line.strip_prefix(name)).map(str::to_owned).collect::<Vec<_>>();
        let (tree, parents) = (ids("tree ").remove(0), ids("parent "));
        let files = self.directory(&tree);
        let is_cut = !parents.is_empty() && self.cut.contains(id);
        let known: Vec<Option<Verified>> = parents.iter().map(|parent| (!is_cut).then(|| self.commit(parent))).collect();
        let digests: Vec<Option<Bytes>> = known.iter().map(|parent| parent.and_then(|parent| parent.digest)).collect();

        let mut hashed = format!("tree {}\n", to_hex(&files));
        digests.iter().for_each(|digest| hashed += &format!("parent {}\n", to_hex(&digest.unwrap_or_default())));
        let mut left_out = false;
        for line in header.lines() {
            let name = line.split(' ').next().unwrap();
            if !name.is_empty() {
                let ours = ["tree", "parent", "mergetag", "bolt-links", "bolt-tree", "bolt-parent", "bolt-gitlink"];
                left_out = ours.contains(&name) || name == "gpgsig" || name.starts_with("gpgsig-");
            }
            if !left_out {
                hashed += line;
                hashed += "\n";
            }
        }
        hashed += "\n";
        hashed += message;
        let digest = digests.iter().all(Option::is_some).then(|| hash_with_context("git-bolt 2026-12-21 commit b31", hashed.as_bytes()));
        if let Some(digest) = digest {
            self.all.insert(id.to_owned(), (ObjKind::Commit, digest));
        }

        // The IDs in the stamp have to be those of this commit, and then the digests too.
        let format = if id.len() == 40 { "sha1" } else { "sha256" };
        let stamp = header.lines().find_map(|line| line.strip_prefix(&format!("bolt-links b31 {format} t=")));
        let stamp = stamp.map_or(Stamp::None, |stamp| {
            let pairs: Vec<(&str, &str)> = stamp.split(" p=").map(|pair| pair.split_once(':').unwrap()).collect();
            if !pairs.iter().map(|(id, _)| *id).eq([&tree].into_iter().chain(&parents).map(String::as_str)) {
                return Stamp::Copied;
            }
            for (stated, digest) in pairs.iter().map(|(_, digest)| *digest).zip([Some(files)].into_iter().chain(digests)) {
                assert!(digest.is_none_or(|digest| base32::encode(&digest, 1) == stated), "the test makes no wrong stamps");
            }
            if digest.is_some() { Stamp::Verified } else { Stamp::Partial }
        });
        let missing = if is_cut { Some(GitOid::from_hex_auto(id).unwrap()) } else { known.iter().flatten().find_map(|parent| parent.missing) };
        let verified = Verified { digest, stamp, missing };
        self.commits.insert(id.to_owned(), verified);
        verified
    }
}

/// Numbers that are the same each time.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit as u64) as usize
    }
}

/// Commits with up to three parents, with files, links, programs, submodules and directories in one another,
/// of which some have a stamp, and some that of another commit.
fn history(repo: &Repo<'_>, numbers: &mut Numbers) -> Vec<String> {
    let id_len = repo.format().hex_len();
    let mut commits: Vec<String> = Vec::new();
    for n in 0..28 {
        let mut entries = String::new();
        for m in 0..1 + numbers.below(3) {
            let file = repo.write_object("blob", format!("{}\n", numbers.below(9)).as_bytes());
            let mode = ["100644", "100755", "120000"][numbers.below(3)];
            entries += &format!("{mode} {file} 0\t{}{m}\n", ["", "dir/", "dir/deeper/", "dir.txt", "z/"][numbers.below(5)]);
        }
        if numbers.below(4) == 0 {
            entries += &format!("160000 {} 0\tsub/module\n", format!("{}", 1 + numbers.below(9)).repeat(id_len));
        }
        let index = repo.join(".git/other-index");
        let _ = fs::remove_file(&index);
        let git = |args: &[&str], input: &str| Said::by_with_input(repo.command(git_program()).env("GIT_INDEX_FILE", &index).args(args), input.as_bytes()).ok();
        git(&["update-index", "--index-info"], &entries);
        let tree = git(&["write-tree"], "");
        let mut parents = BTreeSet::new();
        for _ in 0..numbers.below(4).min(commits.len()) {
            parents.insert(commits[commits.len() - 1 - numbers.below(commits.len().min(5))].clone());
        }
        let parents: String = parents.iter().map(|parent| format!("parent {parent}\n")).collect();
        let fields = ["", "encoding x\n", "gpgsig a\n b\n", "custom a\n b\nmergetag object x\n type y\nbolt-links other x\n"][numbers.below(4)];
        let message = ["one\n", "", "\n\ntwo\n\nlines"][numbers.below(3)];
        let text = format!("tree {tree}\n{parents}author A <a@e> {n} +0000\ncommitter A <a@e> {n} +0000\n{fields}\n{message}");
        let mut commit = repo.write_object("commit", text.as_bytes());
        match numbers.below(4) {
            0 | 1 => commit = repo.stamped(&commit),
            2 if n > 0 => {
                let other = repo.raw(&repo.stamped(&commits[numbers.below(commits.len())]));
                if let Some(line) = other.lines().find(|line| line.starts_with("bolt-links b31 ")) {
                    commit = repo.write_object("commit", text.replacen("\ncommitter", &format!("\n{line}\ncommitter"), 1).as_bytes());
                }
            }
            _ => {}
        }
        commits.push(commit);
    }
    commits
}

#[test]
fn a_repository_has_the_digests_and_stamps_of_the_definition() {
    let sandbox = Sandbox::new();
    let mut numbers = Numbers(0x2026_1222);
    let mut seen = BTreeSet::new();
    for format in ["sha1", "sha256"] {
        let repo = sandbox.repo_in(format, format);
        let commits = history(&repo, &mut numbers);
        for (n, commit) in commits.iter().enumerate() {
            repo.git(&["update-ref", &format!("refs/heads/{n}"), commit]);
        }
        let objects = objects(&repo);
        for cuts in [0, 1, 4] {
            let cut: BTreeSet<String> = (0..cuts).map(|_| commits[numbers.below(commits.len())].clone()).collect();
            if cuts > 0 {
                fs::write(repo.join(".git/shallow"), cut.iter().map(|id| format!("{id}\n")).collect::<String>()).unwrap();
            }
            let mut reference = Reference { objects: &objects, cut, all: BTreeMap::new(), commits: BTreeMap::new() };
            let expected: Vec<Verified> = commits.iter().map(|commit| reference.commit(commit)).collect();
            seen.extend(expected.iter().map(|commit| commit.stamp.as_str()));
            let mut opened = repo.open();
            let mut together = Verifier::new(&mut opened, true);
            for (commit, expected) in commits.iter().zip(&expected).rev() {
                let id = GitOid::from_hex_auto(commit).unwrap();
                let mut alone = repo.open();
                let mut alone = Verifier::new(&mut alone, true);
                for verified in [alone.commit(&id), together.commit(&id)].map(Result::unwrap) {
                    // Which of several ends of the history is named may depend on the way there.
                    assert_eq!(
                        (verified.digest, verified.stamp, verified.missing.is_some()),
                        (expected.digest, expected.stamp, expected.missing.is_some()),
                        "{commit}"
                    );
                    assert!(verified.missing.is_none_or(|at| reference.cut.contains(&at.to_hex())));
                }
            }
            drop(together);
            let _ = fs::remove_dir_all(repo.join(".git/bolt-notebook"));
            repo.bolt(&["verify"]).ok();
            assert_eq!(repo.book().len(), reference.all.len() as u64);
            assert!(reference.all.iter().all(|(id, (kind, digest))| repo.is_recorded(*kind, id, *digest)));
        }
    }
    assert_eq!(seen, BTreeSet::from(["none", "copied", "partial", "verified"]), "the test has all of these");
}
