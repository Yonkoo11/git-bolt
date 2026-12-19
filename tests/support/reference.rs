//! Small-fixture oracle for SPEC §§3.2 and 6.2. Intentionally recursive and
//! uncached: expand even shared parents separately. Reuse only the object
//! reader, parsers, canonical encoders and hash primitives, not the production
//! traversal, memo, checkpoint, or Notebook merge. Never shipped in the CLI.
use super::{Repo, shards, success};
use git_bolt::canonical::{
    B3Digest, CanonicalTreeEntryOid, CanonicalTreeTargetOid as Target, ContextKeys, GitlinkTargetOid as Link, build_canonical_commit, encode_canonical_tree_oid,
};
use git_bolt::chain::{AncestryCoverageOid, CommitmentStatus, GitlinkOidMap, inspect_commit_chain_oid, parse_commit_links_oid};
use git_bolt::git::{GitOid, GitRepo, ObjKind, parse_git_tree_oid};
use git_bolt::hex::to_hex;
use std::collections::BTreeSet;
use std::fs;

struct Reference {
    repo: GitRepo,
    ctx: ContextKeys,
    rows: BTreeSet<String>,
    grafts: BTreeSet<GitOid>,
    boundary: Option<GitOid>,
}

impl Reference {
    fn record(&mut self, kind: &str, id: GitOid, digest: B3Digest) {
        self.rows.insert(format!("{kind}\t{}\t{}", id.to_hex(), to_hex(&digest)));
    }

    fn tree(&mut self, id: GitOid, links: &GitlinkOidMap) -> B3Digest {
        let (kind, raw) = self.repo.read_object_oid(&id).unwrap();
        assert_eq!(kind, ObjKind::Tree);
        let mut entries = Vec::new();
        for e in parse_git_tree_oid(&raw, self.repo.object_format).unwrap() {
            let target = if e.is_gitlink {
                Target::Gitlink(match (links.get(&e.oid), e.oid) {
                    (Some(d), _) => Link::Blake3(*d),
                    (_, GitOid::Sha1(x)) => Link::LegacySha1(x),
                    (_, GitOid::Sha256(x)) => Link::LegacySha256(x),
                })
            } else if e.is_dir {
                Target::Tree(self.tree(e.oid, links))
            } else {
                let (kind, data) = self.repo.read_object_oid(&e.oid).unwrap();
                assert_eq!(kind, ObjKind::Blob);
                let d = self.ctx.hash_file(&data);
                self.record("blob", e.oid, d);
                Target::Blob(d)
            };
            entries.push(CanonicalTreeEntryOid { mode: e.mode, mode_val: e.mode_val, name: e.name, target });
        }
        let d = self.ctx.hash_dir(&encode_canonical_tree_oid(&entries).unwrap());
        if links.is_empty() {
            self.record("tree", id, d);
        }
        d
    }

    // The fixtures below contain plain commits and v3 commits, not legacy stamps.
    fn commit(&mut self, id: GitOid) -> Result<Option<(B3Digest, B3Digest)>, &'static str> {
        let (kind, raw) = self.repo.read_object_oid(&id).unwrap();
        assert_eq!(kind, ObjKind::Commit);
        let (c, records) = parse_commit_links_oid(raw, self.repo.object_format).unwrap();
        let mut parents = Vec::new();
        if self.boundary == Some(id) {
            self.grafts.insert(id);
        } else {
            for &p in &c.parents {
                parents.push(self.commit(p)?);
            }
        }
        let bare = self.tree(c.tree, &GitlinkOidMap::new());
        let tree = if let [record] = records.as_slice() {
            assert!(record.matches(&c));
            let gl: GitlinkOidMap = record.gitlinks().iter().map(|(&id, &d)| (id, *d.as_bytes())).collect();
            let tree = self.tree(c.tree, &gl);
            if tree != *record.tree().1.as_bytes() {
                return Err("tree");
            }
            for (computed, (_, claim)) in parents.iter().zip(record.parents()) {
                if computed.is_some_and(|(_, h3)| h3 != *claim.as_bytes()) {
                    return Err("parent");
                }
            }
            tree
        } else {
            bare
        };
        if parents.len() != c.parents.len() {
            return Ok(None);
        }
        let Some(ordered) = parents.into_iter().collect::<Option<Vec<_>>>() else { return Ok(None) };
        let (old, new): (Vec<_>, Vec<_>) = ordered.into_iter().unzip();
        let h1 = self.ctx.hash_commit(&build_canonical_commit(&bare, &old, &c.raw));
        let h3_from = |b: [u8; 32]| git_bolt::canonical::H3Digest::from_hex(&git_bolt::hex::to_hex(&b)).unwrap();
        let new_h3: Vec<_> = new.into_iter().map(h3_from).collect();
        let h3 = self.ctx.hash_commit(&git_bolt::canonical::build_canonical_commit_v3(&h3_from(tree), &new_h3, &c.raw));
        self.record("commit", id, h3);
        Ok(Some((h1, h3)))
    }
}

#[test]
fn independent_reference_matches_cold_warm_and_shallow_merges() {
    for fmt in ["sha1", "sha256"] {
        let mut r = Repo::new(fmt);
        fs::create_dir(r.repo.join("d")).unwrap();
        fs::write(r.repo.join("d/file"), "common").unwrap();
        r.commit("root");
        r.git(&["checkout", "-q", "-b", "left"]);
        let left = r.commit("plain arm");
        r.git(&["checkout", "-q", "main"]);
        r.commit("carrying arm");
        success(r.bolt().arg("__hook-post-commit").output().unwrap());
        let right = r.head();
        let plain = r.git(&["commit-tree", "HEAD^{tree}", "-p", &left, "-p", &right, "-m", "merge"]);
        let reverse = r.git(&["commit-tree", "HEAD^{tree}", "-p", &right, "-p", &left, "-m", "merge"]);
        r.git(&["update-ref", "refs/heads/main", &plain]);
        success(r.bolt().arg("__hook-post-commit").output().unwrap());
        let stamp = r.head();
        for shallow in [false, true] {
            if shallow {
                fs::write(r.repo.join(".git/shallow"), format!("{left}\n")).unwrap();
            }
            for target in [&plain, &reverse, &stamp] {
                let mut repo = GitRepo::open(Some(&r.repo)).unwrap();
                let id = repo.rev_parse_oid(target).unwrap();
                let boundary = shallow.then(|| repo.rev_parse_oid(&left).unwrap());
                let mut oracle = Reference {
                    repo: GitRepo::open(Some(&r.repo)).unwrap(),
                    ctx: ContextKeys::new(),
                    rows: BTreeSet::new(),
                    grafts: BTreeSet::new(),
                    boundary,
                };
                let expected = oracle.commit(id).unwrap();
                let report = inspect_commit_chain_oid(&mut repo, &oracle.ctx, &id, None, true, true).unwrap();
                assert_eq!(report.digest, expected.map(|(h1, _)| h1), "incorrect ordered digest");
                let mut session = git_bolt::chain::VerifySession::new(true);
                git_bolt::chain::verify_commit_chain_in_session_oid(&mut repo, &oracle.ctx, &id, None, true, &mut session).unwrap();
                assert_eq!(
                    session.links(&id).unwrap().digest,
                    expected.map(|(_, h3)| git_bolt::canonical::H3Digest::from_hex(&git_bolt::hex::to_hex(&h3)).unwrap())
                );
                assert_eq!(
                    report.status,
                    if target != &stamp {
                        CommitmentStatus::Absent
                    } else if shallow {
                        CommitmentStatus::Stale
                    } else {
                        CommitmentStatus::Verified
                    }
                );
                assert_eq!(
                    report.ancestry,
                    if shallow {
                        AncestryCoverageOid::ShallowBoundary { grafts: oracle.grafts.into_iter().collect() }
                    } else {
                        AncestryCoverageOid::CompleteToRoots
                    }
                );
                r.book = r.root.join(format!("book-{shallow}-{target}"));
                for _ in 0..2 {
                    r.visit(target);
                    let mut rows = BTreeSet::new();
                    for bytes in shards(&r.book).values() {
                        let nb = git_bolt::notebook::Notebook::parse_bytes(bytes).unwrap();
                        for (kind, oid, dig) in nb.iter() {
                            rows.insert(format!("{}\t{}\t{}", kind.as_str(), oid.to_hex(), git_bolt::hex::to_hex(&dig)));
                        }
                    }
                    assert_eq!(rows, oracle.rows);
                }
            }
        }
    }
}
