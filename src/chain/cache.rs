//! Per-operation memoization. Explicit audits have no persistent backing;
//! hooks optionally consult the sealed local Frontier cache (`bolt-frontier/`).

use super::links::Evidence;
use super::verify::{ClosedStamp, VerifiedCommitInfo};
use crate::cache::{Fact, Frontier, Scope, SealedClaim};
use crate::canonical::{B3Digest, B31Digest};
use crate::git::{GitOid, GitRepo, ObjKind};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

#[derive(Clone, Copy, Debug)]
pub(super) struct PlainTreeMemo {
    pub(super) height: usize,
    pub(super) legacy_gitlinks: usize,
    pub(super) digest: Option<B3Digest>,
}

/// A coverage-only visit can be upgraded. A truncated plain history cannot
/// produce a digest, even if requested again in the same session.
#[derive(Clone, Copy)]
pub(super) enum Value {
    CoverageOnly,
    Shallow(GitOid),
    Known(B3Digest),
}

pub(super) enum CommitMemo {
    // The public digest operation may use a carrying commit's claims as
    // inputs. It does not establish verification of those claims.
    DigestOnly(Value),
    Checked(Value, VerifiedCommitInfo),
    Cut(B3Digest, VerifiedCommitInfo),
}

impl CommitMemo {
    pub(super) fn value(&self) -> Value {
        match self {
            Self::DigestOnly(value) | Self::Checked(value, _) => *value,
            Self::Cut(d, _) => Value::Known(*d),
        }
    }

    pub(super) fn verified(&self) -> Option<&VerifiedCommitInfo> {
        match self {
            Self::DigestOnly(_) => None,
            Self::Checked(_, info) | Self::Cut(_, info) => Some(info),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum BlobMemo {
    Computed(B3Digest),
    Cut(B3Digest),
}

impl BlobMemo {
    fn digest(self) -> B3Digest {
        match self {
            Self::Computed(d) | Self::Cut(d) => d,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum TreeMemo {
    Computed(PlainTreeMemo),
    Cut(PlainTreeMemo),
}

impl TreeMemo {
    fn memo(self) -> PlainTreeMemo {
        match self {
            Self::Computed(m) | Self::Cut(m) => m,
        }
    }
}

/// Scratch values belong to one operation. Audit commands and public
/// digest callers always start with `memory_only()`.
pub struct DigestCache {
    blobs: HashMap<GitOid, BlobMemo>,
    trees: HashMap<GitOid, TreeMemo>,
    pub(super) commits: HashMap<GitOid, CommitMemo>,
    backing: Option<Box<Frontier>>,
    pub(super) pending: Evidence,
    pub(super) prior_claims: Evidence,
    cuts_hit: HashSet<GitOid>,
    loaded_claim_sets: HashMap<u32, Rc<Evidence>>,
    pub(super) coverage_trial: bool,
    pub(super) preloaded: Option<(GitOid, Vec<u8>)>,
}

impl DigestCache {
    pub fn memory_only() -> Self {
        Self {
            blobs: HashMap::new(),
            trees: HashMap::new(),
            commits: HashMap::new(),
            backing: None,
            pending: Evidence::default(),
            prior_claims: Evidence::default(),
            cuts_hit: HashSet::new(),
            loaded_claim_sets: HashMap::new(),
            coverage_trial: false,
            preloaded: None,
        }
    }

    pub(crate) fn for_hook(repo: &GitRepo, scope: Scope, reuse: bool) -> Self {
        Self { backing: Frontier::open(repo, scope, reuse).map(Box::new), ..Self::memory_only() }
    }

    fn lookup(&mut self, oid: &GitOid) -> Option<Fact> {
        self.backing.as_mut().and_then(|f| f.lookup(oid))
    }

    pub(super) fn record_input(&mut self, oid: &GitOid) {
        if let Some(f) = &mut self.backing {
            f.record_input(oid);
        }
    }

    pub(super) fn load_cut(&mut self, oid: &GitOid) {
        let (d, h3, legacy, asserted, claims_id, stamp) = match self.lookup(oid) {
            Some(Fact::Carrying(d, h3, n, c)) => (d, h3, n, 0, c, ClosedStamp::Legacy),
            Some(Fact::Named(d, h3, n, a, c)) => (d, h3, n, a, c, ClosedStamp::Named),
            Some(Fact::Plain(d, h3, n, c)) => (d, h3, n, 0, c, ClosedStamp::Plain),
            _ => return,
        };
        let open_claims = if claims_id == 0 {
            None
        } else if let Some(cached) = self.loaded_claim_sets.get(&claims_id) {
            Some(Rc::clone(cached))
        } else {
            let Some(f) = &self.backing else { return };
            let Some(sealed) = f.claim_set(claims_id) else { return };
            let Some(ev) = Evidence::from_sealed(sealed) else { return };
            let rc = Rc::new(ev);
            self.loaded_claim_sets.insert(claims_id, Rc::clone(&rc));
            Some(rc)
        };
        self.cuts_hit.insert(*oid);
        self.commits.insert(*oid, CommitMemo::Cut(d, VerifiedCommitInfo::complete(legacy, asserted, stamp, h3, open_claims)));
    }

    pub(super) fn get_verified(&self, oid: &GitOid) -> Option<&VerifiedCommitInfo> {
        self.commits.get(oid)?.verified()
    }

    pub(super) fn saw_tree(&self, oid: &GitOid) -> bool {
        self.trees.contains_key(oid)
    }

    pub(super) fn saw_blob(&self, oid: &GitOid) -> bool {
        self.blobs.contains_key(oid)
    }

    /// A detached claim could be about a subject behind a cut (or behind a second
    /// cut in a multi-branch/multi-ref session). Recheck the *whole* transaction
    /// without cuts before accepting any such result.
    pub(crate) fn needs_replay(&self) -> bool {
        if !self.pending.is_empty() && (self.coverage_trial || self.used_frontier()) {
            return true;
        }
        if self.cuts_hit.len() > 1
            && !self.prior_claims.is_empty()
            && let Some(f) = &self.backing
            && f.used
        {
            return self.prior_claims.any_subject_in(|oid| f.may_contain_oid(oid));
        }
        false
    }

    pub(crate) fn used_frontier(&self) -> bool {
        self.backing.as_ref().is_some_and(|f| f.used)
    }

    /// Consume this operation into facts for the unified local Frontier cache.
    /// On full repos, records all verified commits (zero arbitrary cap!), plus trees & blobs
    /// when `trees + blobs <= 200_000` (avoiding wasting hundreds of MiB persisting obsolete
    /// historical blobs/trees on multi-million-object cold clones while keeping incremental
    /// commits warm). On shallow clones (`!allow_commit_cuts`), records only trees & blobs.
    pub(crate) fn into_hook(self) -> Option<(Box<Frontier>, Vec<(GitOid, Fact)>, Vec<Vec<SealedClaim>>)> {
        let f = self.backing?;
        let allow_commits = f.allow_commit_cuts();
        let mut claim_sets: Vec<Vec<SealedClaim>> = f.existing_claim_sets().to_vec();
        let mut claim_index: HashMap<Vec<SealedClaim>, u32> = claim_sets.iter().enumerate().map(|(i, s)| (s.clone(), (i + 1) as u32)).collect();

        const MAX_CLAIMS_PER_COMMIT_CACHE: usize = 4096;
        const MAX_TOTAL_SEALED_CLAIMS: usize = 250_000;
        let mut total_sealed_claims: usize = claim_sets.iter().map(Vec::len).sum();
        let mut facts = Vec::new();
        if allow_commits {
            for (oid, m) in self.commits {
                let CommitMemo::Checked(Value::Known(d), info) = m else { continue };
                let (claims_id, pending_new_set) = match &info.open_claims {
                    None => (0, None),
                    Some(ev) if ev.is_empty() => (0, None),
                    Some(ev) => {
                        let Some(sealed) = ev.to_sealed() else { continue };
                        if sealed.len() > MAX_CLAIMS_PER_COMMIT_CACHE {
                            continue;
                        }
                        if let Some(&id) = claim_index.get(&sealed) {
                            (id, None)
                        } else if total_sealed_claims.saturating_add(sealed.len()) <= MAX_TOTAL_SEALED_CLAIMS {
                            let id = (claim_sets.len() + 1) as u32;
                            (id, Some(sealed))
                        } else {
                            continue;
                        }
                    }
                };
                if let Some(fact) = info.fact(d, claims_id) {
                    if let Some(sealed) = pending_new_set {
                        total_sealed_claims += sealed.len();
                        claim_sets.push(sealed.clone());
                        claim_index.insert(sealed, claims_id);
                    }
                    facts.push((oid, fact));
                }
            }
        }
        let persist_trees_blobs = !allow_commits || self.trees.len().saturating_add(self.blobs.len()) <= 200_000;
        if persist_trees_blobs {
            for (oid, m) in self.trees {
                if let TreeMemo::Computed(m) = m
                    && let Some(d) = m.digest
                {
                    facts.push((oid, Fact::Tree(d, m.height, m.legacy_gitlinks)));
                }
            }
            for (oid, m) in self.blobs {
                if let BlobMemo::Computed(d) = m {
                    facts.push((oid, Fact::Blob(d)));
                }
            }
        }
        Some((f, facts, claim_sets))
    }

    pub(super) fn write_stamp(&mut self, repo: &GitRepo, bytes: &[u8]) -> Result<GitOid, super::ChainError> {
        use super::ChainError;
        let changed = || ChainError::store_failure("object store changed during stamping; retry");
        let oid = repo.hash_object_write_oid(ObjKind::Commit, bytes).map_err(ChainError::store_failure)?;
        if let Some(f) = &mut self.backing
            && !f.after_stamp()
            && f.used
        {
            return Err(changed());
        }
        Ok(oid)
    }

    pub(crate) fn persist_stamp(self) {
        if self.needs_replay() {
            return;
        }
        if let Some((f, facts, claim_sets)) = self.into_hook() {
            let _ = f.publish(None, facts.into_iter(), claim_sets);
        }
    }

    pub fn get_blob_oid(&self, oid: &GitOid) -> Option<B3Digest> {
        self.blobs.get(oid).map(|m| m.digest())
    }

    pub(super) fn blob(&mut self, oid: &GitOid) -> Option<B3Digest> {
        if let Some(d) = self.get_blob_oid(oid) {
            return Some(d);
        }
        if let Some(Fact::Blob(d)) = self.lookup(oid) {
            self.cuts_hit.insert(*oid);
            self.blobs.insert(*oid, BlobMemo::Cut(d));
            return Some(d);
        }
        None
    }

    pub(super) fn put_blob(&mut self, oid: GitOid, dig: B3Digest) {
        self.record_input(&oid);
        self.blobs.insert(oid, BlobMemo::Computed(dig));
    }

    pub(super) fn absorb_prefetched(&mut self, blobs: HashMap<GitOid, BlobMemo>, trees: HashMap<GitOid, TreeMemo>) {
        if self.backing.is_some() {
            for oid in blobs.keys() {
                self.record_input(oid);
            }
            for oid in trees.keys() {
                self.record_input(oid);
            }
        }
        if self.blobs.is_empty() {
            self.blobs = blobs;
        } else {
            self.blobs.reserve(blobs.len());
            for (oid, memo) in blobs {
                // Never overwrite an already-recorded in-session entry with a Cut wrapper.
                self.blobs.entry(oid).or_insert(memo);
            }
        }
        if self.trees.is_empty() {
            self.trees = trees;
        } else {
            self.trees.reserve(trees.len());
            for (oid, memo) in trees {
                // Never overwrite an existing Computed memo with Cut or replace Some(digest) with None.
                match self.trees.get(&oid) {
                    Some(existing) if existing.memo().digest.is_some() => {}
                    _ if memo.memo().digest.is_some() => {
                        self.trees.insert(oid, memo);
                    }
                    None => {
                        self.trees.insert(oid, memo);
                    }
                    _ => {}
                }
            }
        }
    }

    pub fn get_tree_plain_oid(&self, oid: &GitOid) -> Option<(B3Digest, usize)> {
        let m = self.trees.get(oid)?.memo();
        Some((m.digest?, m.height))
    }

    pub(super) fn get_plain_tree_memo(&mut self, oid: &GitOid) -> Option<PlainTreeMemo> {
        if let Some(hit) = self.trees.get(oid) {
            return Some(hit.memo());
        }
        let Fact::Tree(d, height, legacy_gitlinks) = self.lookup(oid)? else { return None };
        let memo = PlainTreeMemo { height, legacy_gitlinks, digest: Some(d) };
        self.cuts_hit.insert(*oid);
        self.trees.insert(*oid, TreeMemo::Cut(memo));
        Some(memo)
    }

    pub(super) fn put_tree_plain(&mut self, oid: GitOid, memo: PlainTreeMemo) {
        if memo.digest.is_some() || !self.trees.contains_key(&oid) {
            self.trees.insert(oid, TreeMemo::Computed(memo));
        }
    }

    pub fn get_commit_oid(&self, oid: &GitOid) -> Option<B3Digest> {
        match self.commits.get(oid)?.value() {
            Value::Known(d) => Some(d),
            _ => None,
        }
    }

    /// Return cached `(H1, b31)` digests for a commit ONLY when both are already complete
    /// in memory (`Checked(Known, ..)` with no failure status / `Cut`) or stored in the warm
    /// local Frontier cache with zero open claims (`claims_id == 0`, recording `cuts_hit` so
    /// multi-cut replay detection stays sound).
    pub(crate) fn cached_commit_ids(&mut self, oid: &GitOid) -> Option<(Option<B3Digest>, Option<B31Digest>)> {
        if let Some(m) = self.commits.get(oid) {
            match m {
                CommitMemo::Checked(Value::Known(d), info) | CommitMemo::Cut(d, info) if info.links.digest.is_some() && !info.status.is_failure() => {
                    return Some((Some(*d), info.links.digest));
                }
                _ => {}
            }
        }
        match self.lookup(oid)? {
            Fact::Plain(h1, b31, _, 0) | Fact::Carrying(h1, b31, _, 0) | Fact::Named(h1, b31, _, _, 0) => {
                self.cuts_hit.insert(*oid);
                Some((Some(h1), Some(b31)))
            }
            _ => None,
        }
    }

    pub(super) fn verified_count(&self) -> usize {
        self.commits.values().filter(|m| m.verified().is_some_and(|info| info.status == super::verify::CommitmentStatus::Verified)).count()
    }

    /// Computed blob, plain tree and commit digests. Excludes already
    /// covered cuts and operation-local trees with gitlink assertions.
    pub fn iter_computed_digests(&self) -> impl Iterator<Item = (ObjKind, GitOid, B3Digest)> + '_ {
        let blobs = self.blobs.iter().filter_map(|(&oid, &m)| match m {
            BlobMemo::Computed(d) => Some((ObjKind::Blob, oid, d)),
            BlobMemo::Cut(_) => None,
        });
        let trees = self.trees.iter().filter_map(|(&oid, &m)| match m {
            TreeMemo::Computed(m) => Some((ObjKind::Tree, oid, m.digest?)),
            TreeMemo::Cut(_) => None,
        });
        let commits = self.commits.iter().filter_map(|(&oid, m)| match m {
            CommitMemo::Checked(_, info) => info.links.digest.map(|h3| (ObjKind::Commit, oid, *h3.as_bytes())),
            _ => None,
        });
        blobs.chain(trees).chain(commits)
    }
    /// Computed legacy H1 commit digests (`oid -> H1`) for read-only verification against
    /// unmigrated legacy v1-v4 `.tsv` Notebook shards (avoiding false exit-2 alarms on
    /// stamped v3/v4 commits where `H1 != H3` during upgrade to v5 binary `.nb` shards).
    pub(crate) fn computed_legacy_h1_commits(&self) -> HashMap<GitOid, B3Digest> {
        self.commits
            .iter()
            .filter_map(|(&oid, m)| match m {
                CommitMemo::Checked(Value::Known(h1), _) => Some((oid, *h1)),
                _ => None,
            })
            .collect()
    }
}

#[cfg(test)]
mod frontier_lean_conformance {
    use super::*;
    use crate::cache::SealedClaim;
    use crate::canonical::B31Digest;
    use crate::git::TempDirGuard;
    use std::process::Command;

    #[test]
    fn needs_replay_matches_lean_frontier_vectors() {
        let guard = TempDirGuard::create("lean-frontier").unwrap();
        let dir = guard.path().to_path_buf();

        let null_cfg = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let st = Command::new("git")
            .args(["init", "-q", "--object-format=sha1", dir.to_str().unwrap()])
            .env("GIT_CONFIG_GLOBAL", null_cfg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap();
        assert!(st.success(), "git init failed");

        let repo = GitRepo::open(Some(&dir)).unwrap();
        let present_oid = repo.hash_object_write_oid(ObjKind::Blob, b"lean-frontier-present\n").unwrap();
        let absent_oid = GitOid::Sha1([0xee; 20]);
        assert_ne!(present_oid, absent_oid);

        // Publish an empty local Frontier cache so `Frontier::open(..., reuse=true)` loads it.
        if let Some(f) = Frontier::open(&repo, Scope::Storage, false) {
            let _ = f.publish(None, std::iter::empty(), Vec::new());
        }

        let vectors = include_str!("../../lean/test-vectors.txt");
        let mut id = String::new();
        let mut pending_n = 0usize;
        let mut prior_spec = String::new();
        let mut cuts_n = 0usize;
        let mut used_frontier = false;
        let mut coverage_trial = false;
        let mut checked = 0usize;

        for line in vectors.lines() {
            if let Some(rest) = line.strip_prefix("FRONTIER_CASE ") {
                id = rest.to_owned();
            } else if let Some(rest) = line.strip_prefix("FRONTIER_INPUT ") {
                for tok in rest.split_whitespace() {
                    let (k, v) = tok.split_once('=').expect("kv");
                    match k {
                        "pending" => pending_n = v.parse().unwrap(),
                        "prior" => prior_spec = v.to_owned(),
                        "cuts" => cuts_n = v.parse().unwrap(),
                        "used" => used_frontier = v == "true",
                        "trial" => coverage_trial = v == "true",
                        other => panic!("unexpected FRONTIER_INPUT key {other}"),
                    }
                }
            } else if let Some(rest) = line.strip_prefix("FRONTIER_EXPECTED ") {
                let expected = rest == "true";
                let mut cache = DigestCache::for_hook(&repo, Scope::Storage, true);
                cache.coverage_trial = coverage_trial;
                if let Some(f) = &mut cache.backing {
                    f.used = used_frontier;
                } else {
                    panic!("expected Frontier backing for case {id}");
                }
                for i in 0..cuts_n {
                    let mut raw = [0u8; 20];
                    raw[0] = (i as u8) + 1;
                    cache.cuts_hit.insert(GitOid::Sha1(raw));
                }
                if pending_n > 0 {
                    let claim = SealedClaim::Commit {
                        id: present_oid,
                        carrier: GitOid::Sha1([0xaa; 20]),
                        is_gitlink: false,
                        digest: B31Digest::from_bytes([0x11; 32]),
                    };
                    cache.pending = Evidence::from_sealed(&[claim]).expect("sealed pending");
                }
                if prior_spec != "-" {
                    let mut claims = Vec::new();
                    for (idx, kind) in prior_spec.split(',').enumerate() {
                        let oid = match kind {
                            "present" => present_oid,
                            "absent" => absent_oid,
                            other => panic!("unexpected prior kind {other}"),
                        };
                        let mut d = [0x22; 32];
                        d[0] = idx as u8;
                        claims.push(SealedClaim::Commit { id: oid, carrier: GitOid::Sha1([0xbb; 20]), is_gitlink: false, digest: B31Digest::from_bytes(d) });
                    }
                    cache.prior_claims = Evidence::from_sealed(&claims).expect("sealed prior");
                }
                assert_eq!(
                    cache.needs_replay(),
                    expected,
                    "Lean L3 FRONTIER_CASE {id}: Rust DigestCache::needs_replay disagreed with GitBolt.Frontier.needsReplay"
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 11, "expected all 11 Lean L3 frontier cases");
    }

    #[test]
    fn blob_cut_records_cuts_hit_and_persist_stamp_skips_when_needs_replay() {
        let guard = TempDirGuard::create("v41-blob-cut").unwrap();
        let dir = guard.path().to_path_buf();
        let null_cfg = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let st = Command::new("git")
            .args(["init", "-q", "--object-format=sha1", dir.to_str().unwrap()])
            .env("GIT_CONFIG_GLOBAL", null_cfg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap();
        assert!(st.success());

        let repo = GitRepo::open(Some(&dir)).unwrap();
        let blob_oid = repo.hash_object_write_oid(ObjKind::Blob, b"blob-cut-payload\n").unwrap();
        // Pack the blob (anchored by a commit) so GBFR v4's Cutoff treats it as a stable packed cut.
        let mut tree_raw = b"100644 f\0".to_vec();
        tree_raw.extend_from_slice(blob_oid.as_bytes());
        let tree_oid = repo.hash_object_write_oid(ObjKind::Tree, &tree_raw).unwrap();
        let commit_raw = format!("tree {}\nauthor A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000\n\nc\n", tree_oid.to_hex());
        let commit_oid = repo.hash_object_write_oid(ObjKind::Commit, commit_raw.as_bytes()).unwrap();
        let _ = repo.run_output(["update-ref", "refs/heads/main", &commit_oid.to_hex()]).unwrap();
        let _ = repo.run_output(["repack", "-adq"]).unwrap();
        let blob_dig = [0x42u8; 32];
        let mut pub_cache = DigestCache::for_hook(&repo, Scope::Storage, true);
        pub_cache.put_blob(blob_oid, blob_dig);
        pub_cache.persist_stamp();

        let mut cache = DigestCache::for_hook(&repo, Scope::Storage, true);
        assert_eq!(cache.blob(&blob_oid), Some(blob_dig));
        assert!(cache.saw_blob(&blob_oid), "Fact::Blob frontier cut must populate self.blobs");
        assert_eq!(cache.get_blob_oid(&blob_oid), Some(blob_dig));
        assert!(cache.cuts_hit.contains(&blob_oid), "Fact::Blob frontier cut must insert into cuts_hit");
        assert_eq!(cache.iter_computed_digests().count(), 0, "BlobMemo::Cut must be excluded from computed digests");

        // Ensure persist_stamp refuses to publish facts when needs_replay() is true.
        let extra_oid = repo.hash_object_write_oid(ObjKind::Blob, b"should-not-publish\n").unwrap();
        cache.put_blob(extra_oid, [0x77u8; 32]);
        let claim = SealedClaim::Commit { id: blob_oid, carrier: GitOid::Sha1([0xaa; 20]), is_gitlink: false, digest: B31Digest::from_bytes([0x11; 32]) };
        cache.pending = Evidence::from_sealed(&[claim]).unwrap();
        assert!(cache.needs_replay());
        cache.persist_stamp();

        let mut verify_cache = DigestCache::for_hook(&repo, Scope::Storage, true);
        assert_eq!(verify_cache.blob(&extra_oid), None, "un-replayed session must NOT seal facts into bolt-frontier");

        // Regression test (v4.1.0-r2 audit): cached_commit_ids MUST record cuts_hit on claims_id == 0
        // frontier commit hits and return None on claims_id != 0 hits so open claims cannot bypass replay!
        let c2_raw = format!("tree {}\nparent {}\nauthor A <a@e> 2 +0000\ncommitter A <a@e> 2 +0000\n\nc2\n", tree_oid.to_hex(), commit_oid.to_hex());
        let c2_oid = repo.hash_object_write_oid(ObjKind::Commit, c2_raw.as_bytes()).unwrap();
        let _ = repo.run_output(["update-ref", "refs/heads/main", &c2_oid.to_hex()]).unwrap();
        let _ = repo.run_output(["repack", "-adq"]).unwrap();

        let h1_c1 = [0x11u8; 32];
        let b31_c1 = B31Digest::from_bytes([0x22u8; 32]);
        let h1_c2 = [0x33u8; 32];
        let b31_c2 = B31Digest::from_bytes([0x44u8; 32]);
        let open_claim = SealedClaim::Commit { id: commit_oid, carrier: c2_oid, is_gitlink: false, digest: B31Digest::from_bytes([0x99; 32]) };
        let open_ev = Rc::new(Evidence::from_sealed(&[open_claim]).unwrap());

        use super::super::LinkReport;
        use super::super::verify::{CommitmentStatus, SubmoduleCoverage, VerifiedCommitInfo};
        let mut pub_c = DigestCache::for_hook(&repo, Scope::Storage, true);
        let mk_info = |b31: B31Digest, open: Option<Rc<Evidence>>| VerifiedCommitInfo {
            links: LinkReport { digest: Some(b31), ..LinkReport::default() },
            status: CommitmentStatus::Absent,
            unknown_companion_algorithms: Vec::new(),
            reachable_grafts: None,
            tip_submodules: SubmoduleCoverage::default(),
            open_claims: open,
        };
        pub_c.commits.insert(commit_oid, CommitMemo::Checked(Value::Known(h1_c1), mk_info(b31_c1, None)));
        pub_c.commits.insert(c2_oid, CommitMemo::Checked(Value::Known(h1_c2), mk_info(b31_c2, Some(open_ev))));
        pub_c.persist_stamp();

        let mut r2_cache = DigestCache::for_hook(&repo, Scope::Storage, true);
        // claims_id == 0 commit hits fast path AND records cuts_hit!
        assert_eq!(r2_cache.cached_commit_ids(&commit_oid), Some((Some(h1_c1), Some(b31_c1))));
        assert!(r2_cache.cuts_hit.contains(&commit_oid), "cached_commit_ids must insert claims_id==0 frontier hit into cuts_hit");
        // claims_id != 0 commit MUST return None so update_index routes through load_cut!
        assert_eq!(r2_cache.cached_commit_ids(&c2_oid), None, "cached_commit_ids must not bypass claims_id != 0 frontier hits");
    }
}
