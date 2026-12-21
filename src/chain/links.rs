//! Copyable `b31` observations (`SPEC.md §3`). A role tells us where a measurement was made,
//! not what to measure after the enclosing commit has been rewritten.

use super::cache::CommitMemo;
use super::hash::{GitlinkLookup, compute_tree_digest_with_lookup};
use super::{ChainError, CommitClassOid, DigestCache, ParsedCommitOid, SubmoduleCoverage};
use crate::base32::B3_CROCKFORD_LEN;
use crate::canonical::{B31_TOKEN, B31Digest, ContextKeys, LINKS_TOKEN};
use crate::git::{GitOid, GitRepo, ObjectFormat};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write;

/// Submodule commit OID -> `b31` commit digest assertions carried in a `bolt-links b31` record (`g=`).
pub type B31GitlinkMap = BTreeMap<GitOid, B31Digest>;

type Pair = (GitOid, B31Digest);

/// A syntactically valid `b31` observation, independent of the carrier's object format and links.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkRecord {
    pub(super) tree: Pair,
    pub(super) parents: Vec<Pair>,
    pub(super) gitlinks: B31GitlinkMap,
}

impl LinkRecord {
    /// Construct a valid single-format `b31` observation record.
    pub fn new(tree: Pair, parents: Vec<Pair>, gitlinks: B31GitlinkMap) -> Result<Self, ChainError> {
        let fmt = tree.0.format();
        if parents.iter().any(|(id, _)| id.format() != fmt) || gitlinks.keys().any(|id| id.format() != fmt) {
            return Err(ChainError::malformed("bolt-links entries must share one native object format"));
        }
        let mut commits = HashMap::with_capacity(parents.len() + gitlinks.len());
        for &(id, digest) in &parents {
            if id == tree.0 {
                return Err(ChainError::malformed("bolt-links tree ID cannot also appear as a parent"));
            }
            if commits.insert(id, digest).is_some_and(|prev| prev != digest) {
                return Err(ChainError::malformed("conflicting digests for duplicate parent in bolt-links"));
            }
        }
        for (&id, &digest) in &gitlinks {
            if id == tree.0 {
                return Err(ChainError::malformed("bolt-links tree ID cannot also appear as a gitlink"));
            }
            if commits.get(&id).is_some_and(|&prev| prev != digest) {
                return Err(ChainError::malformed("conflicting parent and gitlink digests for the same commit in bolt-links"));
            }
        }
        Ok(Self { tree, parents, gitlinks })
    }

    pub fn format(&self) -> ObjectFormat {
        self.tree.0.format()
    }
    pub fn tree(&self) -> Pair {
        self.tree
    }
    pub fn parents(&self) -> &[Pair] {
        &self.parents
    }
    pub fn gitlinks(&self) -> &B31GitlinkMap {
        &self.gitlinks
    }

    /// Exact byte length of [`Self::encode`] without the trailing LF.
    pub fn encoded_len(&self) -> usize {
        let fmt = self.format();
        let prefix = "bolt-links ".len() + B31_TOKEN.len() + 1 + fmt.as_str().len();
        let pair_len = 3 + fmt.hex_len() + 1 + B3_CROCKFORD_LEN;
        prefix.saturating_add(pair_len.saturating_mul(1 + self.parents.len() + self.gitlinks.len()))
    }

    /// Single-line canonical wire encoding (`SPEC.md §3`, without trailing LF):
    /// `bolt-links b31 <sha1|sha256> t=<oid-hex>:<52-crockford> [p=...] [g=...]`.
    pub fn encode(&self) -> String {
        let fmt = self.format();
        let mut line = String::with_capacity(self.encoded_len());
        write!(line, "bolt-links {B31_TOKEN} {} t={}:{}", fmt.as_str(), self.tree.0.to_hex(), self.tree.1.to_crockford()).unwrap();
        for (id, d) in &self.parents {
            write!(line, " p={}:{}", id.to_hex(), d.to_crockford()).unwrap();
        }
        for (id, d) in &self.gitlinks {
            write!(line, " g={}:{}", id.to_hex(), d.to_crockford()).unwrap();
        }
        line
    }

    /// Exact structural agreement, including parent order and multiplicity. Not verification.
    pub fn matches(&self, parsed: &ParsedCommitOid) -> bool {
        self.tree.0 == parsed.tree && self.parents.iter().map(|p| p.0).eq(parsed.parents.iter().copied())
    }
}

/// True iff this commit carries a structurally current stamp of either generation
/// (not a verification verdict; shared by `LinkReport::plan` and `status`/`doctor`).
pub(crate) fn is_carrying_commit(parsed: &ParsedCommitOid, records: &[LinkRecord]) -> bool {
    matches!(parsed.class, CommitClassOid::Carrying { .. }) || (!matches!(parsed.class, CommitClassOid::Stale) && matches!(records, [r] if r.matches(parsed)))
}

fn malformed(reason: &str) -> ChainError {
    ChainError::malformed(format!("malformed bolt-links: {reason}"))
}

fn pair(field: &str, fmt: ObjectFormat) -> Result<Pair, ChainError> {
    let (id, digest) = field.split_once(':').ok_or_else(|| malformed("expected oid:digest"))?;
    let id = GitOid::from_hex(id, fmt).map_err(|_| malformed("invalid native object ID"))?;
    let digest = B31Digest::from_crockford(digest).map_err(|_| malformed("invalid b31 Crockford Base32 digest"))?;
    Ok((id, digest))
}

pub(super) fn parse_line(line: &[u8], continued: bool, records: &mut Vec<LinkRecord>, unknown: &mut BTreeSet<String>) -> Result<(), ChainError> {
    if line == b"bolt-links" || line.starts_with(b"bolt-links\t") || line.starts_with(b"bolt-links\r") {
        return Err(malformed("missing algorithm"));
    }
    let Some(rest) = line.strip_prefix(b"bolt-links ") else { return Ok(()) };
    let token = rest.split(|&b| b == b' ').next().unwrap_or_default();
    if token.is_empty() || !token.iter().all(u8::is_ascii_graphic) {
        return Err(malformed("invalid algorithm"));
    }
    if token == LINKS_TOKEN.as_bytes() {
        // Frozen 5.0/5.1 `blake3-v3` record: handled separately by `legacy_v3`, never treated as `b31`.
        return Ok(());
    }
    if token != B31_TOKEN.as_bytes() {
        unknown.insert(String::from_utf8_lossy(token).into_owned());
        return Ok(());
    }
    if continued {
        return Err(malformed("continuations are not allowed"));
    }
    let mut fields = std::str::from_utf8(rest).map_err(|_| malformed("non-ASCII record"))?.split(' ').skip(1);
    let fmt = fields.next().and_then(ObjectFormat::from_name).ok_or_else(|| malformed("expected sha1 or sha256"))?;
    let tree = pair(fields.next().and_then(|s| s.strip_prefix("t=")).ok_or_else(|| malformed("missing tree"))?, fmt)?;
    let mut parents = Vec::new();
    let mut gitlinks = B31GitlinkMap::new();
    for field in fields {
        if let Some(value) = field.strip_prefix("p=")
            && gitlinks.is_empty()
        {
            parents.push(pair(value, fmt)?);
        } else if let Some(value) = field.strip_prefix("g=") {
            let (sub, digest) = pair(value, fmt)?;
            if gitlinks.last_key_value().is_some_and(|(&prev, _)| prev >= sub) {
                return Err(malformed("gitlink IDs must be strictly increasing"));
            }
            gitlinks.insert(sub, digest);
        } else {
            return Err(malformed("unexpected field or field order"));
        }
    }
    records.push(LinkRecord::new(tree, parents, gitlinks)?);
    Ok(())
}

/// Authoritative provenance of the gitlink assertion map selected for a commit's tree under `b31`.
/// Pure `b31` — zero fallback to legacy `bolt-gitlink` headers.
#[derive(Clone, Copy)]
pub(super) enum SelectedTreeMap<'a> {
    None,
    Named(&'a B31GitlinkMap),
    Ambiguous,
}

/// Select `b31` gitlink context strictly from well-formed `bolt-links b31` records naming `tree`.
pub(super) fn select_tree_map<'a>(records: &'a [LinkRecord], tree: GitOid) -> SelectedTreeMap<'a> {
    let mut maps = records.iter().filter(|r| r.tree.0 == tree).map(|r| &r.gitlinks);
    let Some(first) = maps.next() else {
        return SelectedTreeMap::None;
    };
    if maps.all(|map| map == first) { SelectedTreeMap::Named(first) } else { SelectedTreeMap::Ambiguous }
}

/// Authoritative state of the commit's root tree under `b31`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TreeCoverage {
    /// Tree was not hashed (coverage-only hook trial or unmeasured plain commit).
    #[default]
    NotMeasured,
    Uncovered {
        digest: B31Digest,
        submodules: SubmoduleCoverage,
    },
    /// Root tree matched a `b31` `t=` record (`digest` is `Some` on raw walks and
    /// `None` only on hook-internal link-closed frontier cuts).
    Verified {
        digest: Option<B31Digest>,
        submodules: SubmoduleCoverage,
    },
    Ambiguous,
}

impl TreeCoverage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotMeasured | Self::Uncovered { .. } => "uncovered",
            Self::Verified { .. } => "verified",
            Self::Ambiguous => "ambiguous",
        }
    }

    pub const fn digest(self) -> Option<B31Digest> {
        match self {
            Self::Uncovered { digest, .. } => Some(digest),
            Self::Verified { digest, .. } => digest,
            Self::NotMeasured | Self::Ambiguous => None,
        }
    }

    pub const fn submodules(self) -> Option<SubmoduleCoverage> {
        match self {
            Self::Uncovered { submodules, .. } | Self::Verified { submodules, .. } => Some(submodules),
            Self::NotMeasured | Self::Ambiguous => None,
        }
    }
}

/// Single authoritative v3 link-coverage summary for a commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkStatus {
    None,
    Copied,
    Partial,
    Verified,
}

impl LinkStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Copied => "copied",
            Self::Partial => "partial",
            Self::Verified => "verified",
        }
    }
}

/// Evidence for one of the actual parents, in the carrier's order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParentCoverage {
    Uncovered,
    Unchecked,
    Verified,
}

impl ParentCoverage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uncovered => "uncovered",
            Self::Unchecked => "unchecked",
            Self::Verified => "verified",
        }
    }
}

/// Results for the `b31` profile only. `VerifyReportOid::digest` continues to mean H1.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkReport {
    /// Recomputed `b31` commit digest, even on plain or stale commits, when full inputs exist.
    pub digest: Option<B31Digest>,
    /// Authoritative root tree state under `b31`.
    pub tree: TreeCoverage,
    pub records: usize,
    pub current: bool,
    pub legacy_verified: bool,
    pub parents: Vec<ParentCoverage>,
}

impl LinkReport {
    pub const fn tree_digest(&self) -> Option<B31Digest> {
        self.tree.digest()
    }

    pub const fn submodules(&self) -> Option<SubmoduleCoverage> {
        self.tree.submodules()
    }

    pub const fn tree_checked(&self) -> bool {
        matches!(self.tree, TreeCoverage::Verified { .. })
    }

    pub const fn is_ambiguous(&self) -> bool {
        matches!(self.tree, TreeCoverage::Ambiguous)
    }

    pub const fn tree_label(&self) -> &'static str {
        self.tree.as_str()
    }

    /// Exactly one writer-form stamp, with every required direct link checked.
    pub fn verified(&self) -> bool {
        self.current && self.digest.is_some() && self.tree_checked() && self.parents.iter().all(|p| *p == ParentCoverage::Verified)
    }

    pub fn status(&self) -> LinkStatus {
        if self.verified() {
            LinkStatus::Verified
        } else if self.current {
            LinkStatus::Partial
        } else if self.records > 0 {
            LinkStatus::Copied
        } else {
            LinkStatus::None
        }
    }

    pub(super) fn plan(parsed: &ParsedCommitOid, records: &[LinkRecord], tree: TreeCoverage) -> Self {
        let aligned = matches!(records, [r] if r.matches(parsed));
        let parents = if aligned {
            vec![ParentCoverage::Unchecked; parsed.parents.len()]
        } else if records.is_empty() {
            vec![ParentCoverage::Uncovered; parsed.parents.len()]
        } else {
            let named: HashSet<_> = records.iter().flat_map(|r| r.parents.iter().map(|p| p.0)).collect();
            parsed.parents.iter().map(|id| if named.contains(id) { ParentCoverage::Unchecked } else { ParentCoverage::Uncovered }).collect()
        };
        Self {
            digest: None,
            tree,
            records: records.len(),
            current: aligned && !matches!(parsed.class, CommitClassOid::Carrying { .. } | CommitClassOid::Stale),
            legacy_verified: matches!(parsed.class, CommitClassOid::Carrying { .. }),
            parents,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClaimRole {
    Tree,
    Parent,
    Gitlink,
}

impl ClaimRole {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Tree => "t",
            Self::Parent => "p",
            Self::Gitlink => "g",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Claim {
    carrier: GitOid,
    role: ClaimRole,
    digest: B31Digest,
}

impl Claim {
    fn check(self, id: GitOid, measured: B31Digest) -> Result<(), ChainError> {
        if measured != self.digest {
            return Err(ChainError::mismatch(format!(
                "bolt-links {} mismatch for {} {}: header b3:{} on {}, computed b3:{}",
                self.role.as_str(),
                id.format().as_str(),
                id.to_hex(),
                self.digest.to_crockford(),
                self.carrier.to_hex(),
                measured.to_crockford()
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Evidence {
    commits: BTreeMap<GitOid, Claim>,
    trees: BTreeMap<(GitOid, B31GitlinkMap), Claim>,
}

fn record<K: Ord>(map: &mut BTreeMap<K, Claim>, key: K, id: GitOid, claim: Claim) -> Result<(), ChainError> {
    let prior = map.entry(key).or_insert(claim);
    if prior.digest != claim.digest {
        return Err(ChainError::mismatch(format!(
            "conflicting bolt-links observations for {} {}: {}=b3:{} on {} vs {}=b3:{} on {}",
            id.format().as_str(),
            id.to_hex(),
            prior.role.as_str(),
            prior.digest.to_crockford(),
            prior.carrier.to_hex(),
            claim.role.as_str(),
            claim.digest.to_crockford(),
            claim.carrier.to_hex()
        )));
    }
    Ok(())
}

impl Evidence {
    pub(super) fn is_empty(&self) -> bool {
        self.commits.is_empty() && self.trees.is_empty()
    }

    pub(super) fn len(&self) -> usize {
        self.commits.len() + self.trees.len()
    }

    pub(super) fn any_subject_in(&self, mut pred: impl FnMut(&GitOid) -> bool) -> bool {
        self.commits.keys().any(&mut pred) || self.trees.keys().any(|(id, _)| pred(id))
    }

    pub(super) fn contains_commit_claim(&self, id: &GitOid, digest: B31Digest) -> bool {
        self.commits.get(id).is_some_and(|c| c.digest == digest)
    }

    pub(super) fn contains_tree_claim(&self, id: &GitOid, map: &B31GitlinkMap, digest: B31Digest) -> bool {
        self.trees.get(&(*id, map.clone())).is_some_and(|c| c.digest == digest)
    }

    pub(super) fn check_commit(&self, id: GitOid, measured: B31Digest) -> Result<(), ChainError> {
        if self.trees.range((id, B31GitlinkMap::new())..).next().is_some_and(|((tid, _), _)| *tid == id) {
            return Err(ChainError::malformed(format!("bolt-links object kind mismatch for {}", id.to_hex())));
        }
        if let Some(claim) = self.commits.get(&id) {
            claim.check(id, measured)?;
        }
        Ok(())
    }

    pub(super) fn merge_from(&mut self, other: &Self) -> Result<(), ChainError> {
        for (&id, &claim) in &other.commits {
            record(&mut self.commits, id, id, claim)?;
        }
        for ((id, map), &claim) in &other.trees {
            record(&mut self.trees, (*id, map.clone()), *id, claim)?;
        }
        Ok(())
    }

    pub(super) fn subtract_identical(&self, prior: &Self) -> Self {
        let mut out = Self::default();
        for (&id, &claim) in &self.commits {
            if !prior.contains_commit_claim(&id, claim.digest) {
                out.commits.insert(id, claim);
            }
        }
        for ((id, map), &claim) in &self.trees {
            if !prior.contains_tree_claim(id, map, claim.digest) {
                out.trees.insert((*id, map.clone()), claim);
            }
        }
        out
    }

    pub(super) fn from_sealed(sealed: &[crate::cache::SealedClaim]) -> Option<Self> {
        let mut ev = Self::default();
        for item in sealed {
            match item {
                crate::cache::SealedClaim::Commit { id, carrier, is_gitlink, digest } => {
                    let role = if *is_gitlink { ClaimRole::Gitlink } else { ClaimRole::Parent };
                    record(&mut ev.commits, *id, *id, Claim { carrier: *carrier, role, digest: *digest }).ok()?;
                }
                crate::cache::SealedClaim::Tree { id, carrier, gitlinks, digest } => {
                    record(&mut ev.trees, (*id, gitlinks.clone()), *id, Claim { carrier: *carrier, role: ClaimRole::Tree, digest: *digest }).ok()?;
                }
            }
        }
        Some(ev)
    }

    pub(super) fn to_sealed(&self) -> Option<Vec<crate::cache::SealedClaim>> {
        let mut out = Vec::with_capacity(self.len());
        for (&id, &claim) in &self.commits {
            out.push(crate::cache::SealedClaim::Commit { id, carrier: claim.carrier, is_gitlink: claim.role == ClaimRole::Gitlink, digest: claim.digest });
        }
        for ((id, map), &claim) in &self.trees {
            out.push(crate::cache::SealedClaim::Tree { id: *id, carrier: claim.carrier, gitlinks: map.clone(), digest: claim.digest });
        }
        Some(out)
    }

    pub(super) fn add(&mut self, carrier: GitOid, links: &LinkRecord) -> Result<(), ChainError> {
        for &(id, digest) in &links.parents {
            record(&mut self.commits, id, id, Claim { carrier, role: ClaimRole::Parent, digest })?;
        }
        for (&id, &digest) in &links.gitlinks {
            record(&mut self.commits, id, id, Claim { carrier, role: ClaimRole::Gitlink, digest })?;
        }
        let (id, digest) = links.tree;
        record(&mut self.trees, (id, links.gitlinks.clone()), id, Claim { carrier, role: ClaimRole::Tree, digest })
    }

    /// True if any open claim can be discharged (or triggers a kind mismatch) against objects in this walk.
    pub(super) fn has_resolved(&self, cache: &DigestCache, done: &HashMap<GitOid, CommitMemo>) -> bool {
        self.commits.keys().any(|id| {
            cache.saw_tree(id)
                || cache.saw_blob(id)
                || done.get(id).or_else(|| cache.commits.get(id)).and_then(CommitMemo::verified).and_then(|v| v.links.digest).is_some()
        }) || self
            .trees
            .keys()
            .any(|(id, _)| cache.saw_tree(id) || cache.saw_blob(id) || done.contains_key(id) || cache.commits.contains_key(id) || self.commits.contains_key(id))
    }

    /// Discharge claims already resolved by objects verified in this walk, returning remaining open claims.
    pub(super) fn retain_unresolved(&mut self, cache: &DigestCache, done: &HashMap<GitOid, CommitMemo>) {
        self.commits.retain(|id, _| done.get(id).or_else(|| cache.commits.get(id)).and_then(CommitMemo::verified).and_then(|v| v.links.digest).is_none());
        self.trees.retain(|(id, _), _| !cache.saw_tree(id));
    }

    /// Join only against objects in the checked graph. A detached name never
    /// expands that graph. Retain unresolved claims for subsequent roots in
    /// the same session; discharge matched claims against the measured memo.
    pub(super) fn reconcile(
        self,
        repo: &mut GitRepo,
        ctx: &ContextKeys,
        cache: &mut DigestCache,
        done: &HashMap<GitOid, CommitMemo>,
    ) -> Result<Self, ChainError> {
        let mut pending = Self::default();
        let wrong_kind = |id: GitOid| ChainError::malformed(format!("bolt-links object kind mismatch for {}", id.to_hex()));
        for (id, claim) in self.commits {
            if cache.saw_tree(&id) || cache.saw_blob(&id) {
                return Err(wrong_kind(id));
            }
            if let Some(measured) = done.get(&id).or_else(|| cache.commits.get(&id)).and_then(CommitMemo::verified).and_then(|v| v.links.digest) {
                claim.check(id, measured)?;
            } else {
                pending.commits.insert(id, claim);
            }
        }
        for ((id, map), claim) in self.trees {
            if done.contains_key(&id) || cache.commits.contains_key(&id) || cache.saw_blob(&id) || pending.commits.contains_key(&id) {
                return Err(wrong_kind(id));
            }
            if cache.saw_tree(&id) {
                let (measured, _) = compute_tree_digest_with_lookup(repo, ctx, &id, GitlinkLookup::B31(&map), cache)?;
                claim.check(id, B31Digest::from_bytes(measured))?;
            } else {
                pending.trees.insert((id, map), claim);
            }
        }
        Ok(pending)
    }
}
