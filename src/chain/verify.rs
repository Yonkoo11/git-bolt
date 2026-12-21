//! Commit-chain inspection, session caching, and submodule verification.

mod walk;
use super::LinkReport;
use super::cache::{CommitMemo, DigestCache, Value};
use super::hash::{checked_add_cov, hash_standalone_object, walk_checked_out_gitlinks};
use super::links::{Evidence, SelectedTreeMap, TreeCoverage, select_tree_map};
use super::parse::{ChainError, ChainErrorKind, ParseView, parse_commit_detailed};
use crate::cache::{Fact, Scope};
use crate::canonical::{B3Digest, B31Digest, ContextKeys};
use crate::error::BoltError;
use crate::git::{GitOid, GitRepo, ObjKind, ObjectFormat, StoreError};
use crate::hex::to_hex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use walk::{Demand, walk};

/// Structured commitment outcome for the target commit (`SPEC.md §3.1`, `#12`).
/// Object-read / I/O failures are returned separately via [`StoreError`] so callers
/// always know when verification was incomplete due to missing or unreadable objects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitmentStatus {
    /// A legacy stamp or one current v3 record was verified cleanly.
    Verified,
    /// Target commit carries no `bolt-*` headers of any algorithm (plain commit).
    Absent,
    /// Obsolete or partial coverage. See `VerifySession::links` for per-link outcomes.
    Stale,
    /// Target commit carries only unrecognized `bolt-*` algorithm token(s) and no
    /// supported `blake3` commitment.
    Unsupported { algorithms: Vec<String> },
    /// Target commit or a reachable commit carries malformed/incomplete `bolt-*` headers.
    Malformed { message: String },
    /// Recomputed tree, parent, or expected commit BLAKE3 digest failed to match.
    DigestMismatch { message: String },
}

impl CommitmentStatus {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Absent => "absent",
            Self::Stale => "stale",
            Self::Unsupported { .. } => "unsupported",
            Self::Malformed { .. } => "malformed",
            Self::DigestMismatch { .. } => "digest_mismatch",
        }
    }

    /// Return the error message for hard verification failures (`Malformed` or `DigestMismatch`),
    /// or `None` for non-failure statuses (`Verified`, `Absent`, `Stale`, `Unsupported`).
    pub fn failure_message(&self) -> Option<&str> {
        match self {
            Self::Malformed { message } | Self::DigestMismatch { message } => Some(message),
            Self::Verified | Self::Absent | Self::Stale | Self::Unsupported { .. } => None,
        }
    }

    /// Return `true` iff this status represents a hard failure (`Malformed` or `DigestMismatch`).
    pub fn is_failure(&self) -> bool {
        self.failure_message().is_some()
    }
}

/// Submodule gitlink (`mode 160000`) coverage for the target commit's tree (`SPEC.md §3.2`, `#13`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SubmoduleCoverage {
    /// Legacy gitlink entries without a BLAKE3 binding (`0x01 || sha1[20]` on SHA-1 repos,
    /// `0x03 || sha256[32]` on SHA-256 repos).
    pub legacy_gitlinks: usize,
    /// Gitlink entries encoded with `0x02 || sub_b3` via superproject `bolt-gitlink` header
    /// without independently verifying the submodule's own raw objects.
    pub asserted_blake3_gitlinks: usize,
    /// Submodules whose own raw objects were independently verified locally against `sub_b3`.
    pub verified_submodules: usize,
}

impl SubmoduleCoverage {
    /// Format-neutral count of legacy gitlink entries without a BLAKE3 binding.
    pub fn legacy_gitlinks(&self) -> usize {
        self.legacy_gitlinks
    }
}

/// Format-aware ancestry verification boundary (`Sha1` or `Sha256`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AncestryCoverageOid {
    CompleteToRoots,
    ShallowBoundary { grafts: Vec<GitOid> },
    Unverified,
}

/// Format-aware verification report (`Sha1` or `Sha256`) — no bogus placeholder OIDs.
#[derive(Clone, Debug)]
pub struct VerifyReportOid {
    pub commit_oid: GitOid,
    pub digest: Option<B3Digest>,
    pub status: CommitmentStatus,
    /// Sorted unique unrecognized `bolt-*` algorithm tokens present alongside the target commit's
    /// headers (reported separately from `status`, `#12`).
    pub unknown_companion_algorithms: Vec<String>,
    pub ancestry: AncestryCoverageOid,
    pub submodules: SubmoduleCoverage,
    pub carrying_commits: usize,
    pub plain_commits: usize,
}

impl VerifyReportOid {
    /// Whether the target commit verified cleanly (`status == CommitmentStatus::Verified`).
    pub fn tip_carries_lines(&self) -> bool {
        self.status == CommitmentStatus::Verified
    }

    /// Whether ancestry verification stopped at one or more `.git/shallow` graft commits.
    pub fn shallow_boundary_hit(&self) -> bool {
        matches!(self.ancestry, AncestryCoverageOid::ShallowBoundary { .. })
    }

    /// Require a verified stamp of either generation. Return its historical H1 ID,
    /// or a descriptive rejection explaining the exact [`CommitmentStatus`].
    pub fn require_verified(&self) -> Result<B3Digest, String> {
        let hex = self.commit_oid.to_hex();
        let why = match &self.status {
            CommitmentStatus::Verified => {
                return self.digest.ok_or_else(|| "commit verified without computed digest (call with need_tip_digest = true)".to_string());
            }
            CommitmentStatus::Absent => format!("commit {hex} has no BLAKE3 commitment"),
            CommitmentStatus::Stale => format!("commit {hex} has stale BLAKE3 headers"),
            CommitmentStatus::Unsupported { algorithms } => format!("commit {hex} carries only unsupported bolt algorithm(s): {}", algorithms.join(", ")),
            CommitmentStatus::Malformed { message } => format!("verification of {hex} encountered malformed data: {message}"),
            CommitmentStatus::DigestMismatch { message } => format!("commit {hex} failed BLAKE3 digest verification: {message}"),
        };
        Err(format!("{why} (status: {})", self.status.kind_name()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClosedStamp {
    Plain,
    Legacy,
    Named,
}

#[derive(Clone, Debug)]
pub(super) struct VerifiedCommitInfo {
    pub(super) links: LinkReport,
    pub(super) status: CommitmentStatus,
    pub(super) unknown_companion_algorithms: Vec<String>,
    pub(super) reachable_grafts: Option<std::rc::Rc<BTreeSet<GitOid>>>,
    pub(super) tip_submodules: SubmoduleCoverage,
    pub(super) open_claims: Option<std::rc::Rc<Evidence>>,
}

impl VerifiedCommitInfo {
    pub(super) fn fact(&self, digest: B3Digest, claims_id: u32) -> Option<Fact> {
        if self.reachable_grafts.is_some() || !self.unknown_companion_algorithms.is_empty() || self.tip_submodules.verified_submodules != 0 {
            return None;
        }
        let n = self.tip_submodules.legacy_gitlinks;
        let a = self.tip_submodules.asserted_blake3_gitlinks;
        let h3 = self.links.digest?;
        match self.status {
            CommitmentStatus::Absent if a == 0 => Some(Fact::Plain(digest, h3, n, claims_id)),
            CommitmentStatus::Verified if self.links.verified() && a == 0 => {
                // Persist the v3 tree's submodule counts (legacy vs asserted); H1 tip_submodules
                // has `asserted == 0`, so `n_v3 + a_v3 == n` reconstructs both views losslessly.
                let TreeCoverage::Verified { submodules, .. } = self.links.tree else { return None };
                if submodules.verified_submodules != 0 {
                    return None;
                }
                Some(Fact::Named(digest, h3, submodules.legacy_gitlinks, submodules.asserted_blake3_gitlinks, claims_id))
            }
            CommitmentStatus::Verified if self.links.legacy_verified && a == 0 => Some(Fact::Carrying(digest, h3, n, claims_id)),
            _ => None,
        }
    }

    // Only hook-internal sessions can take this shortcut. Public reports always
    // read the actual carrier so they can enumerate its individual links.
    pub(super) fn complete(n: usize, asserted: usize, stamp: ClosedStamp, b31: B31Digest, open_claims: Option<std::rc::Rc<Evidence>>) -> Self {
        let (legacy, named) = match stamp {
            ClosedStamp::Plain => (false, false),
            ClosedStamp::Legacy => (true, false),
            ClosedStamp::Named => (false, true),
        };
        let b31_cov = SubmoduleCoverage { legacy_gitlinks: n, asserted_blake3_gitlinks: asserted, verified_submodules: 0 };
        let h1_cov = SubmoduleCoverage { legacy_gitlinks: n.saturating_add(asserted), asserted_blake3_gitlinks: 0, verified_submodules: 0 };
        Self {
            links: LinkReport {
                digest: Some(b31),
                tree: if named { TreeCoverage::Verified { digest: None, submodules: b31_cov } } else { TreeCoverage::NotMeasured },
                records: usize::from(named),
                current: named,
                legacy_verified: legacy,
                parents: Vec::new(),
            },
            status: if legacy || named { CommitmentStatus::Verified } else { CommitmentStatus::Absent },
            unknown_companion_algorithms: Vec::new(),
            reachable_grafts: None,
            tip_submodules: h1_cov,
            open_claims,
        }
    }

    fn to_tip_report(&self, tip: GitOid, carrying_commits: usize, plain_commits: usize) -> VerifyReportOid {
        let ancestry = match &self.reachable_grafts {
            Some(grafts) => AncestryCoverageOid::ShallowBoundary { grafts: grafts.iter().copied().collect() },
            None => AncestryCoverageOid::CompleteToRoots,
        };
        VerifyReportOid {
            commit_oid: tip,
            digest: None,
            status: self.status.clone(),
            unknown_companion_algorithms: self.unknown_companion_algorithms.clone(),
            ancestry,
            submodules: self.tip_submodules,
            carrying_commits,
            plain_commits,
        }
    }
}

enum RepoBinding {
    Unbound,
    Bound { common_dir: PathBuf, format: ObjectFormat, shallow: HashSet<GitOid> },
}

/// Reusable multi-ref verification state bound to a single `allow_shallow` mode.
/// Sharing one `VerifySession` across refs (e.g., `fsck`, `coverage`, `verify_ref_batch`)
/// turns `O(refs * commits)` verification into `O(refs + unique_commits)` while preserving
/// exact per-tip ancestry and submodule coverage on cache hits (`#13`). Named
/// observations are cumulative across the requested roots. The aggregate verdict
/// is order-independent; a contradiction is discovered when the second piece
/// of evidence arrives. Accept the group only after the last check succeeds.
pub struct VerifySession {
    cache: DigestCache,
    pub(crate) allow_shallow: bool,
    binding: RepoBinding,
}

impl VerifySession {
    pub fn new(allow_shallow: bool) -> Self {
        Self { cache: DigestCache::memory_only(), allow_shallow, binding: RepoBinding::Unbound }
    }

    pub(crate) fn hook(repo: &GitRepo, scope: Scope, reuse: bool) -> Self {
        let mut session = Self::new(true);
        session.cache = DigestCache::for_hook(repo, scope, reuse);
        session.cache.coverage_trial = reuse && scope == Scope::Storage && !repo.has_shallow_grafts();
        session.bind_repo(repo);
        session
    }

    /// Compute the tree digest matching `pin`'s profile (`B31`, frozen 5.1 `V3`, or legacy `H1`).
    pub(crate) fn anchored_tree_for(
        &mut self,
        repo: &mut GitRepo,
        ctx: &ContextKeys,
        oid: &GitOid,
        pin: crate::hex::TreeDigestPin,
    ) -> Result<B3Digest, ChainError> {
        self.bind_repo(repo);
        match pin {
            crate::hex::TreeDigestPin::B31(_) => super::hash::compute_commit_tree_b31_cached(repo, ctx, oid, &mut self.cache).map(|h| *h.as_bytes()),
            crate::hex::TreeDigestPin::H3(_) => super::legacy_v3::compute_commit_tree_v3_frozen(repo, ctx, oid).map(|h| *h.as_bytes()),
            crate::hex::TreeDigestPin::LegacyH1(_) => super::hash::compute_commit_tree_cached(repo, ctx, oid, &mut self.cache),
        }
    }

    /// Measurements of a successfully inspected object in this session, including partial observations.
    pub fn links(&self, oid: &GitOid) -> Option<&LinkReport> {
        self.cache.get_verified(oid).map(|v| &v.links)
    }

    pub(crate) fn cached_commit_ids(&mut self, oid: &GitOid) -> Option<(Option<B3Digest>, Option<B31Digest>)> {
        self.cache.cached_commit_ids(oid)
    }

    pub(crate) fn needs_replay(&self) -> bool {
        self.cache.needs_replay()
    }

    pub(crate) fn standalone(&mut self, repo: &mut GitRepo, ctx: &ContextKeys, kind: ObjKind, oid: &GitOid) -> Result<(), BoltError> {
        self.bind_repo(repo);
        hash_standalone_object(repo, ctx, kind, oid, &mut self.cache)?;
        let mut obs = self.cache.pending.clone();
        obs.merge_from(&self.cache.prior_claims)?;
        let reconciled = obs.reconcile(repo, ctx, &mut self.cache, &HashMap::new())?;
        self.cache.pending = reconciled.subtract_identical(&self.cache.prior_claims);
        Ok(())
    }

    pub(crate) fn into_cache(self) -> DigestCache {
        self.cache
    }

    /// Bind the session to `repo`'s `(common_dir, object_format, shallow)` snapshot;
    /// invalidate cached state if a caller reuses the session across a different repository
    /// or mutated shallow grafts.
    fn bind_repo(&mut self, repo: &GitRepo) {
        match &self.binding {
            RepoBinding::Bound { common_dir, format, shallow: prev }
                if common_dir == &repo.common_dir && *format == repo.object_format && prev == &repo.shallow =>
            {
                return;
            }
            RepoBinding::Bound { common_dir, format, .. } if common_dir == &repo.common_dir && *format == repo.object_format => {
                // Same repo, mutated shallow boundary: reset memos but preserve cumulative
                // named observations so cross-ref contradiction detection stays order-independent.
                let pending = std::mem::take(&mut self.cache.pending);
                let prior = std::mem::take(&mut self.cache.prior_claims);
                self.cache = DigestCache::memory_only();
                self.cache.pending = pending;
                self.cache.prior_claims = prior;
            }
            RepoBinding::Bound { .. } => self.cache = DigestCache::memory_only(),
            RepoBinding::Unbound => {}
        }
        self.binding = RepoBinding::Bound { common_dir: repo.common_dir.clone(), format: repo.object_format, shallow: repo.shallow.clone() };
    }

    /// Count distinct carrying commits whose BLAKE3 headers passed verification in this session.
    pub fn verified_carrying_commits(&self) -> usize {
        self.cache.verified_count()
    }
}

fn chain_err_to_status(e: ChainError) -> Result<CommitmentStatus, StoreError> {
    match e.kind {
        ChainErrorKind::Incomplete | ChainErrorKind::ShallowBoundary => Err(StoreError::missing_msg(e.message)),
        ChainErrorKind::StoreFailure => Err(StoreError::failed(e.message)),
        ChainErrorKind::Malformed => Ok(CommitmentStatus::Malformed { message: e.message }),
        ChainErrorKind::Mismatch | ChainErrorKind::NotACommit => Ok(CommitmentStatus::DigestMismatch { message: e.message }),
    }
}

#[derive(Default)]
struct WalkScratch {
    done: HashMap<GitOid, CommitMemo>,
    pending: Option<Evidence>,
    prior_claims: Option<Evidence>,
    carrying_commits: usize,
    plain_commits: usize,
    tip_unknown: Vec<String>,
}

impl WalkScratch {
    fn get<'a>(&'a self, cache: &'a DigestCache, oid: &GitOid) -> Option<&'a CommitMemo> {
        self.done.get(oid).or_else(|| cache.commits.get(oid))
    }

    fn accept(self, cache: &mut DigestCache) {
        if let Some(pending) = self.pending {
            cache.pending = pending;
        }
        if let Some(prior) = self.prior_claims {
            cache.prior_claims = prior;
        }
        if cache.commits.is_empty() {
            cache.commits = self.done;
        } else {
            cache.commits.extend(self.done);
        }
    }

    fn fail_report(&self, tip: GitOid, status: CommitmentStatus, unknown: Vec<String>) -> VerifyReportOid {
        VerifyReportOid {
            commit_oid: tip,
            digest: None,
            status,
            unknown_companion_algorithms: unknown,
            ancestry: AncestryCoverageOid::Unverified,
            submodules: SubmoduleCoverage::default(),
            carrying_commits: self.carrying_commits,
            plain_commits: self.plain_commits,
        }
    }
}

fn finalize_tip_report(
    cache: &DigestCache,
    mut report: VerifyReportOid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    scratch: &WalkScratch,
) -> Result<VerifyReportOid, StoreError> {
    let tip = report.commit_oid;
    let tip_digest = match scratch.get(cache, &tip).map(CommitMemo::value) {
        Some(Value::Known(d)) if need_tip_digest || expected_digest.is_some() || report.tip_carries_lines() => Some(d),
        _ => None,
    };
    if expected_digest.is_some() && tip_digest.is_none() {
        return Err(StoreError::missing_msg("cannot verify a pinned digest across a shallow boundary"));
    }

    let (status, _) = match (expected_digest, tip_digest.as_ref()) {
        (Some(exp), Some(actual)) if actual != exp => (
            CommitmentStatus::DigestMismatch {
                message: format!("commit {} BLAKE3 digest mismatch: expected {}, got {}", tip.to_hex(), to_hex(exp), to_hex(actual)),
            },
            false,
        ),
        _ => (report.status, true),
    };

    report.digest = tip_digest;
    report.status = status;
    Ok(report)
}

fn inspect_tip(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    cache: &mut DigestCache,
    allow_shallow: bool,
) -> Result<VerifyReportOid, StoreError> {
    let mut scratch = WalkScratch::default();

    let demand = if cache.coverage_trial && !need_tip_digest && expected_digest.is_none() { Demand::Coverage } else { Demand::Full };
    if let Err(e) = walk(repo, ctx, tip, cache, allow_shallow, demand, &mut scratch) {
        let unknown = std::mem::take(&mut scratch.tip_unknown);
        return Ok(scratch.fail_report(*tip, chain_err_to_status(e)?, unknown));
    }
    let info = scratch.get(cache, tip).and_then(CommitMemo::verified).ok_or_else(|| StoreError::failed("unverified tip"))?;
    let counts = if scratch.done.is_empty() {
        if info.status == CommitmentStatus::Verified { (1, 0) } else { (0, 1) }
    } else {
        (scratch.carrying_commits, scratch.plain_commits)
    };
    let report = finalize_tip_report(cache, info.to_tip_report(*tip, counts.0, counts.1), expected_digest, need_tip_digest, &scratch)?;
    if !report.status.is_failure() {
        scratch.accept(cache);
    }

    Ok(report)
}

pub(super) fn verify_tip(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    cache: &mut DigestCache,
    allow_shallow: bool,
) -> Result<VerifyReportOid, ChainError> {
    let rep = inspect_tip(repo, ctx, tip, expected_digest, need_tip_digest, cache, allow_shallow).map_err(ChainError::store)?;
    match &rep.status {
        CommitmentStatus::Malformed { message } => Err(ChainError::malformed(message.clone())),
        CommitmentStatus::DigestMismatch { message } => Err(ChainError::mismatch(message.clone())),
        CommitmentStatus::Verified | CommitmentStatus::Absent | CommitmentStatus::Stale | CommitmentStatus::Unsupported { .. } => Ok(rep),
    }
}

/// Format-aware inspection of `tip` and its reachable carrying chain (`Sha1` or `Sha256`).
pub fn inspect_commit_chain_oid(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    allow_shallow: bool,
    need_tip_digest: bool,
) -> Result<VerifyReportOid, StoreError> {
    let mut session = VerifySession::new(allow_shallow);
    inspect_commit_chain_in_session_oid(repo, ctx, tip, expected_digest, need_tip_digest, &mut session)
}

/// Format-aware inspection of `tip` using a shared [`VerifySession`] (`Sha1` or `Sha256`).
pub fn inspect_commit_chain_in_session_oid(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    session: &mut VerifySession,
) -> Result<VerifyReportOid, StoreError> {
    session.bind_repo(repo);
    inspect_tip(repo, ctx, tip, expected_digest, need_tip_digest, &mut session.cache, session.allow_shallow)
}

fn header_mismatch(what: impl std::fmt::Display, oid: &GitOid, expected: &B3Digest, computed: &B3Digest) -> ChainError {
    ChainError::mismatch(format!("{what} mismatch at commit {}: header {}, computed {}", oid.to_hex(), to_hex(expected), to_hex(computed)))
}

/// Historical raw-ID API, not verification. Shares the graph engine but never
/// promotes a computed ID to a successful inspection.
pub(super) fn digest_only(repo: &mut GitRepo, ctx: &ContextKeys, oid: &GitOid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    let mut scratch = WalkScratch::default();
    walk(repo, ctx, oid, cache, true, Demand::Historical, &mut scratch)?;
    match scratch.get(cache, oid).map(CommitMemo::value) {
        Some(Value::Known(d)) => {
            scratch.accept(cache);
            Ok(d)
        }
        Some(Value::Shallow(g)) => Err(ChainError::shallow_boundary(format!("plain ancestor {} is a .git/shallow graft", g.to_hex()))),
        _ => Err(ChainError::store_failure("failed to compute commit digest")),
    }
}

/// Independently verify the whole graph before returning a `b31` commit measurement.
pub fn verify_commit_b31_oid(repo: &mut GitRepo, ctx: &ContextKeys, oid: &GitOid) -> Result<B31Digest, ChainError> {
    verify_commit_b31_with_pin(repo, ctx, oid, true)
}

pub(super) fn verify_commit_b31_with_pin(repo: &mut GitRepo, ctx: &ContextKeys, oid: &GitOid, allow_shallow: bool) -> Result<B31Digest, ChainError> {
    let mut session = VerifySession::new(allow_shallow);
    let report = verify_commit_chain_in_session_oid(repo, ctx, oid, None, true, &mut session)?;
    if report.shallow_boundary_hit() {
        return Err(ChainError::shallow_boundary(format!("shallow boundary hit while computing b31 for {}", oid.to_hex())));
    }
    session
        .links(oid)
        .and_then(|v| v.digest)
        .ok_or_else(|| ChainError::incomplete(format!("b31 unavailable for {} (shallow history or ambiguous gitlink context)", oid.to_hex())))
}

fn verify_submodules_for_commit(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    commit_oid: &GitOid,
    mut cov: SubmoduleCoverage,
    allow_shallow: bool,
    use_links: bool,
) -> Result<SubmoduleCoverage, ChainError> {
    let total_asserted = checked_add_cov(cov.asserted_blake3_gitlinks, cov.verified_submodules)?;
    if total_asserted == 0 {
        return Ok(cov);
    }
    let (kind, raw) = repo.read_object_oid(commit_oid).map_err(ChainError::store)?;
    if kind != ObjKind::Commit {
        return Err(ChainError::malformed("expected commit for submodule verification"));
    }
    let (parsed, records) = parse_commit_detailed(raw, repo.object_format, ParseView::Both).map_err(|(e, _)| e)?;
    let empty = Default::default();
    let legacy = parsed.class.legacy_gitlinks().unwrap_or(&empty);
    let selected = if use_links { select_tree_map(&records, parsed.tree) } else { SelectedTreeMap::None };
    if matches!(selected, SelectedTreeMap::Ambiguous) {
        return Err(ChainError::incomplete("ambiguous gitlink context"));
    }

    let mut verified_now = 0usize;
    let mut scan_cache = DigestCache::memory_only();
    walk_checked_out_gitlinks(repo, &parsed.tree, &mut scan_cache, |gitlink_oid, child_path, open_sub| {
        let matched = if use_links {
            match selected {
                SelectedTreeMap::Named(map) => map.get(&gitlink_oid).map(|&d| (true, *d.as_bytes())),
                SelectedTreeMap::None | SelectedTreeMap::Ambiguous => None,
            }
        } else {
            legacy.get(&gitlink_oid).map(|&d| (false, d))
        };
        if let Some((is_b31, expected_bytes)) = matched
            && let Some(mut sub_repo) = open_sub().map_err(ChainError::store_failure)?
        {
            if sub_repo.object_format != gitlink_oid.format() {
                return Err(ChainError::incomplete(format!(
                    "checked-out submodule at {} uses object format {}, expected {} for asserted gitlink {}",
                    child_path.display(),
                    sub_repo.object_format.as_str(),
                    gitlink_oid.format().as_str(),
                    gitlink_oid.to_hex()
                )));
            }
            if is_b31 {
                match verify_commit_b31_with_pin(&mut sub_repo, ctx, &gitlink_oid, allow_shallow) {
                    Ok(actual) => {
                        if *actual.as_bytes() != expected_bytes {
                            return Err(header_mismatch("bolt-links g", &gitlink_oid, &expected_bytes, actual.as_bytes()));
                        }
                        verified_now = checked_add_cov(verified_now, 1)?;
                    }
                    Err(e) if allow_shallow && e.kind == ChainErrorKind::ShallowBoundary => {
                        // Partial coverage under allow_shallow: stays asserted, not independently verified.
                    }
                    Err(e) => return Err(e),
                }
            } else {
                let sub_rep = verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, None, allow_shallow, true)?;
                if let Some(actual) = sub_rep.digest
                    && actual != expected_bytes
                {
                    return Err(header_mismatch("bolt-gitlink", &gitlink_oid, &expected_bytes, &actual));
                }
                if !sub_rep.shallow_boundary_hit() {
                    verified_now = checked_add_cov(verified_now, 1)?;
                }
            }
        }
        Ok(())
    })?;
    let capped = verified_now.min(total_asserted);
    cov.verified_submodules = capped;
    cov.asserted_blake3_gitlinks = total_asserted - capped;
    Ok(cov)
}

/// Independently verify locally checked-out submodule repositories referenced by `bolt-gitlink`
/// headers on `report.commit_oid` (`Sha1` or `Sha256`).
pub fn verify_checked_out_submodules_oid_with_options(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    report: &mut VerifyReportOid,
    allow_shallow: bool,
) -> Result<(), ChainError> {
    report.submodules = verify_submodules_for_commit(repo, ctx, &report.commit_oid, report.submodules, allow_shallow, false)?;
    Ok(())
}

/// Verify the submodules asserted in the H3 interpretation of the specified commit.
pub fn verify_link_submodules_oid(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    commit: &GitOid,
    links: &mut LinkReport,
    allow_shallow: bool,
) -> Result<(), ChainError> {
    match &mut links.tree {
        TreeCoverage::Verified { submodules, .. } | TreeCoverage::Uncovered { submodules, .. } => {
            *submodules = verify_submodules_for_commit(repo, ctx, commit, *submodules, allow_shallow, true)?;
            Ok(())
        }
        TreeCoverage::NotMeasured | TreeCoverage::Ambiguous => Err(ChainError::incomplete("ambiguous v3 submodule context")),
    }
}

/// Format-aware verification of every reachable carrying commit's BLAKE3 chain (`Sha1` or `Sha256`).
pub fn verify_commit_chain_oid(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    allow_shallow: bool,
    need_tip_digest: bool,
) -> Result<VerifyReportOid, ChainError> {
    let mut session = VerifySession::new(allow_shallow);
    verify_commit_chain_in_session_oid(repo, ctx, tip, expected_digest, need_tip_digest, &mut session)
}

/// Format-aware verification of `tip` using a shared [`VerifySession`] (`Sha1` or `Sha256`).
pub fn verify_commit_chain_in_session_oid(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    session: &mut VerifySession,
) -> Result<VerifyReportOid, ChainError> {
    session.bind_repo(repo);
    verify_tip(repo, ctx, tip, expected_digest, need_tip_digest, &mut session.cache, session.allow_shallow)
}

/// Verify a ref's commit target in `session`, enforcing either a canonical v5 H3 pin
/// (`+b3-<52-crockford>`, `Bolt-Commit: b3:<52-crockford>`) or a read-only legacy H1 pin
/// (`+blake3-<64-hex>`, `Bolt-Commit: blake3:<64-hex>`), classifying mismatches explicitly
/// as [`BoltError::stated_digest`].
pub(crate) fn verify_ref_commit_in_session(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    safe_ref: &str,
    commit_oid: &GitOid,
    pin: Option<crate::hex::CommitDigestPin>,
    compute_plain_digest: bool,
    session: &mut VerifySession,
) -> Result<VerifyReportOid, BoltError> {
    let exp_h1 = pin.and_then(crate::hex::CommitDigestPin::as_legacy_h1);
    let report = verify_commit_chain_in_session_oid(repo, ctx, commit_oid, exp_h1.as_ref(), compute_plain_digest || pin.is_some(), session).map_err(|e| {
        if e.kind == ChainErrorKind::Mismatch {
            BoltError::stated_digest(format!("ref {safe_ref}: {}", e.message))
        } else {
            BoltError::policy(format!("ref {safe_ref}: {}", e.message))
        }
    })?;
    match pin {
        Some(crate::hex::CommitDigestPin::B31(exp_b31)) => {
            let actual = session
                .links(commit_oid)
                .and_then(|l| l.digest)
                .ok_or_else(|| BoltError::policy(format!("ref {safe_ref}: cannot verify full-history pin b3:{} (shallow history)", exp_b31.to_crockford())))?;
            if actual != exp_b31 {
                return Err(BoltError::stated_digest(format!(
                    "ref {safe_ref}: digest mismatch: pinned b3:{}, computed b3:{}",
                    exp_b31.to_crockford(),
                    actual.to_crockford()
                )));
            }
        }
        Some(crate::hex::CommitDigestPin::H3(exp_h3)) => {
            let frozen = super::legacy_v3::verify_commit_v3_frozen(repo, ctx, commit_oid, session.allow_shallow).map_err(|e| {
                if e.kind == ChainErrorKind::Mismatch {
                    BoltError::stated_digest(format!("ref {safe_ref}: {}", e.message))
                } else {
                    BoltError::policy(format!("ref {safe_ref}: {}", e.message))
                }
            })?;
            if frozen.digest != exp_h3 {
                return Err(BoltError::stated_digest(format!(
                    "ref {safe_ref}: frozen v3 digest mismatch: pinned b3:{}, computed b3:{}",
                    exp_h3.to_crockford(),
                    frozen.digest.to_crockford()
                )));
            }
        }
        Some(crate::hex::CommitDigestPin::LegacyH1(expected)) => {
            if report.digest != Some(expected) {
                return Err(BoltError::stated_digest(format!("ref {safe_ref}: pinned blake3:{} could not be verified", to_hex(&expected))));
            }
        }
        None => {}
    }
    Ok(report)
}
