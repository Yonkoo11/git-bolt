//! One post-order walk. H1 and H3 see the same raw graph; expectations
//! never substitute for H3 measurements. Cuts must be closed under links.

use super::{CommitmentStatus, VerifiedCommitInfo, WalkScratch, header_mismatch};
use crate::canonical::{B3Digest, ContextKeys, H3Digest, build_canonical_commit, build_canonical_commit_v3, hash_with_context_key};
use crate::chain::cache::{CommitMemo, Value};
use crate::chain::hash::{GitlinkLookup, compute_tree_digest_with_lookup, ensure_oid_matches_repo, scan_tree_gitlink_coverage};
use crate::chain::links::{Evidence, LinkRecord, SelectedTreeMap, TreeCoverage, select_tree_map};
use crate::chain::parse::{ParseView, parse_commit_detailed};
use crate::chain::{ChainError, CommitClassOid, DigestCache, GitlinkOidMap, LinkReport, ParentCoverage};
use crate::git::{GitOid, GitRepo, MAX_METADATA_OBJECT_BYTES, ObjKind};
use std::collections::{BTreeSet, HashSet};
use std::rc::Rc;

// Bound retained bodies across *all* pending frames. Re-read and compare the
// exact object on the way back up if a deep history would exceed the budget.
enum Body {
    Saved(Vec<u8>),
    Reload(B3Digest),
}

impl Body {
    const CONTEXT: &'static str = "git-bolt pending commit v1";

    fn save(raw: Vec<u8>, room: &mut usize) -> Self {
        if let Some(left) = room.checked_sub(raw.capacity()) {
            *room = left;
            Self::Saved(raw)
        } else {
            Self::Reload(hash_with_context_key(Self::CONTEXT, &raw))
        }
    }

    fn read(self, repo: &mut GitRepo, oid: GitOid, room: &mut usize) -> Result<Vec<u8>, ChainError> {
        match self {
            Self::Saved(raw) => {
                *room += raw.capacity();
                Ok(raw)
            }
            Self::Reload(expected) => {
                let (kind, raw) = repo.read_object_oid(&oid).map_err(ChainError::store)?;
                if kind != ObjKind::Commit || hash_with_context_key(Self::CONTEXT, &raw) != expected {
                    return Err(ChainError::store_failure(format!("commit {} changed during verification", oid.to_hex())));
                }
                Ok(raw)
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Demand {
    Historical, // H1 API, no verification evidence
    Coverage,   // tentative unpinned, Notebook-disabled ref check
    Full,
}

enum Step {
    Enter(Demand),
    Exit(Pending),
}

struct Pending {
    parents: Vec<GitOid>,
    graft: bool,
    measure: Option<(Body, B3Digest)>,
    expected_h1: Option<Vec<B3Digest>>,
    open_records: Vec<LinkRecord>,
    info: Option<VerifiedCommitInfo>,
}

impl Pending {
    fn finish(
        self,
        oid: GitOid,
        repo: &mut GitRepo,
        ctx: &ContextKeys,
        cache: &DigestCache,
        scratch: &mut WalkScratch,
        room: &mut usize,
    ) -> Result<(), ChainError> {
        let Self { parents, graft, measure, expected_h1, open_records, mut info } = self;
        let mut h1: Vec<B3Digest> = Vec::new();
        let mut h3: Vec<H3Digest> = Vec::new();
        let mut blocked = None;
        let mut inherited_single: Option<Rc<Evidence>> = None;
        let mut merged_claims: Option<Evidence> = None;
        let mut inherited_grafts: Option<Rc<BTreeSet<GitOid>>> = None;
        let mut merged_grafts: Option<BTreeSet<GitOid>> = None;
        if graft {
            if info.is_some() {
                merged_grafts.get_or_insert_with(BTreeSet::new).insert(oid);
            }
            if !parents.is_empty() {
                blocked = Some(oid);
            }
        } else {
            for (idx, p) in parents.iter().enumerate() {
                let parent = scratch.get(cache, p).ok_or_else(|| ChainError::malformed("missing parent"))?;
                if let Some(i) = &mut info {
                    let checked = parent.verified().ok_or_else(|| ChainError::malformed("unverified parent"))?;
                    if let Some(pg) = &checked.reachable_grafts {
                        if let Some(m) = &mut merged_grafts {
                            m.extend(pg.iter().copied());
                        } else if let Some(prev) = &inherited_grafts {
                            if !Rc::ptr_eq(prev, pg) && prev != pg {
                                let mut m = (**prev).clone();
                                m.extend(pg.iter().copied());
                                merged_grafts = Some(m);
                            }
                        } else {
                            inherited_grafts = Some(Rc::clone(pg));
                        }
                    }
                    i.closed &= checked.closed;
                    if let Some(pc) = &checked.open_claims {
                        if let Some(m) = &mut merged_claims {
                            m.merge_from(pc)?;
                        } else if let Some(prev) = &inherited_single {
                            if !Rc::ptr_eq(prev, pc) && prev != pc {
                                let mut m = (**prev).clone();
                                m.merge_from(pc)?;
                                merged_claims = Some(m);
                            }
                        } else {
                            inherited_single = Some(Rc::clone(pc));
                        }
                    }
                    if measure.is_some()
                        && let Some(d) = checked.links.digest
                    {
                        h3.push(d);
                        if i.links.parents[idx] == ParentCoverage::Unchecked {
                            // Provisional until the name-based comparisons below pass.
                            i.links.parents[idx] = ParentCoverage::Verified;
                        }
                    }
                }
                if measure.is_some() {
                    match parent.value() {
                        Value::Known(actual_p) => {
                            if let Some(exp_p) = expected_h1.as_ref().and_then(|ps| ps.get(idx))
                                && actual_p != *exp_p
                            {
                                return Err(header_mismatch(format_args!("bolt-parent #{idx}"), &oid, exp_p, &actual_p));
                            }
                            h1.push(actual_p);
                        }
                        Value::Shallow(g) => {
                            blocked.get_or_insert(g);
                        }
                        Value::CoverageOnly => return Err(ChainError::malformed("unmeasured parent")),
                    }
                }
            }
        }
        let value = if let Some((body, tree_h1)) = measure {
            let raw = body.read(repo, oid, room)?;
            // Only the historical profile permits using a carrying commit's
            // claimed list at a shallow boundary. Never extend that to H3.
            let h1 = expected_h1.as_deref().unwrap_or(&h1);
            let historical = if let Some(g) = blocked
                && expected_h1.is_none()
            {
                Value::Shallow(g)
            } else {
                Value::Known(ctx.hash_commit(&build_canonical_commit(&tree_h1, h1, &raw)))
            };
            if let Some(i) = &mut info
                && let Some(tree) = i.links.tree_digest()
                && h3.len() == parents.len()
            {
                let parents_match_h1 = h1.len() == h3.len() && h1.iter().zip(&h3).all(|(a, b)| a == b.as_bytes());
                i.links.digest = match historical {
                    Value::Known(d) if i.links.records == 0 && *tree.as_bytes() == tree_h1 && parents_match_h1 => Some(H3Digest::from_unchanged_h1(d)),
                    _ => Some(H3Digest::from_bytes(ctx.hash_commit(&build_canonical_commit_v3(&tree, &h3, &raw)))),
                };
            }
            historical
        } else {
            Value::CoverageOnly
        };
        let memo = if let Some(mut i) = info {
            i.reachable_grafts = match merged_grafts {
                Some(m) if !m.is_empty() => Some(Rc::new(m)),
                _ => inherited_grafts,
            };
            if i.links.verified() {
                i.status = CommitmentStatus::Verified;
            }
            // Capture bounded ancestral unresolved claims (`g=` submodule assertions or copied
            // v3 headers) so descendant commits stay checkpointable without losing conflict checks.
            if i.closed {
                if merged_claims.is_none()
                    && open_records.is_empty()
                    && let Some(rc) = &inherited_single
                    && !rc.has_resolved(cache, &scratch.done)
                {
                    if let Some(d) = i.links.digest {
                        rc.check_commit(oid, d)?;
                    }
                    i.open_claims = Some(Rc::clone(rc));
                } else if merged_claims.is_some() || inherited_single.is_some() || !open_records.is_empty() {
                    let mut ev = merged_claims.unwrap_or_else(|| inherited_single.as_ref().map(|r| (**r).clone()).unwrap_or_default());
                    for rec in &open_records {
                        ev.add(oid, rec)?;
                    }
                    ev.retain_unresolved(cache, &scratch.done);
                    if let Some(d) = i.links.digest {
                        ev.check_commit(oid, d)?;
                    }
                    if !ev.is_empty() {
                        if let Some(rc) = inherited_single
                            && ev == *rc
                        {
                            i.open_claims = Some(rc);
                        } else {
                            i.open_claims = Some(Rc::new(ev));
                        }
                    }
                }
            }
            if !scratch.done.contains_key(&oid) {
                if i.status == CommitmentStatus::Verified {
                    scratch.carrying_commits += 1;
                } else {
                    scratch.plain_commits += 1;
                }
            }
            CommitMemo::Checked(value, i)
        } else {
            CommitMemo::DigestOnly(value)
        };
        scratch.done.insert(oid, memo);
        Ok(())
    }
}

pub(super) fn walk(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    cache: &mut DigestCache,
    allow_shallow: bool,
    demand: Demand,
    scratch: &mut WalkScratch,
) -> Result<(), ChainError> {
    ensure_oid_matches_repo(repo, tip)?;
    let mut prefetched_commits = if demand == Demand::Full && cache.preloaded.is_none() {
        crate::chain::parallel::prefetch_cold_history(repo, ctx, tip, cache, allow_shallow)
    } else {
        std::collections::HashMap::new()
    };
    let mut stack = vec![(*tip, Step::Enter(demand))];
    let mut room = MAX_METADATA_OBJECT_BYTES;
    let mut active = HashSet::new();
    let mut prior_claims = cache.prior_claims.clone();
    let mut observations = cache.pending.clone();
    observations.merge_from(&prior_claims)?;
    let empty = GitlinkOidMap::new();
    while let Some((oid, step)) = stack.pop() {
        let requested = match step {
            Step::Exit(pending) => {
                active.remove(&oid);
                pending.finish(oid, repo, ctx, cache, scratch, &mut room)?;
                continue;
            }
            Step::Enter(d) => d,
        };
        if scratch.get(cache, &oid).is_none() && cache.preloaded.is_none() {
            cache.load_cut(&oid);
        }
        if let Some(m) = scratch.get(cache, &oid)
            && (requested == Demand::Historical || m.verified().is_some())
            && (requested == Demand::Coverage || !matches!(m.value(), Value::CoverageOnly))
        {
            if requested != Demand::Historical
                && let Some(rc) = m.verified().and_then(|v| v.open_claims.as_ref())
            {
                observations.merge_from(rc)?;
                if matches!(m, CommitMemo::Cut(..)) {
                    prior_claims.merge_from(rc)?;
                }
            }
            continue;
        }
        if !active.insert(oid) {
            return Err(ChainError::mismatch(format!("commit graph cycle at {}", oid.to_hex())));
        }
        let (kind, raw) = match cache.preloaded.take_if(|(id, _)| *id == oid) {
            Some((_, bytes)) => (ObjKind::Commit, bytes),
            None => match prefetched_commits.remove(&oid) {
                Some(bytes) => (ObjKind::Commit, bytes),
                None => repo.read_object_oid(&oid).map_err(ChainError::store)?,
            },
        };
        if kind != ObjKind::Commit {
            let why = format!("expected commit for {}, got {}", oid.to_hex(), kind.as_str());
            return Err(if requested == Demand::Historical { ChainError::mismatch(why) } else { ChainError::malformed(why) });
        }
        cache.record_input(&oid);
        let verifying = requested != Demand::Historical;
        let view = if verifying { ParseView::Both } else { ParseView::Historical };
        let (parsed, records) = parse_commit_detailed(raw, repo.object_format, view).map_err(|(err, unknown)| {
            if oid == *tip {
                scratch.tip_unknown = unknown;
            }
            err
        })?;
        if oid == *tip {
            scratch.tip_unknown = parsed.unknown_algorithms.clone();
        }
        let is_graft = allow_shallow && repo.is_shallow_graft(&oid);
        let next = if requested == Demand::Coverage && (!records.is_empty() || matches!(parsed.class, CommitClassOid::Carrying { .. })) {
            Demand::Full
        } else {
            requested
        };
        if !verifying && let CommitClassOid::Carrying { expected_tree, expected_parents, .. } = &parsed.class {
            let digest = ctx.hash_commit(&build_canonical_commit(expected_tree, expected_parents, &parsed.raw));
            scratch.done.insert(oid, CommitMemo::DigestOnly(Value::Known(digest)));
            active.remove(&oid);
            continue;
        }
        let (h1, tree_coverage, tip_submodules) = if next == Demand::Coverage {
            (None, TreeCoverage::NotMeasured, scan_tree_gitlink_coverage(repo, &parsed.tree, cache)?)
        } else {
            // The Notebook key has no overlay slot. Only the bare tree is memoized.
            let bare = compute_tree_digest_with_lookup(repo, ctx, &parsed.tree, GitlinkLookup::Empty, cache)?;
            let legacy_map = parsed.class.legacy_gitlinks().unwrap_or(&empty);
            let (d1, cov) =
                if legacy_map.is_empty() { bare } else { compute_tree_digest_with_lookup(repo, ctx, &parsed.tree, GitlinkLookup::H1(legacy_map), cache)? };
            let tree_cov = match select_tree_map(&records, parsed.tree, legacy_map) {
                SelectedTreeMap::Historical(_) => TreeCoverage::Uncovered { digest: H3Digest::from_bytes(d1), submodules: cov },
                SelectedTreeMap::Named(map) => {
                    let (d, v3_cov) =
                        if map.is_empty() { bare } else { compute_tree_digest_with_lookup(repo, ctx, &parsed.tree, GitlinkLookup::H3(map), cache)? };
                    TreeCoverage::Verified { digest: Some(H3Digest::from_bytes(d)), submodules: v3_cov }
                }
                SelectedTreeMap::Ambiguous => TreeCoverage::Ambiguous,
            };
            (Some(d1), tree_cov, cov)
        };
        let links = LinkReport::plan(&parsed, &records, tree_coverage);
        let needs_open = !(records.is_empty() || (links.current && records[0].gitlinks.is_empty()));
        let mut open_records = Vec::new();
        for record in records {
            observations.add(oid, &record)?;
            if needs_open {
                open_records.push(record);
            }
        }
        let mut unknown = parsed.unknown_algorithms;
        let (status, expected_h1) = match parsed.class {
            CommitClassOid::Carrying { expected_tree, expected_parents, .. } => {
                let actual_tree = h1.ok_or_else(|| ChainError::malformed("missing H1 measurement"))?;
                if actual_tree != expected_tree {
                    return Err(header_mismatch("bolt-tree", &oid, &expected_tree, &actual_tree));
                }
                (CommitmentStatus::Verified, Some(expected_parents))
            }
            _ if links.records > 0 => (CommitmentStatus::Stale, None),
            CommitClassOid::Stale => (CommitmentStatus::Stale, None),
            CommitClassOid::Plain => (CommitmentStatus::Absent, None),
            CommitClassOid::Unsupported => (CommitmentStatus::Unsupported { algorithms: std::mem::take(&mut unknown) }, None),
        };
        let info = verifying.then_some(VerifiedCommitInfo {
            links,
            status,
            reachable_grafts: None,
            tip_submodules,
            closed: true,
            open_claims: None,
            unknown_companion_algorithms: unknown,
        });
        let pos = stack.len();
        stack.push((oid, Step::Enter(next)));
        if !is_graft {
            stack.extend(parsed.parents.iter().rev().map(|&p| (p, Step::Enter(next))));
        }
        let measure = h1.map(|t| (Body::save(parsed.raw, &mut room), t));
        stack[pos].1 = Step::Exit(Pending { parents: parsed.parents, graft: is_graft, measure, expected_h1, open_records, info });
    }
    if demand != Demand::Historical {
        let reconciled = observations.reconcile(repo, ctx, cache, &scratch.done)?;
        scratch.pending = Some(reconciled.subtract_identical(&prior_claims));
        scratch.prior_claims = Some(prior_claims);
    }
    Ok(())
}
