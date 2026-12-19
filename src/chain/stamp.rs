//! The only stamp writer. Historical overlays are read and checked, never emitted.

use super::GitlinkOidMap;
use super::cache::DigestCache;
use super::hash::{GitlinkLookup, compute_tree_digest_with_lookup, resolve_v3_gitlinks_cached};
use super::links::{Evidence, LinkRecord};
use super::parse::{BoltHeaderAlgo, ChainError, ParseView, parse_commit_detailed, split_bolt_header};
use super::verify::{VerifyReportOid, verify_tip};
use crate::canonical::{B3Digest, ContextKeys, H3Digest, HeaderBlocks, has_gpgsig_header, is_links_header, join_header_body, split_header_body};
use crate::git::{GitOid, GitRepo, ObjKind, parse_commit_tree_and_parents_oid};

fn owned_header(line: &[u8]) -> bool {
    is_links_header(line) || matches!(split_bolt_header(line), Some((_, BoltHeaderAlgo::Blake3(_))))
}

/// Insert one validated [`LinkRecord`] into an unsigned raw commit, replacing any
/// recognized prior `blake3` or `blake3-v3` stamp while preserving unrelated headers.
pub fn insert_link_record(raw: &[u8], record: &LinkRecord) -> Result<Vec<u8>, ChainError> {
    let fmt = record.format();
    let (actual_tree, actual_parents) = parse_commit_tree_and_parents_oid(raw, fmt).map_err(ChainError::malformed)?;
    if actual_tree != record.tree().0 || !record.parents().iter().map(|p| p.0).eq(actual_parents.iter().copied()) {
        return Err(ChainError::malformed("measurements do not describe this commit's native links"));
    }
    if has_gpgsig_header(raw) {
        return Err(ChainError::malformed("cannot change an existing signature's payload"));
    }
    let (headers, body) = split_header_body(raw);
    let mut chunks = Vec::new();
    let mut insert_at = None;
    let mut has_foreign_bolt_sub = false;
    let mut has_foreign_bolt_tree = false;
    for block in HeaderBlocks::new(headers) {
        if block.first.is_some_and(owned_header) {
            continue;
        }
        if let Some((kind, BoltHeaderAlgo::Other(_))) = block.first.and_then(split_bolt_header) {
            match kind {
                super::parse::BoltHeaderKind::Tree => has_foreign_bolt_tree = true,
                super::parse::BoltHeaderKind::Parent | super::parse::BoltHeaderKind::Gitlink => has_foreign_bolt_sub = true,
            }
        }
        chunks.push(block.raw);
        if block.first.is_some_and(|l| l.starts_with(b"committer ")) {
            insert_at.get_or_insert(chunks.len());
        }
    }
    if has_foreign_bolt_sub && !has_foreign_bolt_tree {
        return Err(ChainError::incomplete(
            "cannot replace legacy blake3 headers while non-blake3 bolt-parent/bolt-gitlink companion lacks a bolt-tree header",
        ));
    }
    // Keep a single trailing LF on a body-less input out of the header payload.
    let at = insert_at.unwrap_or_else(|| chunks.len() - usize::from(body.is_none() && chunks.last().is_some_and(|l| l.is_empty())));
    if body.is_none() && at == chunks.len() {
        return Err(ChainError::incomplete("cannot emit LF-terminated bolt-links record on bodyless commit without trailing newline"));
    }
    let line = record.encode();
    chunks.insert(at, line.as_bytes());
    let out = join_header_body(&chunks, body);
    let (parsed, records) = parse_commit_detailed(out, fmt, ParseView::Both).map_err(|(e, _)| e)?;
    if !matches!(records.as_slice(), [one] if one.matches(&parsed)) {
        return Err(ChainError::malformed("invalid bolt-links output"));
    }
    Ok(parsed.raw)
}

pub(crate) enum StampOutcome {
    Unchanged,
    SkippedSigned,
    ResignFailed(String),
    /// H1 is used for existing refname pins. H3 is reported with its own label.
    Stamped {
        new_oid: GitOid,
        b3_commit: B3Digest,
        h3: H3Digest,
        resigned: bool,
    },
}

/// Build an authorized new v3 candidate without moving a ref. Returns the input
/// ID for an already current v3 commit, a non-commit or a signed object.
pub fn add_blake3_headers_to_commit(repo: &mut GitRepo, oid: &GitOid) -> Result<GitOid, ChainError> {
    let mut cache = DigestCache::for_hook(repo, crate::cache::Scope::Storage, true);
    match stamp_commit_in_cache(repo, oid, &mut cache, false)? {
        StampOutcome::Stamped { new_oid, .. } => {
            cache.persist_stamp();
            Ok(new_oid)
        }
        StampOutcome::Unchanged | StampOutcome::SkippedSigned | StampOutcome::ResignFailed(_) => Ok(*oid),
    }
}

fn verify_preloaded_with_replay(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    oid: &GitOid,
    raw: &[u8],
    cache: &mut DigestCache,
    extra_replay: impl FnOnce(&VerifyReportOid, &DigestCache) -> bool,
) -> Result<VerifyReportOid, ChainError> {
    cache.preloaded = Some((*oid, raw.to_vec()));
    let report = verify_tip(repo, ctx, oid, None, true, cache, true)?;
    if cache.needs_replay() || extra_replay(&report, cache) {
        *cache = DigestCache::memory_only();
        repo.reset_batch();
        cache.preloaded = Some((*oid, raw.to_vec()));
        return verify_tip(repo, ctx, oid, None, true, cache, true);
    }
    Ok(report)
}

pub(crate) fn stamp_commit_in_cache(repo: &mut GitRepo, oid: &GitOid, cache: &mut DigestCache, resign_signed: bool) -> Result<StampOutcome, ChainError> {
    let (kind, raw) = repo.read_object_oid(oid).map_err(ChainError::store)?;
    if kind != ObjKind::Commit {
        return Ok(StampOutcome::Unchanged);
    }
    let fmt = repo.object_format;
    let (parsed, records) = parse_commit_detailed(raw, fmt, ParseView::Both).map_err(|(err, _)| err)?;
    let ctx = ContextKeys::new();
    // A syntactically current record is not a verified record. Check even
    // apparently stale candidates before replacing any existing evidence.
    if !cache.used_frontier() && !cache.coverage_trial {
        cache.pending = Evidence::default();
        cache.prior_claims = Evidence::default();
        cache.commits.clear();
    }
    let has_legacy_asserted = parsed.class.legacy_gitlinks().is_some_and(|m| !m.is_empty());
    let has_named_asserted = records.iter().any(|r| r.tree.0 == parsed.tree && !r.gitlinks.is_empty());
    // A newly resolved submodule (native, legacy bolt-gitlink, or v3 `g=` assertion) may itself be a commit behind a checkpoint.
    let input = verify_preloaded_with_replay(repo, &ctx, oid, &parsed.raw, cache, |rep, c| {
        c.used_frontier() && (rep.submodules.legacy_gitlinks() > 0 || has_legacy_asserted || has_named_asserted)
    })?;
    let prior = &cache.get_verified(oid).ok_or_else(|| ChainError::store_failure("verified input missing from session cache"))?.links;
    if prior.verified() {
        return Ok(StampOutcome::Unchanged);
    }
    if prior.is_ambiguous() {
        return Err(ChainError::incomplete("ambiguous gitlink context"));
    }
    let stripped = if has_gpgsig_header(&parsed.raw) {
        if !resign_signed {
            return Ok(StampOutcome::SkippedSigned);
        }
        match crate::sign::extract_and_strip_gpgsig(&parsed.raw, fmt) {
            Ok(Some(s)) => Some(s),
            Ok(None) => return Ok(StampOutcome::ResignFailed("unrecognized signature header".into())),
            Err(reason) => return Ok(StampOutcome::ResignFailed(reason)),
        }
    } else {
        None
    };
    let mut parent_pairs = Vec::with_capacity(parsed.parents.len());
    for &id in &parsed.parents {
        let d = cache.get_verified(&id).and_then(|p| p.links.digest).ok_or_else(|| {
            let reason = format!("cannot fully measure parent {}", id.to_hex());
            if input.shallow_boundary_hit() { ChainError::shallow_boundary(reason) } else { ChainError::incomplete(reason) }
        })?;
        parent_pairs.push((id, d));
    }
    let empty = GitlinkOidMap::new();
    let legacy = parsed.class.legacy_gitlinks().unwrap_or(&empty);
    let gitlinks = resolve_v3_gitlinks_cached(repo, &ctx, &parsed.tree, cache, legacy)?;
    for (&id, &actual) in &gitlinks {
        cache.pending.check_commit(id, actual)?;
    }
    for r in records.iter().filter(|r| r.tree.0 == parsed.tree) {
        for (id, expected) in &r.gitlinks {
            let actual = gitlinks.get(id).ok_or_else(|| ChainError::incomplete(format!("cannot reverify submodule {}", id.to_hex())))?;
            if actual != expected {
                return Err(ChainError::mismatch(format!(
                    "bolt-links g mismatch for {} {}: header {} on {}, computed {}",
                    id.format().as_str(),
                    id.to_hex(),
                    expected.to_hex(),
                    oid.to_hex(),
                    actual.to_hex()
                )));
            }
        }
    }
    let (tree_bytes, _) = compute_tree_digest_with_lookup(repo, &ctx, &parsed.tree, GitlinkLookup::H3(&gitlinks), cache)?;
    let record = LinkRecord::new((parsed.tree, H3Digest::from_bytes(tree_bytes)), parent_pairs, gitlinks)?;
    let base = stripped.as_ref().map_or(parsed.raw.as_slice(), |s| &s.unsigned_raw);
    let unsigned = insert_link_record(base, &record)?;
    let resigned = stripped.is_some();
    let final_bytes = if let Some(original) = stripped {
        match crate::sign::resign_payload(repo, &original, &unsigned).and_then(|armor| crate::sign::attach_gpgsig_header(&unsigned, &armor, fmt)) {
            Ok(raw) if has_gpgsig_header(&raw) => raw,
            Ok(_) => return Ok(StampOutcome::ResignFailed("signature missing from final commit".into())),
            Err(reason) => return Ok(StampOutcome::ResignFailed(reason)),
        }
    } else {
        unsigned
    };
    let new_oid = cache.write_stamp(repo, &final_bytes)?;
    let (kind, readback) = repo.read_object_oid(&new_oid).map_err(ChainError::store)?;
    if kind != ObjKind::Commit || readback != final_bytes {
        return Err(ChainError::mismatch("stamped object readback mismatch"));
    }
    let report = verify_preloaded_with_replay(repo, &ctx, &new_oid, &readback, cache, |_, _| false)?;
    let h3 = cache
        .get_verified(&new_oid)
        .filter(|v| v.links.verified())
        .and_then(|v| v.links.digest)
        .ok_or_else(|| ChainError::malformed("new commit did not pass v3 verification"))?;
    let b3_commit = report.require_verified().map_err(ChainError::malformed)?;
    Ok(StampOutcome::Stamped { new_oid, b3_commit, h3, resigned })
}
