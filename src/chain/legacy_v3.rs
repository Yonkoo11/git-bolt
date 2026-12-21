//! Frozen `git-bolt 5.1.0` `blake3-v3` (H3) read-only verifier (`LEGACY.md`).
//!
//! Kept strictly for `git-bolt 6.0.0` (the Migration Bridge release) so existing
//! `5.0.0`/`5.1.0` `+b3-<52>` tags, `Bolt-Commit: b3:` / `Bolt-Tree: b3:` anchors,
//! `# git-bolt-pins-v3` lockfiles, `blake3-v3` commit headers, and `GBNB` v2
//! Notebooks keep verifying without false exit-2 alarms and migrate cleanly to `b31`.
//!
//! **Delete this module completely in `git-bolt 7.0.0`.**

use super::cache::DigestCache;
use super::hash::{GitlinkLookup, compute_tree_digest_with_lookup, ensure_oid_matches_repo};
use super::parse::{ChainError, parse_historical};
use crate::canonical::{B3Digest, ContextKeys, H3Digest, HeaderBlocks, LINKS_TOKEN, build_canonical_commit_v3, is_v3_links_header, split_header_body};
use crate::git::{GitOid, GitRepo, ObjKind, ObjectFormat};
use std::collections::{BTreeMap, HashMap, HashSet};

/// A parsed frozen `blake3-v3` header record (`t=`, `p=`, `g=` in 64-char lowercase hex).
#[derive(Clone, Debug, PartialEq, Eq)]
struct FrozenV3Record {
    tree: (GitOid, H3Digest),
    parents: Vec<(GitOid, H3Digest)>,
    gitlinks: BTreeMap<GitOid, H3Digest>,
}

fn parse_v3_pair(field: &str, fmt: ObjectFormat) -> Result<(GitOid, H3Digest), ChainError> {
    let (id, dig) = field.split_once(':').ok_or_else(|| ChainError::malformed("malformed legacy blake3-v3 field"))?;
    let oid = GitOid::from_hex(id, fmt).map_err(|_| ChainError::malformed("invalid OID in legacy blake3-v3 header"))?;
    let d = H3Digest::from_hex(dig).map_err(|_| ChainError::malformed("invalid hex digest in legacy blake3-v3 header"))?;
    Ok((oid, d))
}

fn parse_v3_records(raw: &[u8]) -> Result<Vec<FrozenV3Record>, ChainError> {
    let (headers, _) = split_header_body(raw);
    let mut out = Vec::new();
    for block in HeaderBlocks::new(headers) {
        let Some(line) = block.first else { continue };
        if line == b"bolt-links" || line.starts_with(b"bolt-links\t") || line.starts_with(b"bolt-links\r") {
            return Err(ChainError::malformed("malformed bolt-links header: missing algorithm"));
        }
        if let Some(rest) = line.strip_prefix(b"bolt-links ") {
            let token = rest.split(|&b| b == b' ').next().unwrap_or_default();
            if token.is_empty() || !token.iter().all(u8::is_ascii_graphic) {
                return Err(ChainError::malformed("malformed bolt-links header: invalid algorithm"));
            }
        }
        if !is_v3_links_header(line) {
            continue;
        }
        if block.raw.len() != line.len() {
            return Err(ChainError::malformed("malformed multi-line legacy blake3-v3 header"));
        }
        let s = std::str::from_utf8(line).map_err(|_| ChainError::malformed("non-UTF-8 legacy blake3-v3 header"))?;
        let mut fields = s.split(' ');
        let _ = fields.next(); // bolt-links
        let tok = fields.next().unwrap_or("");
        if tok != LINKS_TOKEN {
            continue;
        }
        let fmt = fields.next().and_then(ObjectFormat::from_name).ok_or_else(|| ChainError::malformed("bad object format in legacy blake3-v3 header"))?;
        let tree = parse_v3_pair(
            fields.next().and_then(|f| f.strip_prefix("t=")).ok_or_else(|| ChainError::malformed("missing tree in legacy blake3-v3 header"))?,
            fmt,
        )?;
        let mut parents = Vec::new();
        let mut gitlinks = BTreeMap::new();
        for f in fields {
            if let Some(v) = f.strip_prefix("p=")
                && gitlinks.is_empty()
            {
                parents.push(parse_v3_pair(v, fmt)?);
            } else if let Some(v) = f.strip_prefix("g=") {
                let (sub, dig) = parse_v3_pair(v, fmt)?;
                if gitlinks.last_key_value().is_some_and(|(&prev, _)| prev >= sub) {
                    return Err(ChainError::malformed("unsorted gitlink IDs in legacy blake3-v3 header"));
                }
                gitlinks.insert(sub, dig);
            } else {
                return Err(ChainError::malformed("unexpected field in legacy blake3-v3 header"));
            }
        }
        out.push(FrozenV3Record { tree, parents, gitlinks });
    }
    Ok(out)
}

/// Return `true` iff `raw_commit` carries at least one top-level `bolt-links blake3-v3` header.
pub fn has_v3_links_header(raw_commit: &[u8]) -> bool {
    let (headers, _) = split_header_body(raw_commit);
    HeaderBlocks::new(headers).any(|b| b.first.is_some_and(is_v3_links_header))
}

/// Compute the frozen `5.1.0` `Tree3(T, G)` digest for a single commit object (shallow-safe,
/// memory-only, honoring both `blake3-v3` `g=` maps and legacy `bolt-gitlink` fallback).
pub fn compute_commit_tree_v3_frozen(repo: &mut GitRepo, ctx: &ContextKeys, commit_oid: &GitOid) -> Result<H3Digest, ChainError> {
    ensure_oid_matches_repo(repo, commit_oid)?;
    let (kind, raw) = repo.read_object_oid(commit_oid).map_err(ChainError::store)?;
    if kind != ObjKind::Commit {
        return Err(ChainError::not_a_commit(format!("object {} is {}, not commit", commit_oid.to_hex(), kind.as_str())));
    }
    let recs = parse_v3_records(&raw)?;
    let parsed = parse_historical(raw, repo.object_format)?;
    let empty_legacy = BTreeMap::new();
    let legacy_map = parsed.class.legacy_gitlinks().unwrap_or(&empty_legacy);
    let mut cache = DigestCache::memory_only();
    let mut maps = recs.iter().filter(|r| r.tree.0 == parsed.tree).map(|r| &r.gitlinks);
    let (dig, _) = if let Some(first) = maps.next() {
        if !maps.all(|m| m == first) {
            return Err(ChainError::incomplete("ambiguous legacy blake3-v3 submodule gitlink maps on commit"));
        }
        let lookup = if first.is_empty() { GitlinkLookup::Empty } else { GitlinkLookup::H3(first) };
        compute_tree_digest_with_lookup(repo, ctx, &parsed.tree, lookup, &mut cache)?
    } else {
        let lookup = if legacy_map.is_empty() { GitlinkLookup::Empty } else { GitlinkLookup::H1(legacy_map) };
        compute_tree_digest_with_lookup(repo, ctx, &parsed.tree, lookup, &mut cache)?
    };
    Ok(H3Digest::from_bytes(dig))
}

/// Result of verifying a commit under frozen `5.1.0` `blake3-v3` semantics.
#[derive(Clone, Debug)]
pub struct FrozenV3Result {
    pub digest: H3Digest,
    pub tree: H3Digest,
    pub has_v3_records: bool,
    pub verified: bool,
}

/// Compute and verify a commit's frozen `5.1.0` `blake3-v3` (H3) digest iteratively
/// from roots (retaining `mergetag` verbatim, `CTX_COMMIT`, `GITLINK_TAG_BLAKE3 = 0x02`,
/// and legacy `bolt-gitlink` fallback). Memory-only — never touches the `b31` Frontier cache.
pub fn verify_commit_v3_frozen(repo: &mut GitRepo, ctx: &ContextKeys, tip: &GitOid, allow_shallow: bool) -> Result<FrozenV3Result, ChainError> {
    ensure_oid_matches_repo(repo, tip)?;
    let mut cache = DigestCache::memory_only();
    let mut stack: Vec<(GitOid, bool)> = vec![(*tip, false)];
    let mut visited = HashSet::new();
    let mut active = HashSet::new();
    let mut order: Vec<GitOid> = Vec::new();
    let mut meta_map: HashMap<GitOid, (GitOid, Vec<GitOid>, Vec<FrozenV3Record>, BTreeMap<GitOid, B3Digest>)> = HashMap::new();

    while let Some((oid, expanded)) = stack.pop() {
        if expanded {
            active.remove(&oid);
            visited.insert(oid);
            order.push(oid);
            continue;
        }
        if visited.contains(&oid) {
            continue;
        }
        if !active.insert(oid) {
            return Err(ChainError::mismatch(format!("commit graph cycle at {}", oid.to_hex())));
        }
        let (kind, raw) = repo.read_object_oid(&oid).map_err(ChainError::store)?;
        if kind != ObjKind::Commit {
            return Err(ChainError::malformed(format!("expected commit for {}, got {}", oid.to_hex(), kind.as_str())));
        }
        let recs = parse_v3_records(&raw)?;
        let parsed = parse_historical(raw, repo.object_format)?;
        let is_graft = allow_shallow && repo.is_shallow_graft(&oid);
        if is_graft && !parsed.parents.is_empty() {
            return Err(ChainError::shallow_boundary(format!("legacy blake3-v3 verification hit shallow graft {}", oid.to_hex())));
        }
        let legacy_map = parsed.class.legacy_gitlinks().cloned().unwrap_or_default();
        let parents = parsed.parents.clone();
        meta_map.insert(oid, (parsed.tree, parents.clone(), recs, legacy_map));
        stack.push((oid, true));
        if !is_graft {
            for p in parents.into_iter().rev() {
                if active.contains(&p) {
                    return Err(ChainError::mismatch(format!("commit graph cycle at {}", p.to_hex())));
                }
                if !visited.contains(&p) {
                    stack.push((p, false));
                }
            }
        }
    }

    let mut digests: HashMap<GitOid, (H3Digest, H3Digest, bool, bool)> = HashMap::with_capacity(order.len());
    let mut tree_digests: HashMap<GitOid, H3Digest> = HashMap::with_capacity(order.len());
    let mut all_recs: Vec<(GitOid, Vec<FrozenV3Record>)> = Vec::with_capacity(order.len());
    let mut observed_claims: HashMap<GitOid, H3Digest> = HashMap::new();

    for oid in order {
        let (tree_oid, parents, recs, legacy_map) = meta_map.remove(&oid).expect("post-order entry present");
        let (kind, raw) = repo.read_object_oid(&oid).map_err(ChainError::store)?;
        if kind != ObjKind::Commit {
            return Err(ChainError::malformed(format!("expected commit for {}, got {}", oid.to_hex(), kind.as_str())));
        }
        let mut parent_h3s = Vec::with_capacity(parents.len());
        for &p in &parents {
            let entry = digests.get(&p).ok_or_else(|| ChainError::mismatch(format!("commit graph cycle involving parent {}", p.to_hex())))?;
            parent_h3s.push(entry.0);
        }
        let fmt_recs: Vec<&FrozenV3Record> = recs.iter().filter(|r| r.tree.0.format() == repo.object_format).collect();
        let mut maps = fmt_recs.iter().filter(|r| r.tree.0 == tree_oid).map(|r| &r.gitlinks);
        let (tree_bytes, _) = if let Some(first) = maps.next() {
            if !maps.all(|m| m == first) {
                return Err(ChainError::incomplete("ambiguous legacy blake3-v3 submodule gitlink maps on commit"));
            }
            let lookup = if first.is_empty() { GitlinkLookup::Empty } else { GitlinkLookup::H3(first) };
            compute_tree_digest_with_lookup(repo, ctx, &tree_oid, lookup, &mut cache)?
        } else {
            let lookup = if legacy_map.is_empty() { GitlinkLookup::Empty } else { GitlinkLookup::H1(&legacy_map) };
            compute_tree_digest_with_lookup(repo, ctx, &tree_oid, lookup, &mut cache)?
        };
        let tree_h3 = H3Digest::from_bytes(tree_bytes);
        let canon = build_canonical_commit_v3(&tree_h3, &parent_h3s, &raw);
        let commit_h3 = H3Digest::from_bytes(ctx.hash_commit(&canon));

        // Filter `current_ok` to records matching `repo.object_format`.
        let current_ok = fmt_recs.len() == 1 && fmt_recs[0].tree.0 == tree_oid && fmt_recs[0].parents.iter().map(|p| p.0).eq(parents.iter().copied());
        let has_recs = !fmt_recs.is_empty();
        if fmt_recs.iter().all(|r| r.gitlinks.is_empty()) && legacy_map.is_empty() {
            tree_digests.entry(tree_oid).or_insert(tree_h3);
        }
        if has_recs {
            all_recs.push((oid, recs.into_iter().filter(|r| r.tree.0.format() == repo.object_format).collect()));
        }
        digests.insert(oid, (commit_h3, tree_h3, has_recs, current_ok && has_recs));
    }

    // Order-independent reconciliation pass across all visited `blake3-v3` observations.
    for (commit_oid, recs) in all_recs {
        let (_, own_tree, _, _) = digests[&commit_oid];
        let own_tree_oid = parse_historical(repo.read_object_oid(&commit_oid).map_err(ChainError::store)?.1, repo.object_format)?.tree;
        for r in recs {
            if r.tree.0 == own_tree_oid && r.tree.1 != own_tree {
                return Err(ChainError::mismatch(format!(
                    "legacy blake3-v3 t mismatch for {}: header {}, computed {}",
                    own_tree_oid.to_hex(),
                    r.tree.1.to_hex(),
                    own_tree.to_hex()
                )));
            } else if r.tree.0 != own_tree_oid
                && r.gitlinks.is_empty()
                && let Some(&actual) = tree_digests.get(&r.tree.0)
                && actual != r.tree.1
            {
                return Err(ChainError::mismatch(format!(
                    "legacy blake3-v3 t mismatch for {}: header {}, computed {}",
                    r.tree.0.to_hex(),
                    r.tree.1.to_hex(),
                    actual.to_hex()
                )));
            }
            for (pid, exp) in r.parents {
                if let Some(&(actual, _, _, _)) = digests.get(&pid)
                    && actual != exp
                {
                    return Err(ChainError::mismatch(format!(
                        "legacy blake3-v3 p mismatch for {}: header {}, computed {}",
                        pid.to_hex(),
                        exp.to_hex(),
                        actual.to_hex()
                    )));
                }
                if let Some(&prev) = observed_claims.get(&pid)
                    && prev != exp
                {
                    return Err(ChainError::mismatch(format!(
                        "conflicting legacy blake3-v3 observations for {}: {} vs {}",
                        pid.to_hex(),
                        prev.to_hex(),
                        exp.to_hex()
                    )));
                }
                observed_claims.insert(pid, exp);
            }
            for (gid, exp) in r.gitlinks {
                if let Some(&prev) = observed_claims.get(&gid)
                    && prev != exp
                {
                    return Err(ChainError::mismatch(format!(
                        "conflicting legacy blake3-v3 observations for {}: {} vs {}",
                        gid.to_hex(),
                        prev.to_hex(),
                        exp.to_hex()
                    )));
                }
                observed_claims.insert(gid, exp);
            }
        }
    }

    let (digest, tree, has_v3_records, verified) = digests[tip];
    Ok(FrozenV3Result { digest, tree, has_v3_records, verified })
}
