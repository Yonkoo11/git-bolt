//! Canonical BLAKE3 blob, tree, submodule gitlink, and commit digest computation.

use super::GitlinkOidMap;
use super::cache::{DigestCache, PlainTreeMemo};
use super::links::H3GitlinkMap;
use super::parse::{ChainError, ChainErrorKind, parse_historical};
use super::verify::{SubmoduleCoverage, verify_commit_v3_with_pin};
use crate::canonical::{
    B3Digest, CanonicalTreeEntryOid, CanonicalTreeTargetOid, ContextKeys, GitlinkTargetOid, H3Digest, MAX_TREE_DEPTH, SMALL_BLOB_THRESHOLD,
    encode_canonical_tree_oid, validate_sorted_unique, validate_tree_entry_name,
};
use crate::git::{GitOid, GitRepo, GitTreeEntry, ObjKind, parse_git_tree_oid, parse_tag_target_oid};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::vec::IntoIter;

static EMPTY_GITLINKS: GitlinkOidMap = BTreeMap::new();

pub(super) fn ensure_oid_matches_repo(repo: &GitRepo, oid: &GitOid) -> Result<(), ChainError> {
    if oid.format() != repo.object_format {
        return Err(ChainError::malformed(format!(
            "object ID format {} does not match repository object format {}",
            oid.format().as_str(),
            repo.object_format.as_str()
        )));
    }
    Ok(())
}

/// Single authoritative blob-streaming hasher (`CTX_FILE`, `SPEC.md §2.1`) shared by both
/// sequential verification (`hash_blob_streaming_oid`) and the parallel cold-walk prefetcher.
pub(super) fn stream_hash_blob_reader<R: std::io::Read + ?Sized>(ctx: &ContextKeys, size: u64, reader: &mut R) -> std::io::Result<B3Digest> {
    let small_u64 = u64::try_from(SMALL_BLOB_THRESHOLD).unwrap();
    let mut buf = [0u8; SMALL_BLOB_THRESHOLD];
    if size <= small_u64 {
        let len = usize::try_from(size).unwrap();
        reader.read_exact(&mut buf[..len])?;
        Ok(ctx.hash_file(&buf[..len]))
    } else {
        let mut hasher = ctx.file_hasher();
        let mut remaining = size;
        while remaining > 0 {
            let want = usize::try_from(remaining.min(small_u64)).unwrap();
            reader.read_exact(&mut buf[..want])?;
            hasher.update(&buf[..want]);
            remaining -= u64::try_from(want).unwrap();
        }
        Ok(*hasher.finalize().as_bytes())
    }
}

/// Stream a blob from `git cat-file --batch-command` into single-threaded BLAKE3 (`CTX_FILE`).
pub fn hash_blob_streaming_oid(repo: &mut GitRepo, ctx: &ContextKeys, oid: &GitOid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    ensure_oid_matches_repo(repo, oid)?;
    if let Some(hit) = cache.blob(oid) {
        return Ok(hit);
    }
    let dig = repo.stream_object_oid(
        oid,
        ObjKind::Blob,
        ChainError::store,
        |kind| ChainError::mismatch(format!("expected blob for {}, got {}", oid.to_hex(), kind.as_str())),
        |size, reader| stream_hash_blob_reader(ctx, size, reader).map_err(|e| ChainError::store_failure(format!("blob stream read: {e}"))),
    )?;
    cache.put_blob(*oid, dig);
    Ok(dig)
}

struct ContainmentRoots<'a> {
    child: &'a Path,
    common_modules: Option<&'a Path>,
    gitdir_modules: Option<&'a Path>,
}

impl ContainmentRoots<'_> {
    fn contains(&self, path: &Path) -> bool {
        std::fs::canonicalize(path).is_ok_and(|c| {
            c.starts_with(self.child) || self.common_modules.is_some_and(|m| c.starts_with(m)) || self.gitdir_modules.is_some_and(|m| c.starts_with(m))
        })
    }

    fn read_pointer(&self, file: &Path, meta: &std::fs::Metadata, base: &Path, prefix: Option<&str>) -> Option<PathBuf> {
        const MAX_GITDIR_FILE_BYTES: u64 = 64 * 1024;
        if !meta.file_type().is_file() || meta.len() > MAX_GITDIR_FILE_BYTES {
            return None;
        }
        let raw = std::fs::read_to_string(file).ok()?;
        let line = raw.lines().next().unwrap_or("");
        let target = prefix.map_or(Some(line), |p| line.strip_prefix(p))?.trim();
        let resolved = base.join(target);
        self.contains(&resolved).then_some(resolved)
    }
}

fn validate_submodule_dir(canon_work_tree: &Path, common_modules: Option<&Path>, gitdir_modules: Option<&Path>, child_path: &Path) -> Option<PathBuf> {
    if !std::fs::symlink_metadata(child_path).ok()?.file_type().is_dir() {
        return None;
    }
    let canon_child = std::fs::canonicalize(child_path).ok().filter(|c| c.starts_with(canon_work_tree))?;
    let roots = ContainmentRoots { child: &canon_child, common_modules, gitdir_modules };
    let dot_git = child_path.join(".git");
    let dg_meta = std::fs::symlink_metadata(&dot_git).ok()?;
    let candidate_gitdir = if dg_meta.file_type().is_file() {
        roots.read_pointer(&dot_git, &dg_meta, &canon_child, Some("gitdir:"))?
    } else if dg_meta.file_type().is_dir() {
        dot_git
    } else {
        return None;
    };
    let commondir_file = candidate_gitdir.join("commondir");
    if let Ok(cm) = std::fs::symlink_metadata(&commondir_file) {
        roots.read_pointer(&commondir_file, &cm, &candidate_gitdir, None)?;
    }
    Some(canon_child)
}

/// Open a checked-out submodule at `child_path` ONLY when `child_path` is a non-symlink directory
/// inside `canon_work_tree`, any `.git` gitdir pointer and `commondir` stay within the allowed
/// containment roots before opening, and BOTH resolved `git_dir` and `common_dir` sit inside
/// `canon_child`, `<super_common_dir>/modules/`, or `<super_git_dir>/modules/` (linked worktrees).
fn open_contained_submodule(
    canon_work_tree: &Path,
    common_modules: Option<&Path>,
    gitdir_modules: Option<&Path>,
    child_path: &Path,
) -> Result<Option<GitRepo>, String> {
    let Some(canon_child) = validate_submodule_dir(canon_work_tree, common_modules, gitdir_modules, child_path) else {
        return Ok(None);
    };
    let sub_repo = GitRepo::open(Some(&canon_child))?;
    let roots = ContainmentRoots { child: &canon_child, common_modules, gitdir_modules };
    Ok((roots.contains(&sub_repo.git_dir) && roots.contains(&sub_repo.common_dir)).then_some(sub_repo))
}

/// Memoized object-only check for whether `oid` or any of its subtrees contains at
/// least one `160000` gitlink entry (zero blob I/O).
fn tree_has_gitlink(repo: &mut GitRepo, oid: &GitOid, cache: &mut DigestCache) -> Result<bool, ChainError> {
    Ok(scan_tree_gitlink_coverage(repo, oid, cache)?.legacy_gitlinks > 0)
}

/// Walk `root_tree` and invoke `visit(gitlink_oid, &child_path, open_sub)` for every gitlink
/// entry; `open_sub` lazily validates containment and opens the submodule only when requested.
pub(super) fn walk_checked_out_gitlinks(
    repo: &mut GitRepo,
    root_tree: &GitOid,
    cache: &mut DigestCache,
    mut visit: impl FnMut(GitOid, &Path, &mut dyn FnMut() -> Result<Option<GitRepo>, String>) -> Result<(), ChainError>,
) -> Result<(), ChainError> {
    let Some(work_tree) = repo.work_tree() else {
        return Ok(());
    };
    let Ok(canon_wt) = std::fs::canonicalize(&work_tree) else {
        return Ok(());
    };
    if !tree_has_gitlink(repo, root_tree, cache)? {
        return Ok(());
    }
    let common_modules = std::fs::canonicalize(repo.common_dir.join("modules")).ok();
    let gitdir_modules = (repo.git_dir != repo.common_dir).then(|| std::fs::canonicalize(repo.git_dir.join("modules")).ok()).flatten();
    let mut stack: Vec<(GitOid, PathBuf, usize)> = vec![(*root_tree, canon_wt.clone(), 0)];
    let mut seen: HashSet<(GitOid, PathBuf)> = HashSet::new();
    while let Some((tree_oid, dir_path, depth)) = stack.pop() {
        if depth >= MAX_TREE_DEPTH || !seen.insert((tree_oid, dir_path.clone())) {
            continue;
        }
        let (kind, raw) = repo.read_object_oid(&tree_oid).map_err(ChainError::store)?;
        if kind != ObjKind::Tree {
            return Err(ChainError::mismatch("expected tree while scanning gitlinks"));
        }
        for e in parse_git_tree_oid(&raw, repo.object_format).map_err(ChainError::mismatch)? {
            validate_tree_entry_name(&e.name).map_err(ChainError::malformed)?;
            #[cfg(unix)]
            let child_path = {
                use std::os::unix::ffi::OsStrExt;
                dir_path.join(std::ffi::OsStr::from_bytes(&e.name))
            };
            #[cfg(not(unix))]
            let child_path = match std::str::from_utf8(&e.name) {
                Ok(name_str) => {
                    let mut comps = Path::new(name_str).components();
                    let is_safe_single = !name_str.contains('\\')
                        && !name_str.contains(':')
                        && matches!((comps.next(), comps.next()), (Some(std::path::Component::Normal(_)), None));
                    if !is_safe_single {
                        continue;
                    }
                    dir_path.join(name_str)
                }
                Err(_) if e.is_gitlink || (e.is_dir && tree_has_gitlink(repo, &e.oid, cache)?) => {
                    return Err(ChainError::malformed("non-UTF-8 submodule path cannot be verified on this platform"));
                }
                Err(_) => continue,
            };
            if e.is_dir {
                if tree_has_gitlink(repo, &e.oid, cache)? && std::fs::symlink_metadata(&child_path).is_ok_and(|m| m.file_type().is_dir()) {
                    stack.push((e.oid, child_path, depth + 1));
                }
            } else if e.is_gitlink {
                let mut open_sub = || open_contained_submodule(&canon_wt, common_modules.as_deref(), gitdir_modules.as_deref(), &child_path);
                visit(e.oid, &child_path, &mut open_sub)?;
            }
        }
    }
    Ok(())
}

/// Checked H3 values for the `g=` fields of a v3 record.
pub fn resolve_v3_gitlinks_oid(repo: &mut GitRepo, ctx: &ContextKeys, root_tree: &GitOid) -> Result<H3GitlinkMap, ChainError> {
    resolve_v3_gitlinks_cached(repo, ctx, root_tree, &mut DigestCache::memory_only(), &EMPTY_GITLINKS)
}

pub(super) fn resolve_v3_gitlinks_cached(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    root_tree: &GitOid,
    cache: &mut DigestCache,
    legacy_pins: &GitlinkOidMap,
) -> Result<H3GitlinkMap, ChainError> {
    let mut out = H3GitlinkMap::new();
    walk_checked_out_gitlinks(repo, root_tree, cache, |gitlink_oid, _child_path, open_sub| {
        if let Some(mut sub_repo) = open_sub().map_err(ChainError::store_failure)?
            && sub_repo.object_format == gitlink_oid.format()
        {
            match verify_commit_v3_with_pin(&mut sub_repo, ctx, &gitlink_oid, legacy_pins.get(&gitlink_oid), true) {
                Ok(digest) => {
                    if let Some(prior) = out.insert(gitlink_oid, digest)
                        && prior != digest
                    {
                        return Err(ChainError::mismatch("different submodule measurements for the same gitlink ID"));
                    }
                }
                Err(e) if matches!(e.kind, ChainErrorKind::Incomplete | ChainErrorKind::ShallowBoundary) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    })?;
    if legacy_pins.keys().any(|id| !out.contains_key(id)) {
        return Err(ChainError::incomplete("cannot reverify legacy submodule assertion"));
    }
    Ok(out)
}

/// Hash a direct non-commit (`tree` or `blob`) object into `cache`.
pub(crate) fn hash_standalone_object(repo: &mut GitRepo, ctx: &ContextKeys, kind: ObjKind, oid: &GitOid, cache: &mut DigestCache) -> Result<(), ChainError> {
    match kind {
        ObjKind::Tree => {
            let _ = compute_tree_digest_oid(repo, ctx, oid, &EMPTY_GITLINKS, cache)?;
        }
        ObjKind::Blob => {
            let _ = hash_blob_streaming_oid(repo, ctx, oid, cache)?;
        }
        ObjKind::Commit | ObjKind::Tag => {}
    }
    Ok(())
}

/// Profile-tagged read-only view over either an H1 or H3 gitlink map.
#[derive(Clone, Copy)]
pub(super) enum GitlinkLookup<'a> {
    Empty,
    H1(&'a GitlinkOidMap),
    H3(&'a H3GitlinkMap),
}

impl<'a> GitlinkLookup<'a> {
    fn get(self, oid: &GitOid) -> Option<B3Digest> {
        match self {
            Self::Empty => None,
            Self::H1(m) => m.get(oid).copied(),
            Self::H3(m) => m.get(oid).map(|d| *d.as_bytes()),
        }
    }

    fn len(self) -> usize {
        match self {
            Self::Empty => 0,
            Self::H1(m) => m.len(),
            Self::H3(m) => m.len(),
        }
    }

    fn is_empty(self) -> bool {
        self.len() == 0
    }
}

/// Compute the canonical BLAKE3 directory digest (`CTX_DIR`, `SPEC.md §2.2`) of `root_oid`.
pub fn compute_tree_digest_oid(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    root_oid: &GitOid,
    gitlinks: &GitlinkOidMap,
    cache: &mut DigestCache,
) -> Result<B3Digest, ChainError> {
    compute_tree_digest_with_coverage(repo, ctx, root_oid, gitlinks, cache).map(|(dig, _)| dig)
}

/// Compute the canonical pure-BLAKE3 root tree digest (`b3_tree`, `CTX_DIR` + `CTX_FILE`)
/// for a single commit object. Works on `--depth=1` shallow clones with zero parent walk
/// and incorporates any `bolt-gitlink` assertions carried by the commit.
pub fn compute_commit_tree_digest_oid(repo: &mut GitRepo, ctx: &ContextKeys, commit_oid: &GitOid) -> Result<B3Digest, ChainError> {
    compute_commit_tree_cached(repo, ctx, commit_oid, &mut DigestCache::memory_only())
}

/// Compute the v3 (`git-bolt-blake3-v3`) root tree digest (`Tree3(T, G)`) for a single
/// commit object without walking parent commits (works on `--depth=1` shallow clones).
pub fn compute_commit_tree_v3_oid(repo: &mut GitRepo, ctx: &ContextKeys, commit_oid: &GitOid) -> Result<H3Digest, ChainError> {
    compute_commit_tree_v3_cached(repo, ctx, commit_oid, &mut DigestCache::memory_only())
}

pub(super) fn compute_commit_tree_v3_cached(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    commit_oid: &GitOid,
    cache: &mut DigestCache,
) -> Result<H3Digest, ChainError> {
    ensure_oid_matches_repo(repo, commit_oid)?;
    let (kind, raw) = repo.read_object_oid(commit_oid).map_err(ChainError::store)?;
    if kind != ObjKind::Commit {
        return Err(ChainError::not_a_commit(format!("object {} is {}, not commit", commit_oid.to_hex(), kind.as_str())));
    }
    let (parsed, records) = super::parse::parse_commit_detailed(raw, repo.object_format, super::parse::ParseView::Both).map_err(|(e, _)| e)?;
    let legacy_map = parsed.class.legacy_gitlinks().unwrap_or(&EMPTY_GITLINKS);
    let (dig, _) = match super::links::select_tree_map(&records, parsed.tree, legacy_map) {
        super::links::SelectedTreeMap::Historical(map) => {
            let lookup = if map.is_empty() { GitlinkLookup::Empty } else { GitlinkLookup::H1(map) };
            compute_tree_digest_with_lookup(repo, ctx, &parsed.tree, lookup, cache)?
        }
        super::links::SelectedTreeMap::Named(map) => {
            let lookup = if map.is_empty() { GitlinkLookup::Empty } else { GitlinkLookup::H3(map) };
            compute_tree_digest_with_lookup(repo, ctx, &parsed.tree, lookup, cache)?
        }
        super::links::SelectedTreeMap::Ambiguous => {
            return Err(ChainError::incomplete("ambiguous v3 submodule gitlink maps on commit"));
        }
    };
    Ok(H3Digest::from_bytes(dig))
}

pub(super) fn compute_commit_tree_cached(repo: &mut GitRepo, ctx: &ContextKeys, commit_oid: &GitOid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    ensure_oid_matches_repo(repo, commit_oid)?;
    let (kind, raw) = repo.read_object_oid(commit_oid).map_err(ChainError::store)?;
    if kind != ObjKind::Commit {
        return Err(ChainError::not_a_commit(format!("object {} is {}, not commit", commit_oid.to_hex(), kind.as_str())));
    }
    let parsed = parse_historical(raw, repo.object_format)?;
    let gl = parsed.class.legacy_gitlinks().unwrap_or(&EMPTY_GITLINKS);
    compute_tree_digest_oid(repo, ctx, &parsed.tree, gl, cache)
}

pub(super) fn scan_tree_gitlink_coverage(repo: &mut GitRepo, root_oid: &GitOid, cache: &mut DigestCache) -> Result<SubmoduleCoverage, ChainError> {
    Ok(walk_tree(repo, TreeWalkMode::ScanGitlinks, root_oid, cache)?.coverage())
}

pub(super) fn compute_tree_digest_with_coverage(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    root_oid: &GitOid,
    gitlinks: &GitlinkOidMap,
    cache: &mut DigestCache,
) -> Result<(B3Digest, SubmoduleCoverage), ChainError> {
    compute_tree_digest_with_lookup(repo, ctx, root_oid, GitlinkLookup::H1(gitlinks), cache)
}

pub(super) fn compute_tree_digest_with_lookup(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    root_oid: &GitOid,
    gitlinks: GitlinkLookup<'_>,
    cache: &mut DigestCache,
) -> Result<(B3Digest, SubmoduleCoverage), ChainError> {
    let res = walk_tree(repo, TreeWalkMode::Digest { ctx, gitlinks }, root_oid, cache)?;
    Ok((res.digest.expect("digest walk always produces a digest"), res.coverage()))
}

pub(super) fn checked_add_cov(a: usize, b: usize) -> Result<usize, ChainError> {
    a.checked_add(b).ok_or_else(|| ChainError::malformed("submodule coverage count overflow"))
}

fn canon_entry(e: GitTreeEntry, target: CanonicalTreeTargetOid) -> CanonicalTreeEntryOid {
    CanonicalTreeEntryOid { mode: e.mode, mode_val: e.mode_val, name: e.name, target }
}

pub(super) fn legacy_gitlink_target(oid: GitOid) -> GitlinkTargetOid {
    match oid {
        GitOid::Sha1(b) => GitlinkTargetOid::LegacySha1(b),
        GitOid::Sha256(b) => GitlinkTargetOid::LegacySha256(b),
    }
}

#[derive(Clone, Copy)]
enum TreeWalkMode<'a> {
    ScanGitlinks,
    Digest { ctx: &'a ContextKeys, gitlinks: GitlinkLookup<'a> },
}

impl<'a> TreeWalkMode<'a> {
    const fn ctx(self) -> Option<&'a ContextKeys> {
        match self {
            Self::ScanGitlinks => None,
            Self::Digest { ctx, .. } => Some(ctx),
        }
    }

    fn gitlinks(self) -> GitlinkLookup<'a> {
        match self {
            Self::ScanGitlinks => GitlinkLookup::Empty,
            Self::Digest { gitlinks, .. } => gitlinks,
        }
    }

    const fn needs_digest(self) -> bool {
        matches!(self, Self::Digest { .. })
    }

    fn uses_plain_cache(self) -> bool {
        self.gitlinks().is_empty()
    }
}

#[derive(Clone, Copy)]
struct TreeChildResult {
    digest: Option<B3Digest>,
    height: usize,
    legacy_gl: usize,
    asserted_gl: usize,
}

impl TreeChildResult {
    fn from_plain_memo(m: PlainTreeMemo, need_digest: bool) -> Self {
        Self { digest: if need_digest { m.digest } else { None }, height: m.height, legacy_gl: m.legacy_gitlinks, asserted_gl: 0 }
    }

    const fn coverage(&self) -> SubmoduleCoverage {
        SubmoduleCoverage { legacy_gitlinks: self.legacy_gl, asserted_blake3_gitlinks: self.asserted_gl, verified_submodules: 0 }
    }
}

fn lookup_plain_tree(mode: TreeWalkMode<'_>, cache: &mut DigestCache, oid: &GitOid) -> Option<TreeChildResult> {
    if !mode.uses_plain_cache() {
        return None;
    }
    let need_digest = mode.needs_digest();
    cache.get_plain_tree_memo(oid).filter(|m| !need_digest || m.digest.is_some()).map(|m| TreeChildResult::from_plain_memo(m, need_digest))
}

struct TreeFrame {
    oid: GitOid,
    incoming: Option<GitTreeEntry>,
    entries: IntoIter<GitTreeEntry>,
    canon: Vec<CanonicalTreeEntryOid>,
    max_child_height: usize,
    legacy_gl: usize,
    asserted_gl: usize,
}

impl TreeFrame {
    fn accept_child(&mut self, entry: GitTreeEntry, child: TreeChildResult) -> Result<(), ChainError> {
        self.max_child_height = self.max_child_height.max(child.height);
        self.legacy_gl = checked_add_cov(self.legacy_gl, child.legacy_gl)?;
        self.asserted_gl = checked_add_cov(self.asserted_gl, child.asserted_gl)?;
        if let Some(dig) = child.digest {
            self.canon.push(canon_entry(entry, CanonicalTreeTargetOid::Tree(dig)));
        }
        Ok(())
    }
}

fn load_tree_frame(repo: &mut GitRepo, cache: &mut DigestCache, oid: GitOid, incoming: Option<GitTreeEntry>) -> Result<TreeFrame, ChainError> {
    let label = if incoming.is_some() { "subtree" } else { "tree" };
    let (kind, raw) = repo.read_object_oid(&oid).map_err(ChainError::store)?;
    if kind != ObjKind::Tree {
        return Err(ChainError::mismatch(format!("expected {label} for {}, got {}", oid.to_hex(), kind.as_str())));
    }
    let entries = parse_git_tree_oid(&raw, repo.object_format).map_err(ChainError::mismatch)?;
    // Unconditionally pre-validate sort order and uniqueness (including in coverage-only trials)
    // so malformed trees always surface `Mismatch` before resolving children.
    validate_sorted_unique(entries.iter().map(|e| (e.name.as_slice(), e.is_dir)), entries.len()).map_err(ChainError::mismatch)?;
    // Include overlay-only trees too: even when a tree isn't memoizable,
    // its bytes can contribute to the result of a later commit.
    cache.record_input(&oid);
    Ok(TreeFrame { oid, incoming, entries: entries.into_iter(), canon: Vec::new(), max_child_height: 0, legacy_gl: 0, asserted_gl: 0 })
}

fn walk_tree(repo: &mut GitRepo, mode: TreeWalkMode<'_>, root_oid: &GitOid, cache: &mut DigestCache) -> Result<TreeChildResult, ChainError> {
    ensure_oid_matches_repo(repo, root_oid)?;
    if let Some(hit) = lookup_plain_tree(mode, cache, root_oid) {
        return Ok(hit);
    }

    let gitlinks = mode.gitlinks();
    let need_digest = mode.needs_digest();
    let mut stack = vec![load_tree_frame(repo, cache, *root_oid, None)?];
    let mut active = HashSet::new();
    active.insert(*root_oid);
    let mut local_trees: HashMap<GitOid, TreeChildResult> = HashMap::new();
    let mut matched_gitlinks: HashSet<GitOid> = HashSet::new();

    loop {
        let cur_depth = stack.len();
        let top = stack.last_mut().unwrap();
        if let Some(e) = top.entries.next() {
            if e.is_gitlink {
                let target = match gitlinks.get(&e.oid) {
                    Some(b3) => {
                        top.asserted_gl = checked_add_cov(top.asserted_gl, 1)?;
                        matched_gitlinks.insert(e.oid);
                        GitlinkTargetOid::Blake3(b3)
                    }
                    None => {
                        top.legacy_gl = checked_add_cov(top.legacy_gl, 1)?;
                        legacy_gitlink_target(e.oid)
                    }
                };
                if need_digest {
                    top.canon.push(canon_entry(e, CanonicalTreeTargetOid::Gitlink(target)));
                }
            } else if e.is_dir {
                let cached = lookup_plain_tree(mode, cache, &e.oid)
                    .or_else(|| (!mode.uses_plain_cache()).then(|| local_trees.get(&e.oid).copied()).flatten())
                    // A subtree with zero gitlinks has the exact same canonical digest under any overlay map.
                    .or_else(|| {
                        (!mode.uses_plain_cache())
                            .then(|| {
                                cache
                                    .get_plain_tree_memo(&e.oid)
                                    .filter(|m| m.legacy_gitlinks == 0 && (!need_digest || m.digest.is_some()))
                                    .map(|m| TreeChildResult::from_plain_memo(m, need_digest))
                            })
                            .flatten()
                    });
                if let Some(child) = cached {
                    if cur_depth + child.height > MAX_TREE_DEPTH {
                        return Err(ChainError::mismatch("git tree cycle or excessive depth"));
                    }
                    top.accept_child(e, child)?;
                } else {
                    if cur_depth >= MAX_TREE_DEPTH || !active.insert(e.oid) {
                        return Err(ChainError::mismatch("git tree cycle or excessive depth"));
                    }
                    let frame = load_tree_frame(repo, cache, e.oid, Some(e))?;
                    stack.push(frame);
                }
            } else if let Some(ctx) = mode.ctx() {
                let d = hash_blob_streaming_oid(repo, ctx, &e.oid, cache)?;
                top.canon.push(canon_entry(e, CanonicalTreeTargetOid::Blob(d)));
            }
        } else {
            let done = stack.pop().unwrap();
            active.remove(&done.oid);
            let digest = match mode.ctx() {
                Some(ctx) => {
                    let encoded = encode_canonical_tree_oid(&done.canon).map_err(ChainError::mismatch)?;
                    Some(ctx.hash_dir(&encoded))
                }
                None => None,
            };
            let height = done.max_child_height + 1;
            let child = TreeChildResult { digest, height, legacy_gl: done.legacy_gl, asserted_gl: done.asserted_gl };
            if mode.uses_plain_cache() {
                cache.put_tree_plain(done.oid, PlainTreeMemo { height, legacy_gitlinks: done.legacy_gl, digest });
            } else {
                local_trees.insert(done.oid, child);
            }
            if let Some(parent) = stack.last_mut() {
                let entry = done.incoming.expect("non-root tree frame carries its parent entry");
                parent.accept_child(entry, child)?;
            } else {
                if need_digest && matched_gitlinks.len() != gitlinks.len() {
                    return Err(ChainError::malformed("unmatched gitlink assertion (bolt-gitlink or g=) not present in the named tree"));
                }
                return Ok(child);
            }
        }
    }
}

/// Literal H1 calculation (`SPEC.md §2.3`), not evidence of verification.
/// For checked H3 measurements see [`super::verify_commit_v3_oid`].
pub fn compute_commit_digest_oid(repo: &mut GitRepo, ctx: &ContextKeys, root_oid: &GitOid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    super::verify::digest_only(repo, ctx, root_oid, cache)
}

/// One peel for all target kinds. Inspect only the outer tag (`depth == 0`) for
/// ref-specific claims, before following its edge. Never materialize a terminal blob.
pub(crate) fn peel_target_oid(
    repo: &mut GitRepo,
    start: &GitOid,
    inspect_outer: impl FnOnce(&[u8]) -> Result<(), ChainError>,
) -> Result<(ObjKind, GitOid), ChainError> {
    ensure_oid_matches_repo(repo, start)?;
    let mut inspect_outer = Some(inspect_outer);
    let mut cur = *start;
    let mut seen = HashSet::new();
    let mut expected_kind: Option<ObjKind> = None;
    const MAX_TAG_DEPTH: usize = 64;
    for depth in 0..=MAX_TAG_DEPTH {
        if !seen.insert(cur) {
            return Err(ChainError::malformed("tag cycle"));
        }
        let (kind, _) = repo.object_info_oid(&cur).map_err(ChainError::store)?;
        if let Some(exp) = expected_kind
            && kind != exp
        {
            return Err(ChainError::mismatch(format!("tag target type mismatch: declared {}, actual {}", exp.as_str(), kind.as_str())));
        }
        if kind != ObjKind::Tag {
            return Ok((kind, cur));
        }
        if depth == MAX_TAG_DEPTH {
            break;
        }
        let (read_kind, raw) = repo.read_object_oid(&cur).map_err(ChainError::store)?;
        if read_kind != ObjKind::Tag {
            return Err(ChainError::mismatch(format!("expected tag for {}, got {}", cur.to_hex(), read_kind.as_str())));
        }
        if let Some(cb) = inspect_outer.take() {
            cb(&raw)?;
        }
        let (next, decl_kind) = parse_tag_target_oid(&raw, repo.object_format).map_err(ChainError::mismatch)?;
        cur = next;
        expected_kind = Some(decl_kind);
    }
    Err(ChainError::malformed(format!("tag chain exceeds depth {MAX_TAG_DEPTH}")))
}

/// Peel up to 64 annotated tag layers to a commit, checking declared target types and rejecting cycles.
pub fn peel_to_commit_oid(repo: &mut GitRepo, start: &GitOid) -> Result<GitOid, ChainError> {
    match peel_target_oid(repo, start, |_| Ok(()))? {
        (ObjKind::Commit, oid) => Ok(oid),
        (kind, _) => Err(ChainError::not_a_commit(format!("expected commit or tag, got {}", kind.as_str()))),
    }
}
