//! Multi-worker pipelined `git cat-file --batch` pre-hasher for large uncached cold walks.
//!
//! Strictly an acceleration pass with zero trust in `git rev-list` and zero new dependencies:
//! - Only activates on `Demand::Full` walks with > `PARALLEL_THRESHOLD` uncached first-parent
//!   commits (so daily incremental commits, hooks, and small repos spawn zero worker threads
//!   and never fork `git rev-list`).
//! - Spawns at most `W <= MAX_WORKERS` long-lived `git cat-file --batch` workers ONCE and
//!   reuses them across every stage (commits, top-down tree discovery, streaming blobs, and
//!   bottom-up tree hashing) using fixed-size pipelined micro-batches that fit well inside
//!   every OS pipe buffer (zero feeder threads, zero deadlock risk, zero per-wave respawns).
//! - Pre-hashes ONLY blobs and plain trees reachable from `tip` without crossing a Frontier
//!   cut or shallow graft, using the exact same canonical encoders and BLAKE3 context keys as
//!   `src/chain/hash.rs`.
//! - Any malformed, missing, cyclic, or wrong-type object is skipped during prefetch so the
//!   single canonical verifier in `walk.rs` always produces the exact canonical error.

use super::cache::{BlobMemo, DigestCache, PlainTreeMemo, TreeMemo};
use super::hash::checked_add_cov;
use crate::canonical::{
    B3Digest, CanonicalTreeEntryOid, CanonicalTreeTargetOid, ContextKeys, GitlinkTargetOid, MAX_TREE_DEPTH, SMALL_BLOB_THRESHOLD,
    encode_canonical_tree_oid, validate_sorted_unique,
};
use crate::git::{
    GitOid, GitRepo, ObjKind, ObjectFormat, parse_batch_header, parse_commit_tree_and_parents_oid, parse_git_tree_oid, read_bounded_batch_line,
    scrubbed_git_cmd,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Stdio};
use std::time::Instant;

const PARALLEL_THRESHOLD: usize = 256;
const MAX_WORKERS: usize = 32;
const PROGRESS_THRESHOLD: usize = 5_000;
/// On Unix pipes hold >= 16-64 KiB; on Windows 4 KiB. Each line is <= 65 B, so 48 (Win) / 256 (Unix)
/// fits well inside the OS pipe buffer with zero risk of write-side blocking while maximizing pipelining.
const PIPE_BATCH: usize = if cfg!(windows) { 48 } else { 256 };
const MAX_CACHED_COMMIT_BYTES: usize = 1024 * 1024 * 1024;

struct BatchWorker {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    broken: bool,
}

impl Drop for BatchWorker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl BatchWorker {
    fn spawn(real_git: &Path, git_dir: &Path) -> Option<Self> {
        let mut cmd = scrubbed_git_cmd(real_git, Some(git_dir));
        cmd.args(["-c", "core.deltaBaseCacheLimit=256m", "cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().ok()?;
        let stdin = BufWriter::with_capacity(32 * 1024, child.stdin.take()?);
        let stdout = BufReader::with_capacity(256 * 1024, child.stdout.take()?);
        Some(Self { child, stdin, stdout, broken: false })
    }

    fn run_oids<F>(&mut self, oids: &[GitOid], mut on_object: F)
    where
        F: FnMut(GitOid, ObjKind, u64, &mut BufReader<ChildStdout>) -> bool,
    {
        if self.broken || oids.is_empty() {
            return;
        }
        let mut lf = [0u8; 1];
        for batch in oids.chunks(PIPE_BATCH) {
            for oid in batch {
                if writeln!(self.stdin, "{}", oid.to_hex()).is_err() {
                    self.broken = true;
                    return;
                }
            }
            if self.stdin.flush().is_err() {
                self.broken = true;
                return;
            }
            for &oid in batch {
                let hex = oid.to_hex();
                let Ok(header) = read_bounded_batch_line(&mut self.stdout) else {
                    self.broken = true;
                    return;
                };
                let Ok((kind, size)) = parse_batch_header(&header, &oid, &hex) else {
                    if header.ends_with(" missing") || header.ends_with(" ambiguous") {
                        continue;
                    }
                    self.broken = true;
                    return;
                };
                if !on_object(oid, kind, size, &mut self.stdout) {
                    self.broken = true;
                    return;
                }
                if self.stdout.read_exact(&mut lf).is_err() || lf[0] != b'\n' {
                    self.broken = true;
                    return;
                }
            }
        }
    }
}

fn spawn_workers(real_git: &Path, git_dir: &Path, count: usize) -> Vec<BatchWorker> {
    (0..count).filter_map(|_| BatchWorker::spawn(real_git, git_dir)).collect()
}

fn active_worker_count(pool_len: usize, items: usize) -> usize {
    if pool_len == 0 || items == 0 {
        return 0;
    }
    pool_len.min(items.div_ceil(128).max(1))
}

fn skip_exact(reader: &mut BufReader<ChildStdout>, mut remaining: u64) -> bool {
    let mut sink = [0u8; 16 * 1024];
    while remaining > 0 {
        let want = usize::try_from(remaining.min(sink.len() as u64)).unwrap();
        if reader.read_exact(&mut sink[..want]).is_err() {
            return false;
        }
        remaining -= want as u64;
    }
    true
}

/// Fast `< 2 ms` gate: walk first-parent hops from `tip` up to `PARALLEL_THRESHOLD`.
/// Always returns any commit bytes already read from Git so `walk.rs` NEVER reads a commit twice:
/// - `Ok(probed)`: reached `PARALLEL_THRESHOLD` uncached hops -> launch parallel prefetcher.
/// - `Err(probed)`: hit a Frontier cut, shallow graft, root commit, or error early -> return `probed` directly.
fn probe_cold_depth(
    repo: &mut GitRepo,
    tip: &GitOid,
    cache: &mut DigestCache,
    allow_shallow: bool,
) -> Result<Vec<(GitOid, Vec<u8>)>, HashMap<GitOid, Vec<u8>>> {
    if std::env::var("GIT_BOLT_SINGLE_THREAD").as_deref() == Ok("1") {
        return Err(HashMap::new());
    }
    let mut probed = Vec::with_capacity(PARALLEL_THRESHOLD);
    let mut cur = *tip;
    for _ in 0..PARALLEL_THRESHOLD {
        cache.load_cut(&cur);
        if cache.get_verified(&cur).is_some() {
            return Err(probed.into_iter().collect());
        }
        if allow_shallow && repo.is_shallow_graft(&cur) {
            return Err(probed.into_iter().collect());
        }
        let Ok((ObjKind::Commit, raw)) = repo.read_object_oid(&cur) else {
            return Err(probed.into_iter().collect());
        };
        let Ok((_, parents)) = parse_commit_tree_and_parents_oid(&raw, repo.object_format) else {
            probed.push((cur, raw));
            return Err(probed.into_iter().collect());
        };
        probed.push((cur, raw));
        let Some(&first_parent) = parents.first() else {
            return Err(probed.into_iter().collect());
        };
        cur = first_parent;
    }
    Ok(probed)
}

fn discover_commits_rev_list(repo: &GitRepo, tip: &GitOid) -> Option<Vec<GitOid>> {
    let fmt = repo.object_format;
    let mut cmd = scrubbed_git_cmd(&repo.real_git, Some(&repo.git_dir));
    cmd.args(["rev-list", &tip.to_hex()]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;
    let mut reader = BufReader::with_capacity(256 * 1024, stdout);
    let mut out = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let s = line.trim_end_matches(['\n', '\r']);
                if let Ok(oid) = GitOid::from_hex(s, fmt) {
                    out.push(oid);
                }
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let status = child.wait().ok()?;
    status.success().then_some(out)
}

fn legacy_gitlink_target(oid: GitOid) -> GitlinkTargetOid {
    match oid {
        GitOid::Sha1(b) => GitlinkTargetOid::LegacySha1(b),
        GitOid::Sha256(b) => GitlinkTargetOid::LegacySha256(b),
    }
}

/// Pre-hash reachable uncached blobs, plain trees, and commits in parallel for large cold walks.
/// Returns a map of prefetched raw commit bytes (for instant in-RAM reads by `walk.rs`).
pub(super) fn prefetch_cold_history(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    cache: &mut DigestCache,
    allow_shallow: bool,
) -> HashMap<GitOid, Vec<u8>> {
    let probed_commits = match probe_cold_depth(repo, tip, cache, allow_shallow) {
        Ok(v) => v,
        Err(early) => return early,
    };
    let profile = std::env::var("GIT_BOLT_PROFILE").as_deref() == Ok("1");
    let t0 = Instant::now();
    let Some(all_rev_list) = discover_commits_rev_list(repo, tip) else {
        return probed_commits.into_iter().collect();
    };
    let fmt: ObjectFormat = repo.object_format;

    let probed_set: HashSet<GitOid> = probed_commits.iter().map(|(o, _)| *o).collect();
    let mut candidate_commits = Vec::with_capacity(all_rev_list.len());
    for oid in all_rev_list {
        if probed_set.contains(&oid) {
            continue;
        }
        cache.load_cut(&oid);
        if cache.get_verified(&oid).is_none() {
            candidate_commits.push(oid);
        }
    }
    if candidate_commits.len() + probed_commits.len() < PARALLEL_THRESHOLD {
        return probed_commits.into_iter().collect();
    }

    let max_w = std::thread::available_parallelism().map_or(4, usize::from).clamp(1, MAX_WORKERS);
    let target_w = active_worker_count(max_w, candidate_commits.len());
    if target_w <= 1 {
        return probed_commits.into_iter().collect();
    }
    let mut workers = spawn_workers(&repo.real_git, &repo.git_dir, target_w);
    let n_workers = workers.len();
    if n_workers <= 1 {
        return probed_commits.into_iter().collect();
    }
    if candidate_commits.len() >= PROGRESS_THRESHOLD {
        let _ = writeln!(io::stderr(), "git-bolt: verifying {} uncached commits across {n_workers} workers...", candidate_commits.len());
    }
    if profile {
        let _ = writeln!(io::stderr(), "[profile] rev-list+spawn: {:.2}s ({} commits)", t0.elapsed().as_secs_f64(), candidate_commits.len());
    }

    // Stage 1: Fetch all candidate commits in parallel, parse (tree, parents), and retain raw bytes.
    let t1 = Instant::now();
    struct CommitMeta {
        tree: GitOid,
        parents: Vec<GitOid>,
        raw: Option<Vec<u8>>,
    }
    let per_worker_budget = MAX_CACHED_COMMIT_BYTES / n_workers;
    let chunk_size = candidate_commits.len().div_ceil(n_workers);
    let commit_parts: Vec<Vec<(GitOid, CommitMeta)>> = std::thread::scope(|s| {
        let handles: Vec<_> = workers
            .iter_mut()
            .zip(candidate_commits.chunks(chunk_size))
            .map(|(worker, chunk)| {
                s.spawn(move || {
                    let mut local = Vec::with_capacity(chunk.len());
                    let mut kept_bytes = 0usize;
                    worker.run_oids(chunk, |oid, kind, size, reader| {
                        let Ok(len) = usize::try_from(size) else {
                            return skip_exact(reader, size);
                        };
                        if kind != ObjKind::Commit {
                            return skip_exact(reader, size);
                        }
                        let mut raw = vec![0u8; len];
                        if reader.read_exact(&mut raw).is_err() {
                            return false;
                        }
                        if let Ok((tree, parents)) = parse_commit_tree_and_parents_oid(&raw, fmt) {
                            let stored = if kept_bytes.saturating_add(raw.len()) <= per_worker_budget {
                                kept_bytes += raw.len();
                                Some(raw)
                            } else {
                                None
                            };
                            local.push((oid, CommitMeta { tree, parents, raw: stored }));
                        }
                        true
                    });
                    local
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or_default()).collect()
    });
    drop(candidate_commits);

    let total_commits: usize = commit_parts.iter().map(Vec::len).sum::<usize>() + probed_commits.len();
    let mut commit_meta: HashMap<GitOid, CommitMeta> = HashMap::with_capacity(total_commits);
    for (oid, raw) in probed_commits {
        if let Ok((tree, parents)) = parse_commit_tree_and_parents_oid(&raw, fmt) {
            commit_meta.insert(oid, CommitMeta { tree, parents, raw: Some(raw) });
        }
    }
    for part in commit_parts {
        for (oid, meta) in part {
            commit_meta.insert(oid, meta);
        }
    }

    // Exact reachability BFS from `tip`, stopping at Frontier cuts and allowed shallow grafts.
    // Preserve chronological discovery order (not SipHash order!) to maximize Git delta-base cache hits.
    let mut reachable_commits: HashSet<GitOid> = HashSet::with_capacity(commit_meta.len());
    let mut root_trees_seen: HashSet<GitOid> = HashSet::new();
    let mut root_trees: Vec<GitOid> = Vec::new();
    let mut queue: VecDeque<GitOid> = VecDeque::new();
    queue.push_back(*tip);
    while let Some(c) = queue.pop_front() {
        if !reachable_commits.insert(c) {
            continue;
        }
        cache.load_cut(&c);
        if cache.get_verified(&c).is_some() {
            continue;
        }
        let Some(meta) = commit_meta.get(&c) else {
            continue;
        };
        if root_trees_seen.insert(meta.tree) {
            root_trees.push(meta.tree);
        }
        if !(allow_shallow && repo.is_shallow_graft(&c)) {
            for &p in &meta.parents {
                if !reachable_commits.contains(&p) {
                    queue.push_back(p);
                }
            }
        }
    }
    drop(root_trees_seen);

    let mut prefetched_commits: HashMap<GitOid, Vec<u8>> = HashMap::with_capacity(reachable_commits.len());
    for (oid, meta) in commit_meta {
        if reachable_commits.contains(&oid)
            && let Some(raw) = meta.raw
        {
            prefetched_commits.insert(oid, raw);
        }
    }
    drop(reachable_commits);
    if profile {
        let _ = writeln!(io::stderr(), "[profile] commits+bfs: {:.2}s ({} root trees)", t1.elapsed().as_secs_f64(), root_trees.len());
    }

    // Build directly in `BlobMemo`/`TreeMemo` so final move into `DigestCache` is O(1) with zero extra RAM!
    let mut tree_memos: HashMap<GitOid, TreeMemo> = HashMap::new();
    let mut blob_digests: HashMap<GitOid, BlobMemo> = HashMap::new();

    // Stage 2a: Parallel top-down tree discovery preserving locality order (Vec + local HashSet dedup!).
    let t2 = Instant::now();
    let mut seen_trees: HashSet<GitOid> = HashSet::with_capacity(root_trees.len() * 4);
    let mut frontier: Vec<GitOid> = Vec::with_capacity(root_trees.len());
    for t in root_trees {
        if let Some(memo) = cache.get_plain_tree_memo(&t) {
            tree_memos.insert(t, TreeMemo::Cut(memo));
            seen_trees.insert(t);
        } else if seen_trees.insert(t) {
            frontier.push(t);
        }
    }

    let mut levels: Vec<Vec<GitOid>> = Vec::new();
    let mut blob_seen: HashSet<GitOid> = HashSet::new();
    let mut blobs_to_hash: Vec<GitOid> = Vec::new();
    for _depth in 0..MAX_TREE_DEPTH {
        if frontier.is_empty() {
            break;
        }
        let w = active_worker_count(workers.len(), frontier.len());
        let chunk_sz = frontier.len().div_ceil(w.max(1));
        let wave_children: Vec<(Vec<GitOid>, Vec<GitOid>)> = std::thread::scope(|s| {
            let handles: Vec<_> = workers[..w]
                .iter_mut()
                .zip(frontier.chunks(chunk_sz))
                .map(|(worker, chunk)| {
                    s.spawn(move || {
                        let mut subtrees_seen = HashSet::new();
                        let mut subtrees = Vec::new();
                        let mut blobs_seen = HashSet::new();
                        let mut blobs = Vec::new();
                        worker.run_oids(chunk, |_oid, kind, size, reader| {
                            let Ok(len) = usize::try_from(size) else {
                                return skip_exact(reader, size);
                            };
                            if kind != ObjKind::Tree {
                                return skip_exact(reader, size);
                            }
                            let mut raw = vec![0u8; len];
                            if reader.read_exact(&mut raw).is_err() {
                                return false;
                            }
                            let Ok(entries) = parse_git_tree_oid(&raw, fmt) else {
                                return true;
                            };
                            if validate_sorted_unique(entries.iter().map(|e| (e.name.as_slice(), e.is_dir)), entries.len()).is_err() {
                                return true;
                            }
                            for e in entries {
                                if e.is_dir {
                                    if subtrees_seen.insert(e.oid) {
                                        subtrees.push(e.oid);
                                    }
                                } else if !e.is_gitlink && blobs_seen.insert(e.oid) {
                                    blobs.push(e.oid);
                                }
                            }
                            true
                        });
                        (subtrees, blobs)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap_or_default()).collect()
        });

        let mut next_frontier = Vec::new();
        for (subtrees, blobs) in wave_children {
            for st in subtrees {
                if seen_trees.contains(&st) {
                    continue;
                }
                if let Some(memo) = cache.get_plain_tree_memo(&st) {
                    tree_memos.insert(st, TreeMemo::Cut(memo));
                    seen_trees.insert(st);
                } else if seen_trees.insert(st) {
                    next_frontier.push(st);
                }
            }
            for b in blobs {
                if blob_digests.contains_key(&b) || !blob_seen.insert(b) {
                    continue;
                }
                if let Some(d) = cache.blob(&b) {
                    blob_digests.insert(b, BlobMemo::Cut(d));
                } else {
                    blobs_to_hash.push(b);
                }
            }
        }
        levels.push(frontier);
        frontier = next_frontier;
    }
    let total_trees = seen_trees.len();
    drop(seen_trees);
    drop(blob_seen);
    if profile {
        let _ = writeln!(io::stderr(), "[profile] tree-discover: {:.2}s ({} trees across {} levels, {} blobs)", t2.elapsed().as_secs_f64(), total_trees, levels.len(), blobs_to_hash.len());
    }

    // Stage 2b: Parallel streaming blob hashing (in chronological discovery order!).
    let t3 = Instant::now();
    if !blobs_to_hash.is_empty() {
        blob_digests.reserve(blobs_to_hash.len());
        let w = active_worker_count(workers.len(), blobs_to_hash.len());
        let chunk_sz = blobs_to_hash.len().div_ceil(w.max(1));
        let blob_parts: Vec<Vec<(GitOid, B3Digest)>> = std::thread::scope(|s| {
            let handles: Vec<_> = workers[..w]
                .iter_mut()
                .zip(blobs_to_hash.chunks(chunk_sz))
                .map(|(worker, chunk)| {
                    s.spawn(move || {
                        let mut out = Vec::with_capacity(chunk.len());
                        let mut buf = [0u8; SMALL_BLOB_THRESHOLD];
                        let small_u64 = u64::try_from(SMALL_BLOB_THRESHOLD).unwrap();
                        worker.run_oids(chunk, |oid, kind, size, reader| {
                            if kind != ObjKind::Blob {
                                return skip_exact(reader, size);
                            }
                            let dig = if size <= small_u64 {
                                let len = usize::try_from(size).unwrap();
                                if reader.read_exact(&mut buf[..len]).is_err() {
                                    return false;
                                }
                                ctx.hash_file(&buf[..len])
                            } else {
                                let mut hasher = ctx.file_hasher();
                                let mut rem = size;
                                while rem > 0 {
                                    let want = usize::try_from(rem.min(small_u64)).unwrap();
                                    if reader.read_exact(&mut buf[..want]).is_err() {
                                        return false;
                                    }
                                    hasher.update(&buf[..want]);
                                    rem -= want as u64;
                                }
                                *hasher.finalize().as_bytes()
                            };
                            out.push((oid, dig));
                            true
                        });
                        out
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap_or_default()).collect()
        });
        for part in blob_parts {
            for (oid, dig) in part {
                blob_digests.insert(oid, BlobMemo::Computed(dig));
            }
        }
    }
    drop(blobs_to_hash);
    if profile {
        let _ = writeln!(io::stderr(), "[profile] blob-hash: {:.2}s ({} blobs)", t3.elapsed().as_secs_f64(), blob_digests.len());
    }

    // Stage 2c: Parallel bottom-up plain tree hashing (exact canonical `encode_canonical_tree_oid`).
    let t4 = Instant::now();
    tree_memos.reserve(total_trees);
    let hash_tree_wave = |workers: &mut [BatchWorker],
                          wave: &[GitOid],
                          blob_digests: &HashMap<GitOid, BlobMemo>,
                          tree_memos: &HashMap<GitOid, TreeMemo>|
     -> (Vec<(GitOid, PlainTreeMemo)>, Vec<GitOid>) {
        if wave.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let w = active_worker_count(workers.len(), wave.len());
        let chunk_sz = wave.len().div_ceil(w.max(1));
        let parts: Vec<(Vec<(GitOid, PlainTreeMemo)>, Vec<GitOid>)> = std::thread::scope(|s| {
            let handles: Vec<_> = workers[..w]
                .iter_mut()
                .zip(wave.chunks(chunk_sz))
                .map(|(worker, chunk)| {
                    s.spawn(move || {
                        let mut done = Vec::with_capacity(chunk.len());
                        let mut retry = Vec::new();
                        worker.run_oids(chunk, |oid, kind, size, reader| {
                            let Ok(len) = usize::try_from(size) else {
                                return skip_exact(reader, size);
                            };
                            if kind != ObjKind::Tree {
                                return skip_exact(reader, size);
                            }
                            let mut raw = vec![0u8; len];
                            if reader.read_exact(&mut raw).is_err() {
                                return false;
                            }
                            let Ok(entries) = parse_git_tree_oid(&raw, fmt) else {
                                return true;
                            };
                            if validate_sorted_unique(entries.iter().map(|e| (e.name.as_slice(), e.is_dir)), entries.len()).is_err() {
                                return true;
                            }
                            let mut canon = Vec::with_capacity(entries.len());
                            let mut max_child_height = 0usize;
                            let mut legacy_gl = 0usize;
                            let mut missing_child_tree = false;
                            let mut invalid = false;
                            for e in entries {
                                if e.is_gitlink {
                                    let Ok(next_gl) = checked_add_cov(legacy_gl, 1) else {
                                        invalid = true;
                                        break;
                                    };
                                    legacy_gl = next_gl;
                                    canon.push(CanonicalTreeEntryOid {
                                        mode: e.mode,
                                        mode_val: e.mode_val,
                                        name: e.name,
                                        target: CanonicalTreeTargetOid::Gitlink(legacy_gitlink_target(e.oid)),
                                    });
                                } else if e.is_dir {
                                    let Some(child_wrap) = tree_memos.get(&e.oid) else {
                                        missing_child_tree = true;
                                        break;
                                    };
                                    let child = match *child_wrap {
                                        TreeMemo::Computed(m) | TreeMemo::Cut(m) => m,
                                    };
                                    let Some(child_dig) = child.digest else {
                                        invalid = true;
                                        break;
                                    };
                                    max_child_height = max_child_height.max(child.height);
                                    let Ok(next_gl) = checked_add_cov(legacy_gl, child.legacy_gitlinks) else {
                                        invalid = true;
                                        break;
                                    };
                                    legacy_gl = next_gl;
                                    canon.push(CanonicalTreeEntryOid {
                                        mode: e.mode,
                                        mode_val: e.mode_val,
                                        name: e.name,
                                        target: CanonicalTreeTargetOid::Tree(child_dig),
                                    });
                                } else {
                                    let Some(dig_wrap) = blob_digests.get(&e.oid) else {
                                        invalid = true;
                                        break;
                                    };
                                    let dig = match *dig_wrap {
                                        BlobMemo::Computed(d) | BlobMemo::Cut(d) => d,
                                    };
                                    canon.push(CanonicalTreeEntryOid {
                                        mode: e.mode,
                                        mode_val: e.mode_val,
                                        name: e.name,
                                        target: CanonicalTreeTargetOid::Blob(dig),
                                    });
                                }
                            }
                            if missing_child_tree {
                                retry.push(oid);
                                return true;
                            }
                            if invalid || max_child_height + 1 > MAX_TREE_DEPTH {
                                return true;
                            }
                            let Ok(encoded) = encode_canonical_tree_oid(&canon) else {
                                return true;
                            };
                            let digest = ctx.hash_dir(&encoded);
                            done.push((oid, PlainTreeMemo { height: max_child_height + 1, legacy_gitlinks: legacy_gl, digest: Some(digest) }));
                            true
                        });
                        (done, retry)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap_or_default()).collect()
        });
        let mut all_done = Vec::new();
        let mut all_retry = Vec::new();
        for (d, r) in parts {
            all_done.extend(d);
            all_retry.extend(r);
        }
        (all_done, all_retry)
    };

    let mut deferred = Vec::new();
    while let Some(wave) = levels.pop() {
        let (done, retry) = hash_tree_wave(&mut workers, &wave, &blob_digests, &tree_memos);
        for (oid, memo) in done {
            tree_memos.insert(oid, TreeMemo::Computed(memo));
        }
        deferred.extend(retry);
    }
    while !deferred.is_empty() {
        let (done, retry) = hash_tree_wave(&mut workers, &deferred, &blob_digests, &tree_memos);
        if done.is_empty() {
            break;
        }
        for (oid, memo) in done {
            tree_memos.insert(oid, TreeMemo::Computed(memo));
        }
        deferred = retry;
    }
    drop(workers);

    let t5 = Instant::now();
    // O(1) move into DigestCache (zero duplicate allocation, zero rehashing!).
    cache.absorb_prefetched(blob_digests, tree_memos);
    if profile {
        let _ = writeln!(
            io::stderr(),
            "[profile] tree-hash: {:.2}s | absorb: {:.2}s | total prefetch: {:.2}s",
            t4.elapsed().as_secs_f64() - t5.elapsed().as_secs_f64(),
            t5.elapsed().as_secs_f64(),
            t0.elapsed().as_secs_f64()
        );
    }

    prefetched_commits
}
