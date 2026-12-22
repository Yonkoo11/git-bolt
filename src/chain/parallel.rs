//! Hashes the files of a long history with several `git cat-file` processes, before the
//! walk in `verify.rs` goes through it. This only saves time. What it leaves out, because an
//! object is missing, malformed or large, a process ended or a thread could not start, is left to
//! the walk, which also reports the errors. It hashes nothing that the walk would not hash.

use super::cache::{DigestCache, Tree};
use super::hash::{file_digest, hash_content};
use crate::canonical::{MAX_TREE_DEPTH, Target, encode_tree_entry, hash_directory};
use crate::digest::B3Digest;
use crate::git::{
    GitOid, GitRepo, ObjKind, ObjectFormat, StoreErrorKind, check_git_tree, parent_at, parse_batch_header, parse_commit, read_bounded_batch_line, tree_entry_at,
};
use crate::text::say;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Stdio};

const LONG_HISTORY: usize = if cfg!(test) { 8 } else { 256 };
const MAX_WORKERS: usize = 32;
/// How many objects make it worth to use one more process.
const MIN_SHARE: usize = if cfg!(test) { 4 } else { 128 };
/// From how many commits on people are told what they are waiting for.
const PROGRESS_FROM: usize = 5_000;
/// How many objects a process is asked for at once. Each request has at most 74 bytes, so all of
/// them fit into the smallest pipe there is (4 KiB), and neither side can wait for the other.
const REQUESTS: usize = 48;
/// Git holds an object in memory as a whole. Larger ones are left to a single process.
const MAX_OBJECT_BYTES: usize = 16 * 1024 * 1024;
/// How much of the commits all processes together keep for the walk, and how much of the links between them.
const MAX_KEPT_BYTES: usize = 1024 * 1024 * 1024;
/// What all processes together may use to keep the bases of deltas, in MiB.
const DELTA_BASES_MIB: usize = 2048;

struct Worker {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    /// It stopped in the middle of an answer, so nothing more can be asked of it.
    broken: bool,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Worker {
    fn start(repo: &GitRepo, delta_bases_mib: usize) -> Option<Self> {
        let mut cmd = repo.cmd();
        cmd.args(["-c", &format!("core.deltaBaseCacheLimit={delta_bases_mib}m"), "cat-file", "--batch-command", "--buffer"]);
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
        let stdin = BufWriter::new(child.stdin.take()?);
        let stdout = BufReader::with_capacity(256 * 1024, child.stdout.take()?);
        Some(Self { child, stdin, stdout, broken: false })
    }

    fn ask(&mut self, what: &str, oids: &[GitOid]) -> io::Result<()> {
        for oid in oids {
            writeln!(self.stdin, "{what} {}", oid.to_hex())?;
        }
        self.stdin.write_all(b"flush\n")?;
        self.stdin.flush()
    }

    /// The size of the object that the next answer is about, if it is there, of this kind and not large.
    fn size(&mut self, oid: &GitOid, wanted: ObjKind) -> io::Result<Option<usize>> {
        let header = read_bounded_batch_line(&mut self.stdout).map_err(|e| io::Error::other(e.message))?;
        match parse_batch_header(&header, oid, &oid.to_hex()) {
            Ok((kind, size)) => Ok(usize::try_from(size).ok().filter(|&size| kind == wanted && size <= MAX_OBJECT_BYTES)),
            Err(e) if e.kind == StoreErrorKind::Missing => Ok(None),
            Err(e) => Err(io::Error::other(e.message)),
        }
    }

    /// Reads those of the objects that are of one kind and not large. `on_object` gets the size, and has to
    /// read all of the content.
    fn each(&mut self, oids: &[GitOid], wanted: ObjKind, mut on_object: impl FnMut(GitOid, usize, &mut BufReader<ChildStdout>) -> io::Result<()>) {
        self.broken = true; // Also if `on_object` panics.
        let mut answers = || -> io::Result<()> {
            for batch in oids.chunks(REQUESTS) {
                self.ask("info", batch)?;
                let mut small = Vec::with_capacity(batch.len());
                for &oid in batch {
                    small.extend(self.size(&oid, wanted)?.map(|_| oid));
                }
                self.ask("contents", &small)?;
                for oid in small {
                    let size = self.size(&oid, wanted)?.ok_or_else(|| io::Error::other("two answers for one object"))?;
                    on_object(oid, size, &mut self.stdout)?;
                    let mut end = [0u8; 1];
                    self.stdout.read_exact(&mut end)?;
                    if end != *b"\n" {
                        return Err(io::Error::other("more content than was announced"));
                    }
                }
            }
            Ok(())
        };
        self.broken = answers().is_err();
    }

    fn read_each(&mut self, oids: &[GitOid], wanted: ObjKind, mut on_object: impl FnMut(GitOid, &[u8])) {
        let mut raw = Vec::new();
        self.each(oids, wanted, |oid, size, reader| {
            raw.resize(size, 0);
            reader.read_exact(&mut raw)?;
            on_object(oid, &raw);
            Ok(())
        });
    }

    fn hash_files(&mut self, oids: &[GitOid]) -> Vec<(GitOid, B3Digest)> {
        let mut digests = Vec::with_capacity(oids.len());
        self.each(oids, ObjKind::Blob, |oid, size, reader| {
            digests.push((oid, hash_content(size as u64, reader)?));
            Ok(())
        });
        digests
    }
}

/// Gives every process an equal part of the objects, each in a thread of its own, and collects what
/// comes back. A process that broke down gets nothing more to do.
fn share<T: Send>(workers: &mut Vec<Worker>, oids: &[GitOid], work: impl Fn(&mut Worker, &[GitOid]) -> T + Sync) -> Vec<T> {
    workers.retain(|worker| !worker.broken);
    let parts = workers.len().min(oids.len().div_ceil(MIN_SHARE));
    if parts == 0 {
        return Vec::new();
    }
    let work = &work;
    std::thread::scope(|threads| {
        let started: Vec<_> = workers
            .iter_mut()
            .zip(oids.chunks(oids.len().div_ceil(parts)))
            .filter_map(|(worker, part)| std::thread::Builder::new().spawn_scoped(threads, move || work(worker, part)).ok())
            .collect();
        started.into_iter().filter_map(|thread| thread.join().ok()).collect()
    })
}

/// Whether there are many commits between `tip` and the first one that is known, or where the
/// history was cut. Most runs verify a few new commits, and do no more here than read these.
/// The walk gets what was read.
fn starts_a_long_history(repo: &mut GitRepo, tip: &GitOid, cache: &mut DigestCache, allow_shallow: bool, fetched: &mut HashMap<GitOid, Vec<u8>>) -> bool {
    let mut oid = *tip;
    let mut room = MAX_OBJECT_BYTES;
    for _ in 0..LONG_HISTORY {
        if cache.is_settled(&oid) || (allow_shallow && repo.is_shallow_graft(&oid)) {
            return false;
        }
        let Ok((ObjKind::Commit, raw)) = repo.read_object(&oid) else { return false };
        let parent = parent_at(&raw, 0, repo.object_format);
        if let Some(left) = room.checked_sub(raw.len()) {
            room = left;
            fetched.insert(oid, raw);
        }
        let Ok(parent) = parent else { return false };
        oid = parent;
    }
    true
}

fn rev_list(repo: &GitRepo, tip: &GitOid) -> Option<Vec<GitOid>> {
    let out = repo.run_output(["rev-list", &tip.to_hex()]).ok()?;
    let lines = std::str::from_utf8(&out.stdout).ok()?.lines();
    out.status.success().then(|| lines.filter_map(|line| GitOid::from_hex(line, repo.object_format).ok()).collect())
}

struct Commit {
    tree: GitOid,
    parents: Vec<GitOid>,
    /// `None` when there was no room for it: the walk reads it again.
    raw: Option<Vec<u8>>,
}

fn read_commits(worker: &mut Worker, oids: &[GitOid], fmt: ObjectFormat, max_kept: usize) -> Vec<(GitOid, Commit)> {
    let (mut links, mut kept) = (0, 0);
    let mut commits = Vec::with_capacity(oids.len());
    worker.read_each(oids, ObjKind::Commit, |oid, raw| {
        let Ok((tree, parents)) = parse_commit(raw, fmt) else { return };
        links += size_of::<(GitOid, Commit)>() + parents.len() * size_of::<GitOid>();
        if links > max_kept {
            return;
        }
        let raw = (kept + raw.len() <= max_kept).then(|| raw.to_vec());
        kept += raw.as_ref().map_or(0, Vec::len);
        commits.push((oid, Commit { tree, parents, raw }));
    });
    commits
}

/// Object IDs, each once, in the order in which they were met. Git reads them fastest in that order.
#[derive(Default)]
struct Found {
    seen: HashSet<GitOid>,
    order: Vec<GitOid>,
}

impl Found {
    fn add(&mut self, oid: GitOid) {
        if self.seen.insert(oid) {
            self.order.push(oid);
        }
    }
}

/// The directories and the files in some directories.
fn list(worker: &mut Worker, oids: &[GitOid], fmt: ObjectFormat) -> (Vec<GitOid>, Vec<GitOid>) {
    let (mut dirs, mut files) = (Found::default(), Found::default());
    worker.read_each(oids, ObjKind::Tree, |_, raw| {
        let mut at = 0;
        while let Ok(Some(entry)) = tree_entry_at(raw, at, fmt) {
            if entry.is_dir() {
                dirs.add(entry.oid);
            } else if !entry.is_submodule() {
                files.add(entry.oid);
            }
            at = entry.end;
        }
    });
    (dirs.order, files.order)
}

/// Hashes a directory if everything in it is known. Otherwise it returns the directories in it that are not.
fn hash_dir(fmt: ObjectFormat, raw: &[u8], cache: &DigestCache) -> Option<Result<Tree, BTreeSet<GitOid>>> {
    check_git_tree(raw, fmt).ok()?;
    let mut encoded = Vec::with_capacity(2 * raw.len());
    let mut to_come = BTreeSet::new();
    let (mut at, mut height, mut submodules) = (0, 1, false);
    while let Some(entry) = tree_entry_at(raw, at, fmt).ok()? {
        at = entry.end;
        let target = if entry.is_submodule() {
            submodules = true;
            Target::Submodule(entry.oid)
        } else if !entry.is_dir() {
            Target::File(cache.hashed_file(&entry.oid)?)
        } else if let Some(child) = cache.hashed_tree(&entry.oid) {
            height = height.max(child.height + 1);
            submodules |= child.submodules;
            Target::Directory(child.digest)
        } else {
            to_come.insert(entry.oid);
            continue;
        };
        encode_tree_entry(&mut encoded, entry.mode, entry.name, &target);
    }
    if !to_come.is_empty() {
        return Some(Err(to_come));
    }
    (height <= MAX_TREE_DEPTH).then(|| Ok(Tree { digest: hash_directory(&encoded), height, submodules }))
}

/// Hashes the files and directories of all commits that the walk from `tip` will come to, if these
/// are many, into `cache`. Returns the commits themselves, as far as there was room for them.
pub(super) fn prefetch_cold_history(repo: &mut GitRepo, tip: &GitOid, cache: &mut DigestCache, allow_shallow: bool) -> HashMap<GitOid, Vec<u8>> {
    let mut fetched = HashMap::new();
    // The workers do not know which objects nobody may read.
    let is_safe = repo.unequal().is_ok_and(|unequal| unequal.is_empty());
    if !is_safe || crate::hooks::env_flag("GIT_BOLT_SINGLE_THREAD") || !starts_a_long_history(repo, tip, cache, allow_shallow, &mut fetched) {
        return fetched;
    }
    let Some(mut oids) = rev_list(repo, tip) else { return fetched };
    oids.retain(|oid| !fetched.contains_key(oid) && !cache.is_settled(oid));
    let total = oids.len() + fetched.len();
    let cores = if cfg!(test) { 4 } else { std::thread::available_parallelism().map_or(4, usize::from) };
    let count = total.div_ceil(MIN_SHARE).min(cores).min(MAX_WORKERS);
    let mut workers: Vec<Worker> = if count < 2 { Vec::new() } else { (0..count).map_while(|_| Worker::start(repo, DELTA_BASES_MIB / count)).collect() };
    if workers.len() < 2 {
        return fetched;
    }
    if total >= PROGRESS_FROM {
        say(&format!("verifying {total} uncached commits across {} workers...", workers.len()));
    }
    let fmt = repo.object_format;

    let max_kept = MAX_KEPT_BYTES / workers.len();
    let read = share(&mut workers, &oids, |worker, oids| read_commits(worker, oids, fmt, max_kept));
    let mut commits: HashMap<GitOid, Commit> = read.into_iter().flatten().collect();
    drop(oids);
    commits.extend(fetched.drain().filter_map(|(oid, raw)| {
        let (tree, parents) = parse_commit(&raw, fmt).ok()?;
        Some((oid, Commit { tree, parents, raw: Some(raw) }))
    }));

    // `git rev-list` also names commits that the walk does not come to, behind a commit that is
    // known or where the history was cut.
    let mut dirs = HashSet::new();
    let mut level = Vec::new();
    let mut to_visit = VecDeque::from([*tip]);
    while let Some(oid) = to_visit.pop_front() {
        let Some(commit) = commits.remove(&oid) else { continue };
        if dirs.insert(commit.tree) && cache.tree(&commit.tree).is_none() {
            level.push(commit.tree);
        }
        if !(allow_shallow && repo.is_shallow_graft(&oid)) {
            to_visit.extend(commit.parents);
        }
        if let Some(raw) = commit.raw {
            fetched.insert(oid, raw);
        }
    }
    drop(commits);

    // From the root directories down.
    let mut files = Found::default();
    let mut levels = Vec::new();
    while !level.is_empty() && levels.len() < MAX_TREE_DEPTH {
        let parts = share(&mut workers, &level, |worker, oids| list(worker, oids, fmt));
        levels.push(std::mem::take(&mut level));
        for (subdirs, blobs) in parts {
            for oid in subdirs {
                if dirs.insert(oid) && cache.tree(&oid).is_none() {
                    level.push(oid);
                }
            }
            for oid in blobs {
                if files.seen.insert(oid) && cache.file(&oid).is_none() {
                    files.order.push(oid);
                }
            }
        }
    }
    drop(dirs);
    let files = files.order;

    for (oid, digest) in share(&mut workers, &files, |worker, oids| worker.hash_files(oids)).into_iter().flatten() {
        cache.add_file(oid, digest);
    }
    // Now the large ones, one at a time. If one is missing, the walk will say so.
    for oid in &files {
        if cache.hashed_file(oid).is_none() && file_digest(repo, oid, cache).is_err() {
            break;
        }
    }
    drop(files);

    // From the deepest directories up. One that also stands higher up is met before the ones in it,
    // so it waits for all of these. That way none is read here more than twice.
    let mut waiting: HashMap<GitOid, Vec<GitOid>> = HashMap::new();
    let mut to_come: HashMap<GitOid, usize> = HashMap::new();
    let mut ready: Vec<GitOid> = Vec::new();
    while !levels.is_empty() || !ready.is_empty() {
        let mut wave = levels.pop().unwrap_or_default();
        wave.append(&mut ready);
        let known: &DigestCache = cache;
        let results = share(&mut workers, &wave, |worker, oids| {
            let mut results = Vec::with_capacity(oids.len());
            worker.read_each(oids, ObjKind::Tree, |oid, raw| results.extend(hash_dir(fmt, raw, known).map(|result| (oid, result))));
            results
        });
        let (mut done, mut blocked) = (Vec::new(), Vec::new());
        for (oid, result) in results.into_iter().flatten() {
            match result {
                Ok(tree) => {
                    cache.record_input(&oid);
                    cache.add_tree(oid, tree);
                    done.push(oid);
                }
                Err(children) => blocked.push((oid, children)),
            }
        }
        for (oid, mut children) in blocked {
            children.retain(|child| cache.hashed_tree(child).is_none());
            if children.is_empty() {
                ready.push(oid);
                continue;
            }
            to_come.insert(oid, children.len());
            for child in children {
                waiting.entry(child).or_default().push(oid);
            }
        }
        for oid in done {
            for parent in waiting.remove(&oid).unwrap_or_default() {
                let left = to_come.get_mut(&parent).expect("a directory that waits is counted");
                *left -= 1;
                if *left == 0 {
                    ready.push(parent);
                }
            }
        }
    }
    fetched
}

#[cfg(test)]
mod tests {
    use super::super::hash::tree_digest;
    use super::*;
    use crate::canonical::hash_file;
    use crate::git::TestRepo;

    /// Whatever a worker computes is what the walk would. What is wrong is left to that.
    #[test]
    fn the_workers_find_the_same_as_the_walk_or_nothing() {
        let mut test = TestRepo::new();
        let files = ["one", "two", "three"].map(|text| test.write(ObjKind::Blob, text.as_bytes()));
        let gone = GitOid::Sha1([9; 20]);
        // `leaf` stands at the top of one commit, and two directories down in another one. So the directory around
        // it is met before it, and has to wait.
        let leaf = test.tree(&[("100644", "a", files[0]), ("120000", "b", files[1])]);
        let middle = test.tree(&[("40000", "leaf", leaf), ("100755", "x", files[2])]);
        let top = test.tree(&[("40000", "middle", middle)]);
        let submodule = test.tree(&[("40000", "leaf", leaf), ("160000", "sub", gone)]);
        let above = test.tree(&[("40000", "submodule", submodule)]);
        let mut deep = vec![leaf];
        for n in 0..MAX_TREE_DEPTH {
            deep.push(test.tree(&[("40000", "d", deep[n])]));
        }
        let right = [leaf, middle, top, submodule, above, test.tree(&[]), deep[MAX_TREE_DEPTH - 1]];
        let wrong = [
            test.tree(&[("100644", "b", files[0]), ("100644", "a", files[1])]),
            test.tree(&[("100644", "a", files[0]), ("100644", "a", files[1])]),
            test.tree(&[("100644", "a", leaf)]),
            test.tree(&[("40000", "a", files[0])]),
            // An empty file has the same bytes as an empty directory.
            test.tree(&[("40000", "a", test.write(ObjKind::Blob, b""))]),
            test.tree(&[("100644", "a", gone)]),
            test.tree(&[("40000", "a", gone)]),
            deep[MAX_TREE_DEPTH],
        ];
        let mut commits: Vec<GitOid> = Vec::new();
        for (n, tree) in right.iter().chain(&wrong).chain(&right).enumerate() {
            let parents = if n % 5 == 4 { vec![commits[n - 1], commits[n - 3]] } else { commits.last().copied().into_iter().collect() };
            commits.push(test.commit(*tree, &parents, &n.to_string()));
        }
        let mut cache = DigestCache::default();
        let fetched = prefetch_cold_history(&mut test.repo, commits.last().unwrap(), &mut cache, false);
        assert_eq!(fetched.len(), commits.len());
        for (trees, is_right) in [(&right[..], true), (&wrong, false)] {
            for tree in trees {
                let walked = tree_digest(&mut test.repo, tree, &mut DigestCache::default()).ok();
                assert_eq!((walked.is_some(), cache.hashed_tree(tree)), (is_right, walked), "{}", tree.to_hex());
            }
        }
        for (oid, text) in files.iter().zip(["one", "two", "three"]) {
            assert_eq!(cache.hashed_file(oid), Some(hash_file(text.as_bytes())));
        }
        assert_eq!([leaf, gone].map(|oid| cache.hashed_file(&oid)), [None, None]);
    }
}
