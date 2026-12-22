//! Copies of the objects that are not what was recorded or stated, in `<git-common-dir>/bolt-evidence/`,
//! or beside a clone that is refused, so that they are not lost when Git cleans up. And the proof that
//! two objects are a hash collision.
//!
//! A copy is named after the object's Git ID and kind and the BLAKE3 digest of the file. Git hashes it
//! before it is kept: `git cat-file` hands out a loose object without doing that, so the ID that an
//! object is stored under proves nothing.
//!
//! Only this module can construct a [`ProofWitness`], which exit code 4 needs, and it does so only for
//! two different files that Git has just hashed to one ID.

use crate::copies::each_copy;
use crate::digest::B3Digest;
use crate::error::{BoltError, FailureKind};
use crate::fsutil::{TempDir, Unfinished, create_dir_like, open_regular_file, share_like, sync_dir};
use crate::git::{
    GitOid, GitRepo, ObjKind, ObjectFormat, StoreErrorKind, keep_beginning, parse_batch_header, parse_commit, read_bounded_batch_line, resolve_real_git,
    scrubbed_git_cmd,
};
use crate::hex::{decode_lower_hex, to_hex};
use crate::text::{count, sanitize_for_tty, shell_quote, show_path, stderr_line};
use blake3_servil_core::{Mode, convenience::Hasher, initialize};
use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// GitHub takes files of up to 100 MB. Without a limit, a small pack could fill the disk.
const MAX_OBJECT_BYTES: u64 = 128 << 20;

/// Shows that this module proved a hash collision. Nobody else can make one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofWitness(());

/// The copy of an object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedObject {
    pub path: PathBuf,
    pub oid: GitOid,
    pub kind: ObjKind,
    /// What `b3sum` prints for the file.
    pub file_digest: B3Digest,
}

impl SavedObject {
    fn new(dir: &Path, oid: GitOid, kind: ObjKind, file_digest: B3Digest) -> Self {
        let path = dir.join(format!("{}-{}-{}-{}", oid.format().as_str(), oid.to_hex(), kind.as_str(), to_hex(&file_digest)));
        Self { path, oid, kind, file_digest }
    }

    fn from_path(path: PathBuf) -> Option<Self> {
        let parts: Vec<&str> = path.file_name()?.to_str()?.split('-').collect();
        let [format, oid, kind, digest] = parts[..] else { return None };
        let oid = GitOid::from_hex(oid, ObjectFormat::from_name(format)?).ok()?;
        let (kind, file_digest) = (ObjKind::from_bytes(kind.as_bytes()).ok()?, decode_lower_hex::<32>(digest).ok()?);
        Some(Self { path, oid, kind, file_digest })
    }
}

/// What Git says about the bytes of an object.
enum Hashed {
    Id {
        oid: GitOid,
        len: u64,
        file_digest: B3Digest,
    },
    /// Git's own collision detector refuses them, so Git would not take them in either.
    Refused,
}

/// Has Git hash a file. A trait only because no collision is known that Git would hash in the tests.
trait HashByGit {
    fn hash(&self, format: ObjectFormat, kind: ObjKind, path: &Path) -> Result<Hashed, String>;
    fn version(&self) -> String;
}

/// Runs `git hash-object` in an empty repository of its own, where no configuration can interfere.
struct Git {
    program: PathBuf,
    sha1: OnceCell<TempDir>,
    sha256: OnceCell<TempDir>,
}

impl Git {
    fn new(program: PathBuf) -> Self {
        Self { program, sha1: OnceCell::new(), sha256: OnceCell::new() }
    }

    fn command(&self, git_dir: Option<&Path>) -> std::process::Command {
        let mut cmd = scrubbed_git_cmd(&self.program, git_dir);
        cmd.env("LC_ALL", "C").env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" }).env("GIT_CONFIG_NOSYSTEM", "1");
        // Git hands `-c` on to its hooks. One of these is the hook of `git bolt fetch` itself.
        for var in ["GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"] {
            cmd.env_remove(var);
        }
        cmd
    }

    fn empty_repo(&self, format: ObjectFormat) -> Result<&Path, String> {
        let slot = if format == ObjectFormat::Sha1 { &self.sha1 } else { &self.sha256 };
        if let Some(dir) = slot.get() {
            return Ok(dir.path());
        }
        let dir = TempDir::create("evidence")?;
        let mut init = self.command(None);
        init.current_dir(dir.path()).args(["init", "--bare", "--quiet", "--template="]).arg(format!("--object-format={}", format.as_str()));
        let out = init.output().map_err(|e| format!("run git init: {e}"))?;
        if !out.status.success() {
            return Err(format!("git init failed: {}", stderr_line(&out.stderr)));
        }
        Ok(slot.get_or_init(|| dir).path())
    }
}

fn is_detector_refusal(stderr: &str) -> bool {
    stderr.lines().map(str::to_ascii_lowercase).any(|line| {
        let what = line.trim().split_once(": ").filter(|(level, _)| matches!(*level, "fatal" | "error")).map_or("", |(_, what)| what);
        what.starts_with("sha1 collision found with ") || what.replacen("sha-1", "sha1", 1).starts_with("sha1 appears to be part of a collision attack")
    })
}

impl HashByGit for Git {
    fn hash(&self, format: ObjectFormat, kind: ObjKind, path: &Path) -> Result<Hashed, String> {
        let mut file = open_regular_file(path, "evidence")?.ok_or_else(|| format!("{} is gone", path.display()))?;
        let mut child = self
            .command(Some(self.empty_repo(format)?))
            .args(["hash-object", "--stdin", "--no-filters", "--literally", "-t", kind.as_str()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("run git hash-object: {e}"))?;
        initialize();
        let mut hasher = Hasher::new(Mode::Plain, None);
        let (mut len, mut buf) = (0u64, vec![0; 64 << 10]);
        let mut stdin = child.stdin.take().ok_or("git hash-object has no stdin")?;
        // If Git stops reading, its exit code and message say why.
        let read = loop {
            match file.read(&mut buf) {
                Ok(0) => break Ok(()),
                Ok(n) => {
                    len += n as u64;
                    hasher.update(&buf[..n]);
                    if stdin.write_all(&buf[..n]).is_err() {
                        break Ok(());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => break Err(format!("read {}: {e}", path.display())),
            }
        };
        drop(stdin);
        let out = child.wait_with_output().map_err(|e| format!("wait for git hash-object: {e}"))?;
        read?;
        if out.status.success() {
            let oid = GitOid::from_hex(String::from_utf8_lossy(&out.stdout).trim(), format)?;
            return Ok(Hashed::Id { oid, len, file_digest: *hasher.finalize().as_bytes() });
        }
        if is_detector_refusal(&String::from_utf8_lossy(&out.stderr)) {
            return Ok(Hashed::Refused);
        }
        Err(format!("git hash-object failed: {}", stderr_line(&out.stderr)))
    }

    fn version(&self) -> String {
        let out = self.command(None).arg("--version").output();
        out.map_or_else(|_| "unknown version".to_owned(), |out| stderr_line(&out.stdout))
    }
}

/// Two different objects that Git has just hashed to one ID.
struct CollisionProof {
    objects: [(SavedObject, u64); 2],
    git: String,
}

impl CollisionProof {
    fn into_error(self) -> BoltError {
        let [(one, _), (other, _)] = &self.objects;
        let format = one.oid.format();
        let quoted = |object: &SavedObject| shell_quote(&object.path.to_string_lossy());
        let (tool, on_mac) = if format == ObjectFormat::Sha1 { ("sha1sum", "shasum -a 1") } else { ("sha256sum", "shasum -a 256") };
        let mut lines = vec![format!("git id: {} ({})", one.oid.to_hex(), format.as_str())];
        for (n, (object, len)) in self.objects.iter().enumerate() {
            lines.push(format!("object {}: a {} of {len} bytes, {}", n + 1, object.kind.as_str(), sanitize_for_tty(&object.path.to_string_lossy())));
        }
        lines.push(format!("git: {}", self.git));
        lines.push(format!("Check it without Git (on macOS with `{on_mac}`):"));
        for (object, len) in &self.objects {
            lines.push(format!("  (printf '{} {len}\\0'; cat -- {}) | {tool}", object.kind.as_str(), quoted(object)));
        }
        lines.push(format!("  cmp -- {} {}", quoted(one), quoted(other)));
        lines.push(if one.kind == other.kind {
            "If the first two print one ID and `cmp` finds a difference, you hold proof.".to_owned()
        } else {
            format!("If the first two print one ID, you hold proof: one object is a {}, the other a {}.", one.kind.as_str(), other.kind.as_str())
        });
        BoltError::of(FailureKind::CollisionProof(ProofWitness(())), lines.join("\n"))
    }
}

/// Has Git hash the copies that are kept under one ID. Two of them that are what their names say are
/// different objects, and so a proof.
fn compare(git: &dyn HashByGit, copies: &[SavedObject]) -> Vec<BoltError> {
    let mut found = Vec::new();
    let mut intact = Vec::new();
    if copies.len() < 2 {
        return found;
    }
    for copy in copies {
        match git.hash(copy.oid.format(), copy.kind, &copy.path) {
            Ok(Hashed::Id { oid, len, file_digest }) if (oid, file_digest) == (copy.oid, copy.file_digest) => intact.push((copy.clone(), len)),
            Ok(Hashed::Id { .. }) => found.push(BoltError::own_files(format!("{} was changed since it was put there", copy.path.display()))),
            Ok(Hashed::Refused) => {}
            Err(e) => found.push(BoltError::policy(format!("cannot compare the copies of {}: {e}", copy.oid.to_hex()))),
        }
    }
    intact.truncate(2);
    if let Ok(objects) = <[_; 2]>::try_from(intact) {
        found.push(CollisionProof { objects, git: git.version() }.into_error());
    }
    found
}

/// The directory at the top of a commit that can be read.
fn root_tree(repo: &mut GitRepo, oid: &GitOid) -> Option<GitOid> {
    let (ObjKind::Commit, raw) = repo.read_object(oid).ok()? else { return None };
    parse_commit(&raw, repo.object_format).ok().map(|(tree, _)| tree)
}

/// What `git bolt evidence find` compared: how many objects Git has in each repository, and how many of them it has
/// in an earlier one too.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FindReport(Vec<(PathBuf, usize, usize)>);

/// The evidence that is kept in a repository.
#[derive(Clone, Debug)]
pub struct Evidence {
    dir: PathBuf,
    /// A directory of Git's. The files here get the same permissions.
    like: PathBuf,
}

impl Evidence {
    pub fn of(repo: &GitRepo) -> Self {
        Self::at(&repo.common_dir)
    }

    fn at(common_dir: &Path) -> Self {
        Self { dir: common_dir.join("bolt-evidence"), like: common_dir.join("objects") }
    }

    /// `new.bolt-evidence` for the clone `new`.
    fn beside(clone: &GitRepo) -> Self {
        let dir = &clone.common_dir;
        let top = if dir.ends_with(".git") { dir.parent().unwrap_or(dir) } else { dir };
        let mut name = top.file_name().unwrap_or_default().to_owned();
        name.push(".bolt-evidence");
        Self { dir: top.with_file_name(name), like: dir.join("objects") }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// All copies, those of one ID together.
    pub fn list(&self) -> Result<Vec<SavedObject>, BoltError> {
        let failed = |e: io::Error| BoltError::own_files(format!("read directory {}: {e}", self.dir.display()));
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(failed(e)),
        };
        let mut copies = Vec::new();
        for entry in entries {
            copies.extend(SavedObject::from_path(entry.map_err(failed)?.path()));
        }
        copies.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(copies)
    }

    /// Keeps a copy of an object. One with the same name is replaced: it had the same bytes.
    fn save(&self, repo: &mut GitRepo, git: &dyn HashByGit, read_as: GitOid, oid: GitOid) -> Result<SavedObject, String> {
        create_dir_like(&self.dir, &self.like)?;
        let (new, mut file) = Unfinished::create(&self.dir, "copy")?;
        let path = new.path.clone();
        let kind = repo.stream_object_for_evidence(
            &read_as,
            |e| e.message,
            |kind, size, reader| {
                if size > MAX_OBJECT_BYTES {
                    return Err(format!("it has {size} bytes, and at most {} MiB are kept", MAX_OBJECT_BYTES >> 20));
                }
                let copied = io::copy(reader, &mut file).map_err(|e| format!("copy it to {}: {e}", path.display()))?;
                if copied == size { Ok(kind) } else { Err("git cat-file ended too early".to_owned()) }
            },
        )?;
        file.sync_all().map_err(|e| format!("write {}: {e}", path.display()))?;
        drop(file);
        let saved = match git.hash(oid.format(), kind, &path)? {
            Hashed::Id { oid: id, file_digest, .. } if id == oid => SavedObject::new(&self.dir, oid, kind, file_digest),
            Hashed::Id { oid: id, .. } => return Err(format!("the bytes stored under that ID have the ID {}; `git fsck` shows what is damaged", id.to_hex())),
            Hashed::Refused => return Err("Git's own collision detector refuses these bytes".to_owned()),
        };
        share_like(&path, &self.like);
        new.finish(&saved.path).and_then(|()| sync_dir(&self.dir)).map_err(|e| format!("write {}: {e}", saved.path.display()))?;
        Ok(saved)
    }

    /// Keeps copies of the objects of which `err` says that they are not what was recorded or stated,
    /// and adds to it where they are. If there is a different copy with the same ID, the error becomes
    /// the proof of that. Without such objects it stays as it is, and so does one that was here before.
    pub fn keep_objects_of(&self, repo: &mut GitRepo, err: BoltError) -> BoltError {
        if err.objects().is_empty() {
            return err;
        }
        let mut oids: Vec<GitOid> = err.objects().to_vec();
        if err.kind() == FailureKind::StatedDigest {
            oids.extend(err.objects().iter().filter_map(|oid| root_tree(repo, oid)));
        }
        let mut unique = BTreeSet::new();
        oids.retain(|oid| unique.insert(*oid));
        let git = Git::new(repo.real_git.clone());
        let mut found = Vec::new();
        let (mut kept, mut notes) = (Vec::new(), Vec::new());
        for oid in &oids {
            for saved in each_copy(repo, oid, |repo, read_as| self.save(repo, &git, read_as, *oid)) {
                match saved {
                    Ok(saved) => kept.push(format!("{} {}", saved.kind.as_str(), oid.to_hex())),
                    Err(why) => notes.push(format!("kept no copy of {}: {why}", oid.to_hex())),
                }
            }
        }
        if !kept.is_empty() {
            let clone = if Self::beside(repo).dir == self.dir { "Git deletes a clone that is refused. " } else { "" };
            notes.push(format!("{clone}Copies are in {}: {}", show_path(&self.dir), kept.join(", ")));
        }
        match self.list() {
            Ok(copies) => found.extend(copies.chunk_by(|a, b| a.oid == b.oid).filter(|same| oids.contains(&same[0].oid)).flat_map(|same| compare(&git, same))),
            Err(e) => found.push(e),
        }
        found.push(err);
        let Err(all) = BoltError::all(found) else { unreachable!("this one is among them") };
        all.with_note(notes.join("\n")).settled()
    }

    /// Compares repositories, object by object, whatever leads to each, and whatever is stated about it: Git may have
    /// handed out another object under an ID here than there. Of what is different, copies are kept, and Git hashes all
    /// copies that have the same ID.
    pub fn find(&self, repos: &[PathBuf]) -> Result<FindReport, BoltError> {
        const MAX_DIFFERENT: usize = 8;
        let copies = self.list()?;
        let (mut found, mut open) = (Vec::new(), Vec::<(&PathBuf, GitRepo)>::new());
        for path in repos {
            match GitRepo::open(Some(path)) {
                Ok(repo) if open.iter().any(|(_, other)| other.common_dir == repo.common_dir) => {
                    found.push(BoltError::policy(format!("{} is the same repository, so there is nothing to compare", path.display())));
                }
                Ok(repo) => open.push((path, repo)),
                Err(e) => found.push(BoltError::policy(format!("{}: {e}", path.display()))),
            }
        }
        let single_repo_unequal = open.len() == 1 && copies.is_empty() && open[0].1.unequal().as_ref().is_ok_and(|u| !u.is_empty());
        if open.len() < 2 && copies.is_empty() && !single_repo_unequal {
            found.push(BoltError::policy("there is nothing to compare: name the directory of another clone"));
            return BoltError::all(found).map(|()| FindReport::default());
        }
        let (mut report, mut different) = (FindReport::default(), BTreeSet::new());
        // What each object was where it was seen first.
        let mut first: HashMap<GitOid, (ObjKind, B3Digest)> = HashMap::new();
        for (path, repo) in &open {
            let (mut all, mut shared) = (0, 0);
            let read = every_object(repo, |oid, kind, digest| {
                all += 1;
                match first.get(&oid) {
                    None => drop(first.insert(oid, (kind, digest))),
                    Some(other) => {
                        shared += 1;
                        if *other != (kind, digest) && different.len() < MAX_DIFFERENT {
                            different.insert(oid);
                        }
                    }
                }
            });
            found.extend(read.err().map(|why| BoltError::policy(format!("{}: not all of it was compared: {why}", path.display()))));
            report.0.push(((*path).clone(), all, shared));
            // Git says nothing about the others with the same ID.
            match repo.unequal() {
                Ok(unequal) => {
                    found.extend(unequal.iter().map(|(oid, copies)| BoltError::from(copies.error(oid)).prefix(path.display())));
                    different.extend(unequal.iter().filter(|(_, c)| c.is_different()).map(|(oid, _)| *oid).take(MAX_DIFFERENT));
                }
                Err(why) => found.push(BoltError::policy(format!("{}: {why}", path.display()))),
            }
        }

        let git = Git::new(resolve_real_git().map_err(BoltError::policy)?);
        let oids: BTreeSet<GitOid> = copies.iter().map(|copy| copy.oid).chain(different).collect();
        for (path, repo) in &mut open {
            for oid in oids.iter().filter(|oid| oid.format() == repo.object_format).copied().collect::<Vec<_>>() {
                let is_unequal = repo.unequal().is_ok_and(|u| u.contains_key(&oid));
                if !is_unequal && repo.object_info_for_evidence(&oid).is_err_and(|e| e.kind == StoreErrorKind::Missing) {
                    continue;
                }
                for saved in each_copy(repo, &oid, |repo, read_as| self.save(repo, &git, read_as, oid)) {
                    found.extend(saved.err().map(|why| BoltError::policy(format!("{}: kept no copy of {}: {why}", path.display(), oid.to_hex()))));
                }
            }
        }
        found.extend(self.list()?.chunk_by(|a, b| a.oid == b.oid).flat_map(|same| compare(&git, same)));
        BoltError::all(found).map(|()| report)
    }
}

/// Calls `each` with every object that Git has in a repository, and the BLAKE3 digest of its bytes.
fn every_object(repo: &GitRepo, mut each: impl FnMut(GitOid, ObjKind, B3Digest)) -> Result<(), String> {
    let mut cmd = repo.cmd();
    cmd.args(["cat-file", "--batch-all-objects", "--unordered", "--buffer", "--batch"]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("run git cat-file: {e}"))?;
    let (stdout, stderr) = child.stdout.take().zip(child.stderr.take()).ok_or("git cat-file has no output")?;
    let said = keep_beginning(stderr);
    let read = hash_all(BufReader::with_capacity(1 << 20, stdout), repo.object_format, &mut each);
    if read.is_err() {
        let _ = child.kill();
    }
    let (status, said) = (child.wait().map_err(|e| format!("wait for git cat-file: {e}"))?, said.join().unwrap_or_default());
    // If Git ended too early, it has said why.
    if read.is_ok() && status.success() {
        Ok(())
    } else {
        Err(Some(stderr_line(&said)).filter(|said| !said.is_empty()).or(read.err()).unwrap_or_else(|| status.to_string()))
    }
}

fn hash_all(mut from: impl BufRead, format: ObjectFormat, each: &mut impl FnMut(GitOid, ObjKind, B3Digest)) -> Result<(), String> {
    initialize();
    let mut buf = vec![0; 64 << 10];
    while !from.fill_buf().map_err(|e| format!("read what git cat-file prints: {e}"))?.is_empty() {
        let line = read_bounded_batch_line(&mut from)?;
        let oid = line
            .split_once(' ')
            .ok_or("a line of git cat-file is malformed")
            .and_then(|(oid, _)| GitOid::from_hex(oid, format).map_err(|_| "a line of git cat-file has no ID"))?;
        let (kind, size) = parse_batch_header(&line, &oid, &oid.to_hex())?;
        let (mut hasher, mut left) = (Hasher::new(Mode::Plain, None), size);
        while left > 0 {
            let part = &mut buf[..usize::try_from(left).unwrap_or(usize::MAX).min(64 << 10)];
            from.read_exact(part).map_err(|e| format!("{}: {e}", oid.to_hex()))?;
            hasher.update(part);
            left -= part.len() as u64;
        }
        let mut end = [0];
        from.read_exact(&mut end).map_err(|e| format!("{}: {e}", oid.to_hex()))?;
        if end != *b"\n" {
            return Err(format!("{} does not end where git cat-file says", oid.to_hex()));
        }
        each(oid, kind, *hasher.finalize().as_bytes());
    }
    Ok(())
}

/// Keeps copies of the objects that an error is about in the repository itself.
pub fn keep_objects_of(repo: &mut GitRepo, err: BoltError) -> BoltError {
    Evidence::of(repo).keep_objects_of(repo, err)
}

/// The same for a repository that `git clone` is making: Git deletes it when the hook refuses it, so the
/// copies are kept beside it.
pub(crate) fn keep_objects_of_clone(repo: &mut GitRepo, err: BoltError) -> BoltError {
    Evidence::beside(repo).keep_objects_of(repo, err)
}

/// For a command that is not to write anything.
pub fn keep_nothing(err: BoltError) -> BoltError {
    if err.objects().is_empty() {
        return err;
    }
    err.with_note("No copy was kept, because of --read-only.").settled()
}

impl std::fmt::Display for FindReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (n, (path, all, shared)) in self.0.iter().enumerate() {
            let compared = if n == 0 { String::new() } else { format!(", compared: {shared}") };
            writeln!(f, "  {}: {}{compared}", sanitize_for_tty(&path.display().to_string()), count(*all, "object"))?;
        }
        write!(f, "Every object that is in more than one of them is the same there. There is no hash collision.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b3sum(bytes: &[u8]) -> B3Digest {
        initialize();
        *Hasher::new(Mode::Plain, None).update(bytes).finalize().as_bytes()
    }

    /// Finds the ID that a file is named after for any bytes, as if the hash function were broken.
    struct Broken;

    impl HashByGit for Broken {
        fn hash(&self, _: ObjectFormat, _: ObjKind, path: &Path) -> Result<Hashed, String> {
            let bytes = fs::read(path).unwrap();
            if bytes == b"refused" {
                return Ok(Hashed::Refused);
            }
            let oid = SavedObject::from_path(path.to_owned()).unwrap().oid;
            Ok(Hashed::Id { oid, len: bytes.len() as u64, file_digest: b3sum(&bytes) })
        }

        fn version(&self) -> String {
            "git version 2.56.0".to_owned()
        }
    }

    fn put(evidence: &Evidence, oid: GitOid, kind: ObjKind, bytes: &[u8]) -> SavedObject {
        let copy = SavedObject::new(&evidence.dir, oid, kind, b3sum(bytes));
        fs::create_dir_all(&evidence.dir).unwrap();
        fs::write(&copy.path, bytes).unwrap();
        copy
    }

    #[test]
    fn two_different_objects_with_one_id_are_a_proof_and_nothing_else_is() {
        let tmp = TempDir::create("evidence-proof").unwrap();
        let evidence = Evidence::at(tmp.path());
        let all = || compare(&Broken, &evidence.list().unwrap());
        let (sha1, sha256) = (GitOid::Sha1([0x42; 20]), GitOid::Sha256([0x99; 32]));
        assert!(all().is_empty() && !evidence.dir.exists());
        let one = put(&evidence, sha1, ObjKind::Blob, b"alpha");
        put(&evidence, sha1, ObjKind::Blob, b"refused");
        assert_eq!(evidence.list().unwrap().len(), 2);
        assert!(all().is_empty(), "one object, and one that Git does not take in");

        let other = put(&evidence, sha1, ObjKind::Blob, b"bravo!");
        let found = all();
        let [proof] = &found[..] else { panic!("{found:?}") };
        assert_eq!((proof.exit_code(), proof.is_proof(), proof.is_disagreement()), (4, true, false));
        let report = proof.report();
        assert!(report.starts_with(&format!("PROOF OF A HASH COLLISION\ngit id: {} (sha1)\n", sha1.to_hex())), "{report}");
        for wanted in [
            format!("(printf 'blob 5\\0'; cat -- '{}') | sha1sum\n", one.path.display()),
            format!("(printf 'blob 6\\0'; cat -- '{}') | sha1sum\n", other.path.display()),
            "git: git version 2.56.0\n".to_owned(),
            "`cmp` finds a difference, you hold proof".to_owned(),
        ] {
            assert!(report.contains(&wanted), "{wanted} is not in\n{report}");
        }

        // A copy that is not any more what was kept proves nothing.
        fs::write(&other.path, b"changed").unwrap();
        let found = all();
        assert!(found.len() == 1 && found[0].exit_code() == 3 && found[0].message().contains("was changed since"), "{found:?}");

        // The same bytes as two kinds of object are two objects as well.
        let same = [put(&evidence, sha256, ObjKind::Blob, b"same"), put(&evidence, sha256, ObjKind::Tree, b"same")];
        let found = compare(&Broken, &same);
        assert!(found[0].is_proof() && found[0].message().contains("one object is a blob, the other a tree"), "{found:?}");
        assert!(found[0].message().contains("| sha256sum"), "{found:?}");
    }

    #[test]
    fn git_hashes_the_copies_and_is_not_asked_what_their_names_say() {
        let tmp = TempDir::create("evidence-git").unwrap();
        let evidence = Evidence::at(tmp.path());
        let git = Git::new(resolve_real_git().unwrap());
        assert!(git.version().starts_with("git version "));
        for (format, id) in [
            (ObjectFormat::Sha1, "b6fc4c620b67d95f953a5c1c1230aaab5db5a1b0"),
            (ObjectFormat::Sha256, "8aec4e4876f854f688d0ebfc8f37598f38e5fd6903cccc850ca36591175aeb60"),
        ] {
            let oid = GitOid::from_hex(id, format).unwrap();
            let right = put(&evidence, oid, ObjKind::Blob, b"hello");
            let wrong = put(&evidence, oid, ObjKind::Blob, b"world");
            let found = compare(&git, &[right, wrong.clone()]);
            assert_eq!(found, [BoltError::own_files(format!("{} was changed since it was put there", wrong.path.display()))]);
        }
    }

    #[test]
    fn only_messages_of_gits_detector_count_as_its_refusal() {
        for line in [
            "fatal: SHA1 COLLISION FOUND WITH b6fc4c620b67d95f953a5c1c1230aaab5db5a1b0 !",
            "error: SHA-1 appears to be part of a collision attack: abcdef",
            "fatal: SHA1 appears to be part of a collision attack",
        ] {
            assert!(is_detector_refusal(&format!("warning: something\n{line}\n")), "{line}");
        }
        for line in [
            "fatal: unable to read input",
            "fatal: unable to read '/tmp/collision attack/.git/config'",
            "SHA1 COLLISION FOUND WITH",
            "fatal: detected dubious ownership in repository at '/tmp/appears to be part of a collision attack'",
            "fatal: unable to read '/tmp/sha1 collision found with /config': Permission denied",
        ] {
            assert!(!is_detector_refusal(line), "{line}");
        }
    }

    #[test]
    fn only_files_with_the_name_of_a_copy_are_evidence() {
        let tmp = TempDir::create("evidence-names").unwrap();
        let evidence = Evidence::at(tmp.path());
        let copy = put(&evidence, GitOid::Sha1([0x5a; 20]), ObjKind::Tag, b"kept");
        let name = copy.path.file_name().unwrap().to_str().unwrap().to_owned();
        for other in [format!("{name}-copy"), format!("{name}.txt"), "notes".to_owned(), name.replace("sha1", "sha256")] {
            fs::write(evidence.dir.join(other), b"kept").unwrap();
        }
        assert_eq!(evidence.list().unwrap(), [copy]);
    }
}
