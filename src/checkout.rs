//! Compares the files checked out on disk against a verified commit (`git bolt verify checkout`).
//!
//! Git can transform files on checkout (via `.gitattributes` `eol=crlf`, `ident`, `filter=`,
//! `working-tree-encoding`, `core.autocrlf`, or `core.symlinks=false`) while still reporting a
//! clean working tree. This module verifies the commit first, then compares the checkout directory
//! entry-by-entry directly against the verified commit's tree without asking Git to filter bytes
//! and without ever following a symbolic link.

use crate::canonical::{MAX_TREE_DEPTH, file_hasher};
use crate::chain::{Stamp, Verifier};
use crate::digest::{B3Digest, Digest, Format, Scope};
use crate::error::BoltError;
use crate::git::{GitOid, GitRepo, ObjKind, check_git_tree, parse_commit, tree_entry_at};
use crate::tag::{By, Stated, peel};
use crate::text::{count, sanitize_for_tty, show_path};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, FileType};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

/// Cap reported mismatch lines so a checkout far from `<commit>` stays readable and bounded in RAM.
const MAX_REPORTED_MISMATCHES: usize = 200;

/// Options for [`verify_checkout`].
pub struct CheckoutOptions<'a> {
    pub expected: &'a [Digest],
    pub scope: Scope,
    pub strict: bool,
    pub allow_shallow: bool,
    pub skip_submodules: bool,
}

/// How an unverified submodule directory in the checkout was handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmoduleState {
    /// Directory exists and is empty (uninitialized submodule): no unverified files on disk.
    Empty,
    /// Directory contains files and was explicitly skipped via `--skip-submodules`.
    Skipped,
}

/// One submodule entry encountered in the commit tree that was not verified here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmoduleNote {
    pub path: String,
    pub oid: GitOid,
    pub state: SubmoduleState,
}

/// Outcome of a checkout that matches the verified commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckoutReport {
    pub commit: GitOid,
    pub digest: Option<B3Digest>,
    pub files_digest: B3Digest,
    pub files: usize,
    pub directories: usize,
    pub symlinks: usize,
    pub submodules: Vec<SubmoduleNote>,
}

/// Verifies `rev` (and every stated or `--expect` digest), then checks that the working tree on
/// disk matches `<rev>^{tree}` byte-for-byte with no missing, modified, or unexpected entries.
pub fn verify_checkout(repo: &mut GitRepo, rev: &str, opts: &CheckoutOptions<'_>) -> Result<CheckoutReport, BoltError> {
    if opts.scope == Scope::Tree && opts.strict {
        return Err(BoltError::policy("--tree-only and --strict cannot be used together"));
    }
    if repo.is_bare() {
        return Err(BoltError::policy("this repository has no checkout"));
    }
    let root = repo.work_tree().ok_or_else(|| BoltError::policy("this repository has no checkout"))?;
    if !fs::metadata(&root).is_ok_and(|meta| meta.is_dir()) {
        return Err(BoltError::policy(format!("checkout directory {} is not there", show_path(&root))));
    }

    // Step 1: verify the commit (and tags / --expect / --strict / duplicate IDs) before trusting its tree.
    let mut verifier = Verifier::new(repo, opts.allow_shallow);
    let name = verifier.repo.resolve_full_refname(rev).map_err(BoltError::policy)?.unwrap_or_else(|| rev.to_owned());
    let oid = verifier.repo.rev_parse(rev).map_err(BoltError::policy)?;
    let peeled = peel(&mut verifier, &name, &oid)?;
    if peeled.kind != ObjKind::Commit {
        return Err(BoltError::policy(format!("{} leads to a {}, not to a commit", sanitize_for_tty(rev), peeled.kind.as_str())));
    }

    let (commit_digest, files_digest) = match opts.scope {
        Scope::Commit => {
            let report = verifier.report(&peeled.oid)?;
            let mut stated = peeled.stated;
            stated.extend(opts.expected.iter().map(|&digest| Stated { by: By::User, scope: Scope::Commit, digest, covered: false }));
            stated.iter().try_for_each(|stated| stated.check(&mut verifier, &peeled.oid))?;
            if opts.strict && report.verified.stamp != Stamp::Verified {
                return Err(BoltError::policy(format!("commit {} has no complete stamp", report.commit.to_hex())));
            }
            (report.verified.digest, report.files)
        }
        Scope::Tree => {
            peeled.check(&mut verifier, Scope::Tree)?;
            for &digest in opts.expected {
                Stated { by: By::User, scope: Scope::Tree, digest, covered: false }.check(&mut verifier, &peeled.oid)?;
            }
            let files_digest = verifier.digest(&peeled.oid, Scope::Tree, Format::B31)?;
            if !opts.allow_shallow && verifier.repo.has_shallow_grafts() {
                return Err(BoltError::policy("this repository is a shallow clone (--no-shallow)"));
            }
            (None, files_digest)
        }
    };

    let (kind, raw_commit) = verifier.repo.read_object(&peeled.oid).map_err(BoltError::from)?;
    if kind != ObjKind::Commit {
        return Err(BoltError::policy(format!("{} is a {}, not a commit", peeled.oid.to_hex(), kind.as_str())));
    }
    let (tree_oid, _) = parse_commit(&raw_commit, verifier.repo.object_format).map_err(BoltError::policy)?;

    // Step 2: walk the verified tree and the checkout directory in lockstep without following symlinks.
    let mut state = WalkState {
        verifier: &mut verifier,
        skip_submodules: opts.skip_submodules,
        files: 0,
        directories: 0,
        symlinks: 0,
        submodules: Vec::new(),
        mismatches: Vec::new(),
        total_mismatches: 0,
    };
    state.walk(tree_oid, root)?;

    if state.total_mismatches > 0 {
        let mut msg = format!(
            "checkout does not match commit {} ({}):\n  {}",
            peeled.oid.to_hex(),
            count(state.total_mismatches, "difference"),
            state.mismatches.join("\n  ")
        );
        if state.total_mismatches > state.mismatches.len() {
            msg.push_str(&format!("\n  ... and {} more", state.total_mismatches - state.mismatches.len()));
        }
        return Err(BoltError::policy(msg));
    }

    Ok(CheckoutReport {
        commit: peeled.oid,
        digest: commit_digest,
        files_digest,
        files: state.files,
        directories: state.directories,
        symlinks: state.symlinks,
        submodules: state.submodules,
    })
}

struct Frame {
    tree: GitOid,
    dir: PathBuf,
    prefix: String,
    depth: usize,
}

struct WalkState<'a, 'r> {
    verifier: &'a mut Verifier<'r>,
    skip_submodules: bool,
    files: usize,
    directories: usize,
    symlinks: usize,
    submodules: Vec<SubmoduleNote>,
    mismatches: Vec<String>,
    total_mismatches: usize,
}

impl WalkState<'_, '_> {
    fn note_mismatch(&mut self, line: String) {
        self.total_mismatches += 1;
        if self.mismatches.len() < MAX_REPORTED_MISMATCHES {
            self.mismatches.push(sanitize_for_tty(&line));
        }
    }

    fn walk(&mut self, root_tree: GitOid, root_dir: PathBuf) -> Result<(), BoltError> {
        let mut stack = vec![Frame { tree: root_tree, dir: root_dir, prefix: String::new(), depth: 0 }];
        while let Some(frame) = stack.pop() {
            if frame.depth >= MAX_TREE_DEPTH {
                return Err(BoltError::policy(format!("there are more than {MAX_TREE_DEPTH} directories within one another")));
            }
            let format = self.verifier.repo.object_format;
            let (kind, raw_tree) = self.verifier.repo.read_object(&frame.tree).map_err(BoltError::from)?;
            if kind != ObjKind::Tree {
                return Err(BoltError::policy(format!("{} is a {}, where there has to be a directory", frame.tree.to_hex(), kind.as_str())));
            }
            check_git_tree(&raw_tree, format).map_err(BoltError::policy)?;

            let mut on_disk = read_disk_dir(&frame.dir, frame.depth == 0)?;
            let mut subdirs = Vec::new();
            let mut at = 0;
            while let Some(entry) = tree_entry_at(&raw_tree, at, format).map_err(BoltError::policy)? {
                at = entry.end;
                let rel = join_rel(&frame.prefix, entry.name);
                let Some(disk_path) = take_disk_entry(&mut on_disk, entry.name) else {
                    self.note_mismatch(format!("{rel}: missing {}", tree_entry_kind(entry.mode_val)));
                    continue;
                };
                self.check_entry(&rel, entry.mode_val, entry.oid, disk_path, frame.depth, &mut subdirs)?;
            }

            // Anything left in `on_disk` was not in the verified Git tree.
            for (name, disk_path) in on_disk {
                let rel = join_rel(&frame.prefix, &os_display_bytes(&name));
                let kind = match fs::symlink_metadata(&disk_path) {
                    Ok(meta) => file_type_label(meta.file_type()),
                    Err(_) => "entry",
                };
                self.note_mismatch(format!("{rel}: unexpected {kind} in checkout"));
            }

            // Push in reverse so child directories pop in deterministic tree order.
            for child in subdirs.into_iter().rev() {
                stack.push(child);
            }
        }
        Ok(())
    }

    fn check_entry(&mut self, rel: &str, mode_val: u32, oid: GitOid, disk_path: PathBuf, depth: usize, subdirs: &mut Vec<Frame>) -> Result<(), BoltError> {
        let meta = match fs::symlink_metadata(&disk_path) {
            Ok(meta) => meta,
            Err(e) => {
                self.note_mismatch(format!("{rel}: cannot inspect checkout entry: {e}"));
                return Ok(());
            }
        };

        if mode_val == 0o040000 {
            if !meta.is_dir() {
                self.note_mismatch(format!("{rel}: expected directory, found {}", file_type_label(meta.file_type())));
            } else {
                self.directories += 1;
                subdirs.push(Frame { tree: oid, dir: disk_path, prefix: rel.to_owned(), depth: depth + 1 });
            }
            return Ok(());
        }

        if mode_val == 0o160000 {
            if !meta.is_dir() {
                self.note_mismatch(format!("{rel}: expected submodule directory, found {}", file_type_label(meta.file_type())));
                return Ok(());
            }
            let mut entries = match fs::read_dir(&disk_path) {
                Ok(entries) => entries,
                Err(e) => {
                    self.note_mismatch(format!("{rel}: cannot read submodule directory: {e}"));
                    return Ok(());
                }
            };
            match entries.next() {
                None => self.submodules.push(SubmoduleNote { path: rel.to_owned(), oid, state: SubmoduleState::Empty }),
                Some(Ok(_)) if self.skip_submodules => self.submodules.push(SubmoduleNote { path: rel.to_owned(), oid, state: SubmoduleState::Skipped }),
                Some(Ok(_)) => self.note_mismatch(format!(
                    "{rel}: submodule {} has files here that are not covered by this commit's digest (verify inside it on its own, or pass --skip-submodules)",
                    oid.to_hex()
                )),
                Some(Err(e)) => self.note_mismatch(format!("{rel}: cannot read submodule directory: {e}")),
            }
            return Ok(());
        }

        if (mode_val & 0o170000) == 0o120000 {
            if !meta.file_type().is_symlink() {
                self.note_mismatch(format!("{rel}: expected symbolic link, found {}", file_type_label(meta.file_type())));
                return Ok(());
            }
            let target = match fs::read_link(&disk_path) {
                Ok(target) => target,
                Err(e) => {
                    self.note_mismatch(format!("{rel}: cannot read symbolic link: {e}"));
                    return Ok(());
                }
            };
            let (kind, expected) = self.verifier.repo.read_object(&oid).map_err(BoltError::from)?;
            if kind != ObjKind::Blob {
                return Err(BoltError::policy(format!("{} is a {}, where there has to be a symbolic link target", oid.to_hex(), kind.as_str())));
            }
            if !symlink_target_matches(&target, &expected) {
                self.note_mismatch(format!("{rel}: symbolic link target differs"));
            } else {
                self.symlinks += 1;
            }
            return Ok(());
        }

        // Regular file (100644, 100755, or historical Git-consistent blob mode).
        if !meta.is_file() {
            self.note_mismatch(format!("{rel}: expected file, found {}", file_type_label(meta.file_type())));
            return Ok(());
        }
        let mut file = match File::open(&disk_path) {
            Ok(file) => file,
            Err(e) => {
                self.note_mismatch(format!("{rel}: cannot open file: {e}"));
                return Ok(());
            }
        };
        let fmeta = match file.metadata() {
            Ok(fmeta) => fmeta,
            Err(e) => {
                self.note_mismatch(format!("{rel}: cannot inspect open file: {e}"));
                return Ok(());
            }
        };
        if !same_regular_file(&meta, &fmeta) {
            self.note_mismatch(format!("{rel}: file changed while it was being opened"));
            return Ok(());
        }

        let (disk_len, disk_digest) = match hash_reader(&mut file) {
            Ok(res) => res,
            Err(e) => {
                self.note_mismatch(format!("{rel}: cannot read file: {e}"));
                return Ok(());
            }
        };
        let expected_digest = self.verifier.file_digest(&oid)?;
        let mut ok = true;
        if disk_digest != expected_digest {
            ok = false;
            let expected_len = self.verifier.repo.object_info(&oid).ok().map(|(_, len)| len);
            match expected_len {
                Some(want) if want != disk_len => {
                    self.note_mismatch(format!("{rel}: content differs ({disk_len} bytes in checkout, {want} in commit)"));
                }
                _ => self.note_mismatch(format!("{rel}: content differs ({disk_len} bytes)")),
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let unix_mode = fmeta.permissions().mode();
            let want_exec = (mode_val & 0o100) != 0;
            let mode_ok = if want_exec { (unix_mode & 0o100) != 0 } else { (unix_mode & 0o111) == 0 };
            if !mode_ok {
                ok = false;
                let want = if want_exec { "executable (100755)" } else { "not executable (100644)" };
                self.note_mismatch(format!("{rel}: mode differs (commit is {want}, checkout permissions are {:04o})", unix_mode & 0o7777));
            }
        }
        if ok {
            self.files += 1;
        }
        Ok(())
    }
}

fn read_disk_dir(dir: &Path, is_root: bool) -> Result<BTreeMap<OsString, PathBuf>, BoltError> {
    let entries = fs::read_dir(dir).map_err(|e| BoltError::policy(format!("cannot read directory {}: {e}", show_path(dir))))?;
    let root_dot_git = is_root.then(|| dir.join(".git"));
    let mut map = BTreeMap::new();
    for entry in entries {
        let entry = entry.map_err(|e| BoltError::policy(format!("cannot read directory {}: {e}", show_path(dir))))?;
        let name = entry.file_name();
        let path = entry.path();
        if let Some(dot_git) = root_dot_git.as_deref()
            && is_root_git_admin(&name, &path, dot_git)
        {
            continue;
        }
        map.insert(name, path);
    }
    Ok(map)
}

/// Identifies the repository's `.git` administrative entry at the checkout root.
/// Matches exact `.git` always, and case variants like `.GIT` ONLY when the filesystem resolves
/// `<root>/.git` to the exact same file/directory (e.g., on case-insensitive APFS/NTFS), so an
/// extra `.GIT` alongside `.git` on a case-sensitive filesystem is still rejected.
fn is_root_git_admin(name: &OsStr, entry_path: &Path, dot_git: &Path) -> bool {
    if name == OsStr::new(".git") {
        return true;
    }
    if !name.to_str().is_some_and(|s| s.eq_ignore_ascii_case(".git")) {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (fs::symlink_metadata(entry_path), fs::symlink_metadata(dot_git)) {
            (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        match (fs::canonicalize(entry_path), fs::canonicalize(dot_git)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }
}

fn tree_name(name: &[u8]) -> Option<&OsStr> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(OsStr::from_bytes(name))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(name).ok().map(OsStr::new)
    }
}

fn take_disk_entry(on_disk: &mut BTreeMap<OsString, PathBuf>, name: &[u8]) -> Option<PathBuf> {
    on_disk.remove(tree_name(name)?)
}

fn os_display_bytes(name: &OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        name.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        name.to_string_lossy().into_owned().into_bytes()
    }
}

fn hash_reader(reader: &mut impl Read) -> std::io::Result<(u64, B3Digest)> {
    let mut hasher = file_hasher();
    let mut buf = [0u8; 16_384];
    let mut total = 0u64;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Ok((total, *hasher.finalize().as_bytes()));
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
}

fn same_regular_file(lstat: &fs::Metadata, fstat: &fs::Metadata) -> bool {
    if !fstat.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        lstat.dev() == fstat.dev() && lstat.ino() == fstat.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = lstat;
        true
    }
}

fn symlink_target_matches(target: &Path, expected: &[u8]) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        target.as_os_str().as_bytes() == expected
    }
    #[cfg(not(unix))]
    {
        let Some(got) = target.to_str() else { return false };
        let got = crate::fsutil::plain_path(got);
        if got.as_bytes() == expected {
            return true;
        }
        // Git for Windows writes NTFS symlinks with `\` for `/` when the committed target has no `\`.
        cfg!(windows) && !expected.contains(&b'\\') && got.replace('\\', "/").as_bytes() == expected
    }
}

fn join_rel(prefix: &str, name: &[u8]) -> String {
    let part = String::from_utf8_lossy(name);
    if prefix.is_empty() { part.into_owned() } else { format!("{prefix}/{part}") }
}

fn tree_entry_kind(mode_val: u32) -> &'static str {
    if mode_val == 0o040000 {
        "directory"
    } else if mode_val == 0o160000 {
        "submodule"
    } else if (mode_val & 0o170000) == 0o120000 {
        "symbolic link"
    } else {
        "file"
    }
}

fn file_type_label(ft: FileType) -> &'static str {
    if ft.is_symlink() {
        "symbolic link"
    } else if ft.is_dir() {
        "directory"
    } else if ft.is_file() {
        "regular file"
    } else {
        "special file"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::hash_file;

    #[test]
    fn hash_reader_retries_on_interrupted() {
        struct Flaky<'a> {
            bytes: &'a [u8],
            interrupted: bool,
        }
        impl Read for Flaky<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(std::io::Error::new(ErrorKind::Interrupted, "signal"));
                }
                let n = self.bytes.len().min(buf.len());
                buf[..n].copy_from_slice(&self.bytes[..n]);
                self.bytes = &self.bytes[n..];
                Ok(n)
            }
        }
        let mut r = Flaky { bytes: b"hello checkout\n", interrupted: false };
        let (len, digest) = hash_reader(&mut r).unwrap();
        assert_eq!(len, 15);
        assert_eq!(digest, hash_file(b"hello checkout\n"));
    }
}
