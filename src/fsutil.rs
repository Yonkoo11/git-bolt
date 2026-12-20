//! Shared symlink-refusing, bounded, atomic filesystem primitives and OS advisory locks.
//!
//! Domain-agnostic safe I/O helpers shared by `notebook`, `evidence`, `cache`, and `pins`
//! so none of those domain modules depend on each other for basic filesystem operations.

use crate::git::MAX_METADATA_OBJECT_BYTES;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static SAVE_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn parent_or_dot(path: &Path) -> &Path {
    path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."))
}

pub(crate) fn private_open_options(private_mode: bool) -> OpenOptions {
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    if private_mode {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private_mode;
    opts
}

pub(crate) fn create_unique_temp_file(dir: &Path, stem: &str, private_mode: bool) -> Result<(PathBuf, File), String> {
    let mut opts = private_open_options(private_mode);
    opts.create_new(true);
    let mut last_err = None;
    for _ in 0..8 {
        let seq = SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let cand = dir.join(format!(".{stem}.bolt.tmp.{}.{nanos}.{seq}", std::process::id()));
        match opts.open(&cand) {
            Ok(f) => return Ok((cand, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_err = Some(e),
            Err(e) => return Err(format!("open temp file {}: {e}", cand.display())),
        }
    }
    Err(format!("open temp file in {}: {}", dir.display(), last_err.unwrap()))
}

pub(crate) struct TempFileGuard(pub(crate) Option<PathBuf>);
impl TempFileGuard {
    pub(crate) fn disarm(&mut self) {
        self.0 = None;
    }
}
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Create `dir` (and parents). Only sets `0700` on Unix when `dir` did not already exist
/// so passing `--notebook ./notebook.tsv` never alters permissions of an existing parent.
pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    let existed = fs::symlink_metadata(dir).is_ok();
    fs::create_dir_all(dir).map_err(|e| format!("create dir {}: {e}", dir.display()))?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        if fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_dir()) {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

/// Make a new name in `dir` durable. Windows has no way to sync a directory, and some
/// virtual/network filesystems on Unix (e.g., 9p/drvfs/FUSE/SMB under WSL2) return
/// `EINVAL`/`ENOTSUP` on directory `fsync`. Always propagate directory-open failures
/// (including `EACCES`) and genuine sync I/O errors (`EIO`, `ENOSPC`).
pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let f = File::open(dir)?;
        match f.sync_all() {
            Ok(()) => Ok(()),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported) => Ok(()),
            Err(e) => Err(e),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Refuse to read or overwrite a symlinked path.
pub(crate) fn refuse_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to read or overwrite symlinked path {}", path.display()));
        }
    }
    Ok(())
}

/// Open a regular (non-symlink) file bounded by `max_bytes`, returning `Ok(None)` only on `NotFound`.
/// Retries up to 4 times on benign `dev/ino` swap from a concurrent atomic rename while failing
/// immediately on symlinks or non-regular files.
pub(crate) fn open_bounded_regular_file_opt(path: &Path, max_bytes: u64, label: &str) -> Result<Option<File>, String> {
    open_regular_file_inner(path, Some(max_bytes), label)
}

fn open_regular_file_inner(path: &Path, max_bytes: Option<u64>, label: &str) -> Result<Option<File>, String> {
    for attempt in 0..4 {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("stat {label} {}: {e}", path.display())),
        };
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to read symlinked {label} {}", path.display()));
        }
        if !meta.file_type().is_file() {
            return Err(format!("refusing to read non-regular {label} {}", path.display()));
        }
        if let Some(limit) = max_bytes
            && meta.len() > limit
        {
            return Err(format!("{label} {} exceeds {limit}-byte safety limit", path.display()));
        }
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && attempt < 3 => continue,
            Err(e) => return Err(format!("open {label} {}: {e}", path.display())),
        };
        let fmeta = file.metadata().map_err(|e| format!("fstat {label} {}: {e}", path.display()))?;
        if !fmeta.file_type().is_file() {
            return Err(format!("refusing to read non-regular {label} {}", path.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() {
                if attempt < 3 {
                    continue;
                }
                return Err(format!("refusing to read swapped {label} {}", path.display()));
            }
        }
        return Ok(Some(file));
    }
    Err(format!("refusing to read swapped {label} {}", path.display()))
}

/// Open a regular (non-symlink) file with dev/ino race check and optional upper byte bound.
pub(crate) fn open_regular_file_opt(path: &Path, label: &str) -> Result<Option<File>, String> {
    open_regular_file_inner(path, None, label)
}

/// Read raw bytes of a regular (non-symlink) file with no arbitrary byte ceiling, returning `Ok(None)` on `NotFound`.
pub(crate) fn read_regular_bytes_opt(path: &Path, label: &str) -> Result<Option<Vec<u8>>, String> {
    let Some(mut file) = open_regular_file_opt(path, label)? else {
        return Ok(None);
    };
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).map_err(|e| format!("read {label} {}: {e}", path.display()))?;
    Ok(Some(raw))
}

/// Read raw bytes of a regular (non-symlink) file bounded by `max_bytes`, returning `Ok(None)` on `NotFound`.
pub(crate) fn read_bounded_regular_bytes_opt(path: &Path, max_bytes: u64, label: &str) -> Result<Option<Vec<u8>>, String> {
    let Some(file) = open_bounded_regular_file_opt(path, max_bytes, label)? else {
        return Ok(None);
    };
    let mut raw = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut raw).map_err(|e| format!("read {label} {}: {e}", path.display()))?;
    if raw.len() as u64 > max_bytes {
        return Err(format!("{label} {} exceeds {max_bytes}-byte safety limit", path.display()));
    }
    Ok(Some(raw))
}

/// Read a regular (non-symlink) UTF-8 file bounded by `MAX_METADATA_OBJECT_BYTES`.
pub(crate) fn read_bounded_regular_file(path: &Path) -> Result<String, String> {
    let raw =
        read_bounded_regular_bytes_opt(path, MAX_METADATA_OBJECT_BYTES as u64, "file")?.ok_or_else(|| format!("stat {}: file not found", path.display()))?;
    String::from_utf8(raw).map_err(|_| format!("file {} is not valid UTF-8", path.display()))
}

/// Atomically write `path` via a unique `create_new` sibling temp file + `sync_all` + rename,
/// refusing symlink targets. When `private_mode` is true, creates the parent dir as `0700`
/// and the file as `0600` on Unix.
pub(crate) fn atomic_write_new_file<F>(path: &Path, private_mode: bool, write_fn: F) -> Result<(), String>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<(), String>,
{
    atomic_write_new_file_inner(path, private_mode, true, write_fn)
}

/// Atomically write an advisory local cache file via `create_new` sibling temp file + rename
/// without `fsync` barriers (readers still never observe a partial write, and losing an advisory
/// cache receipt on power loss only triggers one harmless re-check).
pub(crate) fn atomic_write_new_file_unsynced<F>(path: &Path, private_mode: bool, write_fn: F) -> Result<(), String>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<(), String>,
{
    atomic_write_new_file_inner(path, private_mode, false, write_fn)
}

fn atomic_write_new_file_inner<F>(path: &Path, private_mode: bool, durable: bool, write_fn: F) -> Result<(), String>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<(), String>,
{
    refuse_symlink(path)?;
    let parent = parent_or_dot(path);
    if private_mode {
        ensure_private_dir(parent)?;
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let (tmp_path, file) = create_unique_temp_file(parent, file_name, private_mode)?;
    let mut guard = TempFileGuard(Some(tmp_path.clone()));
    let mut w = BufWriter::new(file);
    write_fn(&mut w)?;
    let file = w.into_inner().map_err(|e| format!("flush temp file {}: {}", tmp_path.display(), e.error()))?;
    if durable {
        file.sync_all().map_err(|e| format!("sync temp file {}: {e}", tmp_path.display()))?;
    }
    drop(file);
    fs::rename(&tmp_path, path).map_err(|e| format!("rename {} -> {}: {e}", tmp_path.display(), path.display()))?;
    guard.disarm();
    if durable {
        sync_dir(parent).map_err(|e| format!("sync dir {}: {e}", parent.display()))?;
    }
    Ok(())
}

/// Typed lock acquisition failure distinguishing transient lock contention (exit 1)
/// from damaged, symlinked, or unwritable lockfiles (exit 3).
pub(crate) enum LockError {
    Contention(String),
    OwnFile(String),
}

impl LockError {
    pub(crate) fn map_message(self, f: impl FnOnce(String) -> String) -> Self {
        match self {
            Self::Contention(m) => Self::Contention(f(m)),
            Self::OwnFile(m) => Self::OwnFile(f(m)),
        }
    }

    pub(crate) fn into_message(self) -> String {
        match self {
            Self::Contention(m) | Self::OwnFile(m) => m,
        }
    }

    pub(crate) fn into_bolt_error(self) -> crate::error::BoltError {
        match self {
            Self::Contention(m) => crate::error::BoltError::policy(m),
            Self::OwnFile(m) => crate::error::BoltError::own_files(m),
        }
    }
}

/// Cross-platform OS advisory file lock (kernel-released automatically on process exit,
/// SIGINT, or SIGKILL — zero stale lockfiles).
pub(crate) struct FileLock(File);

impl FileLock {
    pub(crate) fn acquire(target_path: &Path) -> Result<Self, LockError> {
        let parent = parent_or_dot(target_path);
        ensure_private_dir(parent).map_err(LockError::OwnFile)?;
        let fname = target_path.file_name().and_then(|n| n.to_str()).unwrap_or("lock");
        let lock_path = parent.join(format!(".{fname}.lock"));
        refuse_symlink(&lock_path).map_err(LockError::OwnFile)?;
        let mut opts = private_open_options(true);
        opts.read(true).create(true);
        let file = opts.open(&lock_path).map_err(|e| LockError::OwnFile(format!("open lock {}: {e}", lock_path.display())))?;
        let fmeta = file.metadata().map_err(|e| LockError::OwnFile(format!("fstat lock {}: {e}", lock_path.display())))?;
        if !fmeta.file_type().is_file() {
            return Err(LockError::OwnFile(format!("refusing non-regular lock file {}", lock_path.display())));
        }
        refuse_symlink(&lock_path).map_err(LockError::OwnFile)?;
        for _ in 0..200 {
            match file.try_lock() {
                Ok(()) => return Ok(Self(file)),
                Err(fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(50)),
                Err(fs::TryLockError::Error(e)) => return Err(LockError::OwnFile(format!("acquire lock {}: {e}", lock_path.display()))),
            }
        }
        Err(LockError::Contention(format!("timed out waiting for lock {}", lock_path.display())))
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::FailureKind;

    #[test]
    fn lock_error_distinguishes_contention_from_own_file_damage() {
        assert_eq!(LockError::Contention("busy".into()).into_bolt_error().kind(), FailureKind::PolicyOrInvalid);
        assert_eq!(LockError::OwnFile("symlink".into()).into_bolt_error().kind(), FailureKind::OwnFiles);
    }

    #[cfg(unix)]
    #[test]
    fn sync_dir_propagates_permission_denied_on_unreadable_dir() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("git-bolt-sync-dir-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Skip only when running as root (UID 0 bypasses DAC read permission bits).
        if fs::metadata(&dir).unwrap().uid() != 0 {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o300)).unwrap();
            let res = sync_dir(&dir);
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            assert!(res.is_err(), "sync_dir must propagate EACCES when opening an unreadable directory");
            assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
