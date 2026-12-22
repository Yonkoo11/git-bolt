//! Files: which of them are read, and how much; new ones that take effect as a whole, and who can read
//! them; temporary ones; and a lock between processes.

use crate::error::BoltError;
use std::collections::hash_map::RandomState;
use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, BufWriter, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How large a policy, a lockfile or a workflow may be.
const MAX_TEXT_BYTES: u64 = 64 << 20;

/// The home directory of the user.
pub(crate) fn home_dir() -> Option<PathBuf> {
    ["HOME", "USERPROFILE"].into_iter().find_map(|name| std::env::var_os(name).filter(|dir| !dir.is_empty())).map(PathBuf::from)
}

/// The path without the `\\?\` that Windows puts in front of a canonical one, which other programs do not understand.
pub(crate) fn plain_path(path: &str) -> String {
    match path.strip_prefix(r"\\?\UNC\") {
        Some(share) if cfg!(windows) => format!(r"\\{share}"),
        _ if cfg!(windows) => path.strip_prefix(r"\\?\").unwrap_or(path).to_owned(),
        _ => path.to_owned(),
    }
}

pub(crate) fn parent_or_dot(path: &Path) -> &Path {
    path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."))
}

/// An error for a symbolic link: what is in a repository must not lead out of it.
pub(crate) fn refuse_symlink(path: &Path) -> Result<(), String> {
    let is_link = fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink());
    if is_link { Err(format!("{} is a symbolic link", path.display())) } else { Ok(()) }
}

/// Opens a file, or returns `None` if there is none. A symbolic link, a pipe or a directory is an error.
pub(crate) fn open_regular_file(path: &Path, what: &str) -> Result<Option<File>, String> {
    let opened = fs::symlink_metadata(path).and_then(|meta| if meta.is_file() { File::open(path) } else { Err(io::Error::other("this is no regular file")) });
    match opened {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{what} {}: {e}", path.display())),
    }
}

/// Reads such a file, if it is not larger than this.
pub(crate) fn read_regular_file(path: &Path, max_bytes: u64, what: &str) -> Result<Option<Vec<u8>>, String> {
    let Some(file) = open_regular_file(path, what)? else { return Ok(None) };
    let mut raw = Vec::new();
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut raw).map_err(|e| format!("{what} {}: {e}", path.display()))?;
    if raw.len() as u64 > max_bytes { Err(format!("{what} {} has more than {max_bytes} bytes", path.display())) } else { Ok(Some(raw)) }
}

/// Reads a policy, a lockfile or a workflow, which has to be there.
pub(crate) fn read_text_file(path: &Path) -> Result<String, String> {
    let raw = read_regular_file(path, MAX_TEXT_BYTES, "file")?.ok_or_else(|| format!("file {} is not there", path.display()))?;
    String::from_utf8(raw).map_err(|_| format!("file {} is not UTF-8", path.display()))
}

/// Git gives its own files the permissions that `core.sharedRepository` asks for, whatever the umask
/// is. A new file or directory beside them gets the same ones: those of `like`, a directory of Git's.
pub(crate) fn share_like(path: &Path, like: &Path) {
    #[cfg(unix)]
    if let (Ok(new), Ok(like)) = (fs::symlink_metadata(path), fs::metadata(like)) {
        use std::os::unix::fs::PermissionsExt;
        let all = like.permissions().mode() & 0o7777;
        let mode = if new.is_dir() { all } else { all & 0o666 };
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, like);
}

/// Creates a directory with the permissions of `like`, if it is not there yet.
pub(crate) fn create_dir_like(dir: &Path, like: &Path) -> Result<(), String> {
    match fs::create_dir(dir) {
        Ok(()) => share_like(dir, like),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("create directory {}: {e}", dir.display())),
    }
    Ok(())
}

/// A part of a name that nobody else has, and that nobody can foresee.
fn unique() -> String {
    let random = || RandomState::new().build_hasher().finish();
    format!("{:016x}{:016x}", random(), random())
}

/// A directory for temporary files, which only this user can enter. It is deleted in the end.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn create(what_for: &str) -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!("git-bolt-{what_for}-{}", unique()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.recursive(false).create(&dir).map_err(|e| format!("create directory {}: {e}", dir.display()))?;
        Ok(Self(dir))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const UNFINISHED: &str = ".bolt.tmp.";

/// A new file, under another name until it is complete. If it never is, it is deleted.
pub(crate) struct Unfinished {
    pub(crate) path: PathBuf,
    has_its_name: bool,
}

impl Unfinished {
    pub(crate) fn create(dir: &Path, name: &str) -> Result<(Self, File), String> {
        let path = dir.join(format!(".{name}{UNFINISHED}{}", unique()));
        let file = OpenOptions::new().write(true).create_new(true).open(&path).map_err(|e| format!("create {}: {e}", path.display()))?;
        Ok((Self { path, has_its_name: false }, file))
    }

    /// Gives it its name. What had that before is replaced.
    pub(crate) fn finish(mut self, path: &Path) -> io::Result<()> {
        rename(&self.path, path)?;
        self.has_its_name = true;
        Ok(())
    }

    /// Deletes what a crash left in this directory. Nobody else may be writing there.
    pub(crate) fn remove_all(dir: &Path) {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with('.') && name.to_string_lossy().contains(UNFINISHED) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        if !self.has_its_name {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// On Windows a virus scanner can hold on to a new file for a moment. Git waits for it as well.
fn rename(from: &Path, to: &Path) -> io::Result<()> {
    if cfg!(windows) {
        for wait in [1, 10, 20, 40, 80] {
            match fs::rename(from, to) {
                // Access denied, or in use by another process.
                Err(e) if matches!(e.raw_os_error(), Some(5 | 32)) => std::thread::sleep(Duration::from_millis(wait)),
                done => return done,
            }
        }
    }
    fs::rename(from, to)
}

/// Waits until the names in a directory are on the disk. Windows cannot do that, and neither can some file
/// systems that are shared over a network or with a virtual machine.
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    if cfg!(windows) {
        return Ok(());
    }
    match File::open(dir)?.sync_all() {
        Err(e) if matches!(e.kind(), ErrorKind::InvalidInput | ErrorKind::Unsupported) => Ok(()),
        done => done,
    }
}

/// Whether a new file has to outlast a power failure.
#[derive(PartialEq)]
pub(crate) enum Durable {
    Yes,
    No,
}

/// Writes a file that takes effect as a whole. It gets the permissions of `like`, if that is given.
pub(crate) fn write_whole(
    path: &Path,
    like: Option<&Path>,
    durable: Durable,
    write: impl FnOnce(&mut BufWriter<File>) -> Result<(), String>,
) -> Result<(), String> {
    let failed = |e: io::Error| format!("write {}: {e}", path.display());
    let dir = parent_or_dot(path);
    let (new, file) = Unfinished::create(dir, path.file_name().and_then(|name| name.to_str()).unwrap_or("file"))?;
    let mut out = BufWriter::new(file);
    write(&mut out)?;
    let file = out.into_inner().map_err(|e| failed(e.into_error()))?;
    if durable == Durable::Yes {
        file.sync_all().map_err(failed)?;
    }
    drop(file);
    if let Some(like) = like {
        share_like(&new.path, like);
    }
    new.finish(path).map_err(failed)?;
    if durable == Durable::Yes {
        sync_dir(dir).map_err(failed)?;
    }
    Ok(())
}

/// Whether something is there, of whatever kind. What is not a file is refused when it is read.
pub fn is_there(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // On Windows, looking up a path under a regular file (e.g. `.bolt/policy` when `.bolt` is a file)
            // returns ERROR_PATH_NOT_FOUND (`NotFound`) instead of `NotADirectory`.
            let mut ancestor = path.parent();
            while let Some(dir) = ancestor {
                if dir.as_os_str().is_empty() {
                    break;
                }
                match fs::symlink_metadata(dir) {
                    Ok(meta) if !meta.is_dir() && !meta.file_type().is_symlink() => {
                        return Err(format!("{}: {} is not a directory", path.display(), dir.display()));
                    }
                    Ok(_) => break,
                    Err(ae) if ae.kind() == io::ErrorKind::NotFound => ancestor = dir.parent(),
                    Err(ae) => return Err(format!("{}: {ae}", path.display())),
                }
            }
            Ok(false)
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Keeps other processes out until the file that is returned is closed. It stands beside `path`, with the
/// permissions of `like`.
pub(crate) fn lock_beside(path: &Path, like: &Path) -> Result<File, BoltError> {
    const TRIES: usize = if cfg!(test) { 4 } else { 200 };
    let lock = path.with_file_name(format!(".{}.lock", path.file_name().unwrap_or_default().display()));
    let failed = |e: io::Error| BoltError::own_files(format!("lock {}: {e}", lock.display()));
    let is_new = fs::symlink_metadata(&lock).is_err();
    let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&lock).map_err(failed)?;
    if is_new {
        share_like(&lock, like);
    }
    for _ in 0..TRIES {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(50)),
            Err(fs::TryLockError::Error(e)) => return Err(failed(e)),
        }
    }
    Err(BoltError::policy(format!("another process keeps {} locked; try again", lock.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::FailureKind;

    #[test]
    fn a_file_is_there_as_a_whole_or_not_at_all() {
        let dir = TempDir::create("write").unwrap();
        let (path, content) = (dir.path().join("file"), |path: &Path| read_text_file(path).unwrap());
        write_whole(&path, None, Durable::Yes, |out| io::Write::write_all(out, b"one").map_err(|e| e.to_string())).unwrap();
        let failed = write_whole(&path, None, Durable::No, |out| {
            io::Write::write_all(out, b"half of tw").unwrap();
            Err("out of ink".to_owned())
        });
        assert_eq!((failed.unwrap_err().as_str(), content(&path).as_str()), ("out of ink", "one"));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "nothing is left of the second try");
        // A crash leaves such a file.
        let (left, _) = Unfinished::create(dir.path(), "file").unwrap();
        fs::write(dir.path().join("other"), "").unwrap();
        fs::copy(&left.path, dir.path().join(".file.bolt.tmp.1")).unwrap();
        fs::copy(&left.path, dir.path().join("notes.bolt.tmp.txt")).unwrap();
        Unfinished::remove_all(dir.path());
        let mut names: Vec<_> = fs::read_dir(dir.path()).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        names.sort();
        assert_eq!(names, ["file", "notes.bolt.tmp.txt", "other"]);
    }

    #[test]
    fn only_a_regular_file_of_the_right_size_is_read() {
        let dir = TempDir::create("read").unwrap();
        let path = dir.path().join("file");
        assert_eq!(read_regular_file(&path, 3, "file").unwrap(), None);
        assert!(read_text_file(&path).unwrap_err().ends_with("is not there"));
        fs::write(&path, "one").unwrap();
        assert_eq!(read_regular_file(&path, 3, "file").unwrap().unwrap(), b"one");
        assert!(read_regular_file(&path, 2, "file").unwrap_err().ends_with("has more than 2 bytes"));
        assert!(read_regular_file(dir.path(), 3, "file").unwrap_err().ends_with("this is no regular file"));
        fs::write(&path, b"caf\xe9").unwrap();
        assert!(read_text_file(&path).unwrap_err().ends_with("is not UTF-8"));
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(read_regular_file(&link, 9, "file").unwrap_err().ends_with("this is no regular file"));
            assert!(refuse_symlink(&link).is_err() && refuse_symlink(&path).is_ok() && refuse_symlink(Path::new("/nowhere")).is_ok());
        }
    }

    #[test]
    fn one_waits_for_the_other_but_not_for_ever() {
        let dir = TempDir::create("lock").unwrap();
        let path = dir.path().join("book");
        let first = lock_beside(&path, dir.path()).unwrap();
        assert!(dir.path().join(".book.lock").exists());
        let refused = lock_beside(&path, dir.path()).unwrap_err();
        assert_eq!((refused.kind(), refused.message().ends_with("locked; try again")), (FailureKind::PolicyOrInvalid, true));
        std::thread::scope(|threads| {
            let second = threads.spawn(|| lock_beside(&path, dir.path()).is_ok());
            std::thread::sleep(Duration::from_millis(60));
            drop(first);
            assert!(second.join().unwrap());
        });
        fs::remove_file(dir.path().join(".book.lock")).unwrap();
        fs::create_dir(dir.path().join(".book.lock")).unwrap();
        assert_eq!(lock_beside(&path, dir.path()).unwrap_err().kind(), FailureKind::OwnFiles);
    }
}
