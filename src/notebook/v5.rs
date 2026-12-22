//! The Notebook of `git-bolt` 5, which one user's repositories had in common. `git bolt migrate`
//! compares a repository with it. `git-bolt` 7 will not know it any more.
//!
//! It is a directory of `<00..ff>.nb` and older `<00..ff>.tsv` files and a `wal.nb`, or a single file.

use super::{Differences, Record};
use crate::canonical::hash_with_context;
use crate::chain::Verifier;
use crate::digest::{B3Digest, Digest, Format, Scope};
use crate::error::BoltError;
use crate::fsutil::{home_dir, read_regular_file};
use crate::git::{GitOid, ObjKind, ObjectFormat};
use crate::hex::{decode_lower_hex, is_lower_hex};
use crate::text::say;
use std::path::{Path, PathBuf};
use std::{env, fs};

struct OldRecord {
    oid: GitOid,
    kind: ObjKind,
    /// The format of the digest, if it is that of a commit.
    commit_format: Format,
    digest: B3Digest,
}

/// Where `git-bolt` 5 kept it.
pub fn default_path() -> Option<PathBuf> {
    let var = |name| env::var_os(name).filter(|value| !value.is_empty()).map(PathBuf::from);
    if let Some(path) = var("GIT_BOLT_NOTEBOOK") {
        return Some(path);
    }
    let local = if cfg!(windows) { var("LOCALAPPDATA") } else { None };
    let data = var("XDG_DATA_HOME").or(local).or_else(|| Some(home_dir()?.join(".local").join("share")))?;
    Some(data.join("git-bolt").join("notebook"))
}

fn is_notebook_file(name: &str) -> bool {
    let shard = name.strip_suffix(".nb").or_else(|| name.strip_suffix(".tsv"));
    name == "wal.nb" || shard.is_some_and(|shard| shard.len() == 2 && is_lower_hex(shard))
}

/// Whether there is something to compare with.
pub fn exists_at(path: &Path) -> bool {
    path.is_file() || fs::read_dir(path).is_ok_and(|files| files.flatten().any(|file| file.file_name().to_str().is_some_and(is_notebook_file)))
}

/// Compares what was seen of a repository, in the order of the IDs, with the old Notebook at `path`.
/// Returns how many records it has of that. All commits that were seen have their whole history here.
pub(crate) fn compare(path: &Path, seen: &[Record], verifier: &mut Verifier<'_>) -> Result<usize, BoltError> {
    let mut wrong = Differences::with("the Notebook of git-bolt 5");
    let mut compared = 0;
    // Version 5 had a digest of each of these, and now there is none.
    let mut without: Vec<BoltError> = Vec::new();
    let unreadable = for_each_record(path, |old| {
        let Ok(at) = seen.binary_search_by_key(&old.oid, |record| record.oid) else { return };
        let mut now = seen[at];
        if (old.kind, now.kind) == (ObjKind::Commit, ObjKind::Commit) {
            match verifier.digest(&now.oid, Scope::Commit, old.commit_format) {
                Ok(digest) => now.digest = digest,
                Err(e) => return without.push(BoltError::from(e).prefix("to compare it with the Notebook of git-bolt 5")),
            }
        }
        compared += 1;
        if (old.kind, old.digest) != (now.kind, now.digest) {
            let format = if old.kind == ObjKind::Commit { old.commit_format } else { Format::H1 };
            wrong.add(now.oid, (old.kind, Digest { format, bytes: old.digest }), (now.kind, Digest { format, bytes: now.digest }));
        }
    });
    let mut errors: Vec<BoltError> = wrong.into_result(verifier.repo).err().into_iter().collect();
    errors.extend(unreadable.into_iter().map(BoltError::own_files));
    errors.extend(without);
    BoltError::all(errors).map(|()| compared)
}

/// Calls `each` with every record that can be read, and returns what is wrong with the other files.
fn for_each_record(path: &Path, mut each: impl FnMut(OldRecord)) -> Vec<String> {
    let mut files = vec![path.to_owned()];
    if path.is_dir() {
        let listed = match fs::read_dir(path) {
            Ok(listed) => listed,
            Err(e) => return vec![format!("read directory {}: {e}", path.display())],
        };
        files = listed.flatten().filter(|file| file.file_name().to_str().is_some_and(is_notebook_file)).map(|file| file.path()).collect();
        files.sort();
    }
    let mut wrong = Vec::new();
    for file in files {
        let read = read_regular_file(&file, u64::MAX, "Notebook of git-bolt 5").and_then(|raw| raw.ok_or_else(|| format!("{} is not there", file.display())));
        if let Err(e) = read.and_then(|raw| read_file(&raw, &mut each).map_err(|e| format!("Notebook of git-bolt 5, {}: {e}", file.display()))) {
            wrong.push(e);
        }
    }
    wrong
}

fn read_file(raw: &[u8], each: &mut impl FnMut(OldRecord)) -> Result<(), String> {
    match raw {
        [b'G', b'B', b'N', b'B', 2, 0, 0, 0, rest @ ..] => {
            let (counts, rows) = rest.split_first_chunk::<16>().ok_or("the header is cut short")?;
            let count = |at: usize| u64::from_le_bytes(counts[at..at + 8].try_into().expect("8 bytes"));
            let rest = read_rows(rows, count(0), count(8), each).ok_or("it is cut short, or damaged")?;
            if rest.is_empty() { Ok(()) } else { Err("there is something after its end".to_owned()) }
        }
        [b'G', b'B', b'W', b'F', ..] => read_log(raw, each),
        _ => {
            let text = std::str::from_utf8(raw).ok().and_then(|text| text.strip_prefix("# git-bolt-notebook-v1"));
            read_lines(text.ok_or("this is no Notebook of git-bolt 5")?, each)
        }
    }
}

/// Reads so many records with SHA-1 IDs, then so many with SHA-256 IDs, and returns the rest.
fn read_rows<'a>(mut rows: &'a [u8], sha1: u64, sha256: u64, each: &mut impl FnMut(OldRecord)) -> Option<&'a [u8]> {
    for (count, format) in [(sha1, ObjectFormat::Sha1), (sha256, ObjectFormat::Sha256)] {
        let row_len = format.oid_len() + 1 + 32;
        let (section, rest) = rows.split_at_checked(usize::try_from(count).ok()?.checked_mul(row_len)?)?;
        for row in section.chunks_exact(row_len) {
            let (oid, rest) = row.split_at(format.oid_len());
            let (kind, commit_format) = match rest[0] {
                1 => (ObjKind::Blob, Format::V3),
                2 => (ObjKind::Tree, Format::V3),
                3 => (ObjKind::Commit, Format::V3),
                4 => (ObjKind::Commit, Format::H1),
                _ => return None,
            };
            each(OldRecord { oid: GitOid::from_bytes(oid, format).ok()?, kind, commit_format, digest: rest[1..].try_into().ok()? });
        }
        rows = rest;
    }
    Some(rows)
}

/// The log, of which a crash can have left the last entry unfinished.
fn read_log(mut raw: &[u8], each: &mut impl FnMut(OldRecord)) -> Result<(), String> {
    while let Some((entry, digest, after)) = split_log_entry(raw) {
        if hash_with_context("git-bolt notebook wal frame v1", entry) != *digest {
            return Err("an entry is damaged, and what comes after it was not compared".to_owned());
        }
        let count = |at: usize| u64::from(u32::from_le_bytes(entry[at..at + 4].try_into().expect("4 bytes")));
        read_rows(&entry[16..], count(8), count(12), each).ok_or("an entry is damaged")?;
        raw = after;
    }
    if !raw.is_empty() {
        say("warning: the log of the Notebook of git-bolt 5 ends in half an entry, as after a crash. That one was not compared");
    }
    Ok(())
}

/// The first entry of a log, its digest, and the rest. `None` if it is cut short.
fn split_log_entry(raw: &[u8]) -> Option<(&[u8], &B3Digest, &[u8])> {
    let header = raw.first_chunk::<16>()?;
    let count = |at: usize| usize::try_from(u32::from_le_bytes(header[at..at + 4].try_into().ok()?)).ok();
    let rows = count(8)?.checked_mul(53)?.checked_add(count(12)?.checked_mul(65)?)?;
    let (entry, rest) = raw.split_at_checked(rows.checked_add(16)?)?;
    let (digest, rest) = rest.split_first_chunk::<32>()?;
    Some((entry, digest, rest))
}

fn read_lines(text: &str, each: &mut impl FnMut(OldRecord)) -> Result<(), String> {
    let (first, lines) = text.split_once('\n').unwrap_or((text, ""));
    if !first.trim_end_matches('\r').is_empty() {
        return Err("this version of the format is unknown".to_owned());
    }
    for (n, line) in lines.lines().enumerate().filter(|(_, line)| !line.is_empty() && !line.starts_with('#')) {
        each(parse_line(line).ok_or_else(|| format!("line {} is damaged", n + 2))?);
    }
    Ok(())
}

fn parse_line(line: &str) -> Option<OldRecord> {
    let mut parts = line.split('\t');
    let kind = ObjKind::from_bytes(parts.next()?.as_bytes()).ok()?;
    let (oid, digest) = (GitOid::from_hex_auto(parts.next()?).ok()?, decode_lower_hex::<32>(parts.next()?).ok()?);
    parts.next().is_none().then_some(OldRecord { oid, kind, commit_format: Format::H1, digest })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::TempDir;

    fn rows(kinds: &[u8]) -> Vec<u8> {
        kinds.iter().flat_map(|&kind| [vec![kind; 20], vec![kind], vec![kind + 100; 32]].concat()).collect()
    }

    fn log_entry(kinds: &[u8]) -> Vec<u8> {
        let mut entry = [b"GBWF\x01\0\0\0".to_vec(), (kinds.len() as u32).to_le_bytes().to_vec(), vec![0; 4], rows(kinds)].concat();
        let digest = hash_with_context("git-bolt notebook wal frame v1", &entry);
        entry.extend_from_slice(&digest);
        entry
    }

    #[test]
    fn every_file_of_the_old_notebook_is_read_and_damaged_ones_are_named() {
        let dir = TempDir::create("book-v5").unwrap();
        let found = || {
            let mut found = Vec::new();
            let wrong = for_each_record(dir.path(), |r| found.push((r.oid.as_bytes()[0], r.kind, r.commit_format, r.digest[0])));
            (found, wrong)
        };
        assert!(!exists_at(dir.path()));
        let shard = [b"GBNB\x02\0\0\0".to_vec(), 2u64.to_le_bytes().to_vec(), 0u64.to_le_bytes().to_vec(), rows(&[1, 4])].concat();
        fs::write(dir.path().join("01.nb"), &shard).unwrap();
        let (id, digest) = ("0a".repeat(20), "0b".repeat(32));
        fs::write(dir.path().join("0a.tsv"), format!("# git-bolt-notebook-v1\r\n\n# note\ncommit\t{id}\t{digest}\r\n")).unwrap();
        fs::write(dir.path().join("wal.nb"), [log_entry(&[2]), log_entry(&[3])].concat()).unwrap();
        fs::write(dir.path().join("notes.txt"), "not ours").unwrap();
        fs::create_dir(dir.path().join("evidence")).unwrap();
        assert!(exists_at(dir.path()));
        let (v3, h1) = (Format::V3, Format::H1);
        let all = [
            (1, ObjKind::Blob, v3, 101),
            (4, ObjKind::Commit, h1, 104),
            (10, ObjKind::Commit, h1, 11),
            (2, ObjKind::Tree, v3, 102),
            (3, ObjKind::Commit, v3, 103),
        ];
        assert_eq!(found(), (all.to_vec(), Vec::new()));

        fs::write(dir.path().join("01.nb"), &shard[..shard.len() - 1]).unwrap();
        let log = [log_entry(&[2]), log_entry(&[3])].concat();
        let changed = |at: usize| [&log[..at], &[log[at] ^ 1], &log[at + 1..]].concat();
        // Every byte of the last entry can be the one at which the power failed.
        for (log, is_damaged) in (log.len() / 2..log.len()).map(|len| (log[..len].to_vec(), false)).chain([(changed(log.len() - 40), true)]) {
            fs::write(dir.path().join("wal.nb"), log).unwrap();
            let (records, wrong) = found();
            assert_eq!(records, all[2..4]);
            assert!(wrong[0].contains("01.nb: it is cut short") && wrong.len() == 1 + usize::from(is_damaged), "{wrong:?}");
            assert!(!is_damaged || wrong[1].contains("wal.nb: an entry is damaged, and what comes after it was not compared"), "{wrong:?}");
        }
    }
}
