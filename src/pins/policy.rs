//! The two files in `.bolt/` (`SPEC.md §7`): `policy`, which people write, and `pins.lock`, which
//! `git bolt lock` writes.

use crate::digest::{Digest, Format, Scope};
use crate::fsutil::{Durable, parent_or_dot, read_text_file, refuse_symlink, write_whole};
use crate::git::GitOid;
use crate::text::sanitize_for_tty;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

pub const POLICY_PATH: &str = ".bolt/policy";
pub const LOCKFILE_PATH: &str = ".bolt/pins.lock";

const POLICY_HEADER: &str = "# git-bolt-policy-v2";
const LOCKFILE_HEADER: &str = "# git-bolt-pins-v4";
/// The first line shows the format of the digests. Only the current one is written.
const LOCKFILE_HEADERS: [(&str, Format); 3] = [(LOCKFILE_HEADER, Format::B31), ("# git-bolt-pins-v3", Format::V3), ("# git-bolt-pins-v2", Format::H1)];

/// The only white space in a policy. Rust's `trim` would take more, such as a no-break space.
const BLANK: [char; 2] = [' ', '\t'];

/// Reads `owner/name`, the name of a repository on GitHub, which is the same in uppercase and lowercase.
pub fn repo_name(text: &str) -> Result<String, String> {
    let is_part = |part: &str| {
        !matches!(part, "" | "." | "..") && !part.starts_with('-') && part.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    };
    match text.split_once('/') {
        Some((owner, name)) if is_part(owner) && is_part(name) => Ok(text.to_ascii_lowercase()),
        _ => Err(format!("expected <owner>/<name>, not {:?}", sanitize_for_tty(text))),
    }
}

/// What `.bolt/policy` asks for. Without that file, every action needs a row in the lockfile.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// `unlisted = ignore`
    pub ignore_unlisted: bool,
    pub pins: BTreeMap<String, Scope>,
    pub signed_tags: BTreeMap<String, Scope>,
}

/// The digest of an action, and what it covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub scope: Scope,
    pub digest: Digest,
}

/// The rows of a lockfile, by repository and ID.
pub type Lockfile = BTreeMap<(String, GitOid), Row>;

/// What the policy and the lockfile ask of an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Asked {
    /// The lockfile has to have a row for it, with at least this scope.
    pub(super) row: Option<Scope>,
    /// A signed tag has to state a digest of this scope.
    pub(super) signed_tag: Option<Scope>,
}

impl Policy {
    pub(super) fn asks(&self, repo: &str, lockfile: &Lockfile) -> Asked {
        let (pin, signed_tag) = (self.pins.get(repo).copied(), self.signed_tags.get(repo).copied());
        let without_rule = signed_tag.is_none() && (!self.ignore_unlisted || lockfile.keys().any(|(locked, _)| locked == repo));
        Asked { row: pin.or(without_rule.then_some(Scope::Tree)), signed_tag }
    }
}

/// Reads the first line with `header`, and the others with `line`, without those that are empty or a
/// comment.
fn read_lines<H: Copy>(path: &Path, header: impl Fn(&str) -> Result<H, String>, mut line: impl FnMut(H, &str) -> Result<(), String>) -> Result<(), String> {
    let text = read_text_file(path)?;
    let blame = |n: usize, why: String| format!("{}:{}: {why}", path.display(), n + 1);
    let mut lines = text.split('\n').map(|text| text.strip_suffix('\r').unwrap_or(text)).enumerate();
    let first = header(lines.next().map_or("", |(_, text)| text)).map_err(|why| blame(0, why))?;
    for (n, text) in lines.filter(|(_, text)| !text.is_empty() && !text.starts_with('#')) {
        line(first, text).map_err(|why| blame(n, why))?;
    }
    Ok(())
}

pub fn parse_policy(path: &Path) -> Result<Policy, String> {
    let mut policy = Policy::default();
    let mut unlisted = false;
    let header = |line: &str| if line == POLICY_HEADER { Ok(()) } else { Err(format!("the first line has to be `{POLICY_HEADER}`")) };
    read_lines(path, header, |(), line| {
        let line = line.trim_matches(BLANK);
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
        }
        if let Some((what, value)) = line.split_once('=').filter(|(what, _)| what.trim_end_matches(BLANK) == "unlisted") {
            policy.ignore_unlisted = match value.trim_start_matches(BLANK) {
                "error" => false,
                "ignore" => true,
                _ => return Err(format!("`{what}=` has to be `error` or `ignore`")),
            };
            return if std::mem::replace(&mut unlisted, true) { Err("a second line with `unlisted`".to_owned()) } else { Ok(()) };
        }
        let words: Vec<&str> = line.split(BLANK).filter(|word| !word.is_empty()).collect();
        let (kind, repo, scope) = match words[..] {
            [kind @ ("pin" | "signed-tag"), repo] => (kind, repo, Scope::Tree),
            [kind @ ("pin" | "signed-tag"), repo, scope] => (kind, repo, scope.parse()?),
            _ => {
                return Err(
                    "expected `pin` or `signed-tag`, then <owner>/<name>, and then `tree`, `commit` or nothing; or `unlisted = error|ignore`".to_owned()
                );
            }
        };
        let rules = if kind == "pin" { &mut policy.pins } else { &mut policy.signed_tags };
        if rules.insert(repo_name(repo)?, scope).is_some() { Err(format!("a second `{kind}` rule for {repo}")) } else { Ok(()) }
    })?;
    Ok(policy)
}

pub fn parse_lockfile(path: &Path) -> Result<Lockfile, String> {
    let mut rows = Lockfile::new();
    let header = |line: &str| {
        let known = LOCKFILE_HEADERS.iter().find(|(header, _)| *header == line);
        known.map(|(_, format)| *format).ok_or_else(|| format!("the first line has to be `{LOCKFILE_HEADER}`"))
    };
    read_lines(path, header, |format, line| {
        let (key, row) = parse_row(line, format)?;
        match rows.insert(key, row) {
            Some(other) if other != row => Err("another row says something else about the same action".to_owned()),
            _ => Ok(()),
        }
    })?;
    Ok(rows)
}

fn parse_row(line: &str, format: Format) -> Result<((String, GitOid), Row), String> {
    let columns: Vec<&str> = line.split('\t').collect();
    let (repo, id, scope, digest) = match (&columns[..], format) {
        ([repo, id, scope, digest], Format::B31) => (repo, id, *scope, *digest),
        // Before version 6, the last two were one.
        ([repo, id, last], Format::V3 | Format::H1) => {
            let (scope, digest) = last.split_once(':').ok_or("expected `tree:` or `commit:` before the digest")?;
            (repo, id, scope, digest)
        }
        _ => return Err("expected <owner>/<name>, an ID, `tree` or `commit`, and a digest, with one tab between them".to_owned()),
    };
    let digest: Digest = digest.parse()?;
    if digest.format != format {
        return Err(format!("{digest} is a digest of another version than the first line says"));
    }
    Ok(((repo_name(repo)?, GitOid::from_hex_auto(id)?), Row { scope: scope.parse()?, digest }))
}

pub fn write_lockfile(path: &Path, rows: &Lockfile) -> Result<(), String> {
    let dir = parent_or_dot(path);
    refuse_symlink(dir)?;
    fs::create_dir_all(dir).map_err(|e| format!("create directory {}: {e}", dir.display()))?;
    let lines: String = rows.iter().map(|((repo, id), row)| format!("{repo}\t{}\t{}\t{}\n", id.to_hex(), row.scope.as_str(), row.digest)).collect();
    write_whole(path, None, Durable::Yes, |file| write!(file, "{LOCKFILE_HEADER}\n{lines}").map_err(|e| format!("write {}: {e}", path.display())))
}
