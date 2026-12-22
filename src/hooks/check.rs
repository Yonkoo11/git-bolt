//! `git bolt check` and `git bolt id`: one commit with its history.

use crate::chain::{CommitReport, Stamp, Verifier};
use crate::digest::{B3Digest, Digest, Format, Scope};
use crate::error::BoltError;
use crate::git::{GitRepo, ObjKind};
use crate::tag::{By, Peeled, Stated, peel};
use crate::text::{count, json_string, sanitize_for_tty};

/// Follows a revision to a commit.
fn resolve(verifier: &mut Verifier<'_>, rev: &str) -> Result<Peeled, BoltError> {
    let name = verifier.repo.resolve_full_refname(rev).map_err(BoltError::policy)?.unwrap_or_else(|| rev.to_owned());
    let oid = verifier.repo.rev_parse(rev).map_err(BoltError::policy)?;
    let peeled = peel(verifier, &name, &oid)?;
    if peeled.kind != ObjKind::Commit {
        return Err(BoltError::policy(format!("{} leads to a {}, not to a commit", sanitize_for_tty(rev), peeled.kind.as_str())));
    }
    Ok(peeled)
}

/// A commit in which nothing is wrong.
pub struct Checked {
    pub report: CommitReport,
    /// What was stated about it, and is right.
    stated: Vec<Stated>,
}

/// Verifies a commit with its history, everything that is stated about it on the way from `rev`, and
/// that it has the `expected` digests.
pub fn check_revision(repo: &mut GitRepo, rev: &str, expected: &[Digest], allow_shallow: bool) -> Result<Checked, BoltError> {
    let mut verifier = Verifier::new(repo, allow_shallow);
    let peeled = resolve(&mut verifier, rev)?;
    let report = verifier.report(&peeled.oid)?;
    let mut stated = peeled.stated;
    stated.extend(expected.iter().map(|&digest| Stated { by: By::User, scope: Scope::Commit, digest, covered: false }));
    stated.iter().try_for_each(|stated| stated.check(&mut verifier, &peeled.oid))?;
    Ok(Checked { report, stated })
}

/// The digest of the commit that `rev` leads to, or of its files. What is stated about these on the
/// way there has to be right.
pub fn digest_of_revision(repo: &mut GitRepo, rev: &str, scope: Scope) -> Result<B3Digest, BoltError> {
    let mut verifier = Verifier::new(repo, true);
    let peeled = resolve(&mut verifier, rev)?;
    peeled.check(&mut verifier, scope)?;
    Ok(verifier.digest(&peeled.oid, scope, Format::B31)?)
}

/// What `git bolt check --json` prints. `error` is what else was asked for and is not so.
pub fn to_json(Checked { report, stated }: &Checked, error: Option<&BoltError>) -> String {
    let digest = |digest: Option<B3Digest>| digest.map_or_else(|| "null".to_owned(), |digest| json_string(&Digest::new(digest).to_string()));
    let list = |items: Vec<String>| format!("[{}]", items.join(", "));
    let fields = [
        ("commit", json_string(&report.commit.to_hex())),
        ("digest", digest(report.verified.digest)),
        ("files", digest(Some(report.files))),
        ("compared", list(stated.iter().map(|stated| json_string(stated.place())).collect())),
        ("stamp", json_string(report.verified.stamp.as_str())),
        ("other_stamps", list(report.other_stamps.iter().map(|name| json_string(name)).collect())),
        ("history_ends_at", report.verified.missing.map_or_else(|| "null".to_owned(), |at| json_string(&at.to_hex()))),
        ("submodules", report.submodules.to_string()),
        ("commits", report.commits.to_string()),
        ("stamped_commits", report.stamped.to_string()),
        ("error", error.map_or_else(|| "null".to_owned(), |e| json_string(e.message()))),
    ];
    let fields: Vec<String> = fields.iter().map(|(name, value)| format!("  \"{name}\": {value}")).collect();
    format!("{{\n{}\n}}", fields.join(",\n"))
}

/// What the digest of a commit was compared with.
fn compared(stated: &[Stated]) -> String {
    let by = |(format, rules): (Format, &str)| {
        let places: Vec<&str> = stated.iter().filter(|stated| stated.digest.format == format).map(Stated::place).collect();
        (!places.is_empty()).then(|| format!("{}: right{rules}", places.join(", ")))
    };
    let formats = [(Format::B31, ""), (Format::V3, ", by the rules of git-bolt 5"), (Format::H1, ", by the rules of git-bolt 1 to 4")];
    let all: Vec<String> = formats.into_iter().filter_map(by).collect();
    if all.is_empty() { "with nothing: no digest is stated for it here (`--expect` states one)".to_owned() } else { all.join("; ") }
}

/// What `git bolt check` prints.
pub fn describe(rev: &str, Checked { report, stated }: &Checked) -> String {
    let verified = &report.verified;
    let digest = verified.digest.map_or_else(|| "none, because a part of the history is missing here".to_owned(), |digest| Digest::new(digest).to_string());
    let history = verified.missing.map_or_else(|| "complete".to_owned(), |at| format!("the parents of {} are missing", at.to_hex()));
    let stamp = match verified.stamp {
        Stamp::Verified => "complete and right",
        Stamp::Partial => "right as far as it can be checked: a part of the history is missing",
        Stamp::Copied => "for other files or parents than those of this commit",
        Stamp::None => "none",
    };
    let others: Vec<String> = report.other_stamps.iter().map(|name| sanitize_for_tty(name)).collect();
    let others = if others.is_empty() { String::new() } else { format!("; in other formats, not checked: {}", others.join(", ")) };
    let mut lines = vec![
        format!("commit {} ({})", report.commit.to_hex(), sanitize_for_tty(rev)),
        format!("  digest:     {digest}"),
        format!("  compared:   {}", compared(stated)),
        format!("  history:    {history}; {}, {} with a complete stamp", count(report.commits, "commit"), report.stamped),
        format!("  stamp:      {stamp}{others}"),
    ];
    if report.submodules {
        lines.push("  submodules: covered by their Git IDs alone; each is a repository of its own to verify".to_owned());
    }
    lines.join("\n")
}
