//! Git hook handlers (`post-commit`, `post-merge`, `post-rewrite`, `reference-transaction`)
//! and batched reference-transaction verification.

use super::{
    MissingPolicy, bolt_notebook_enabled, enforce_missing_policy, hook_disabled, load_missing_policy, load_resign_enabled, matched_ignore_path_for_repo,
    open_repo_for_hook, read_hook_stdin,
};
use crate::cache::Scope;
use crate::canonical::{ContextKeys, sanitize_for_tty};
use crate::chain::{DigestCache, StampOutcome, VerifySession, parse_commit_oid, stamp_commit_in_cache, verify_ref_commit_in_session};
use crate::error::{BoltError, FailureKind};
use crate::evidence;
use crate::git::{GitOid, GitRepo, ObjKind, ObjectFormat};
use crate::hex::{CommitDigestPin, extract_digest_pin_from_refname, to_hex};
use crate::notebook::{HookMerge, Notebook};
use std::env;

fn stamp_head(repo: &mut GitRepo, head_oid: GitOid) -> Result<(), BoltError> {
    let resign_enabled = load_resign_enabled(repo).map_err(BoltError::policy)?;
    let mut cache = DigestCache::for_hook(repo, Scope::Storage, true);
    let outcome = stamp_commit_in_cache(repo, &head_oid, &mut cache, resign_enabled)?;
    let (new_oid, b3_commit, b31, resigned) = match outcome {
        StampOutcome::Unchanged => return Ok(()),
        StampOutcome::SkippedSigned => {
            let oid_hex = head_oid.to_hex();
            eprintln!("git-bolt: skipped signed commit {} (bolt.resign=false; existing signature preserved)", &oid_hex[..7]);
            return Ok(());
        }
        StampOutcome::ResignFailed(reason) => {
            let oid_hex = head_oid.to_hex();
            eprintln!(
                "git-bolt: warning: could not re-sign commit {} ({}); kept original signed commit and its headers (set `git config bolt.resign false` to disable)",
                &oid_hex[..7],
                sanitize_for_tty(&reason)
            );
            return Ok(());
        }
        StampOutcome::Stamped { new_oid, b3_commit, b31, resigned } => (new_oid, b3_commit, b31, resigned),
    };
    let target_ref = repo.head_symref().map_err(BoltError::policy)?.unwrap_or_else(|| "HEAD".to_owned());
    if let Some(pin) = extract_digest_pin_from_refname(&target_ref).map_err(BoltError::policy)? {
        let mismatch = match pin {
            CommitDigestPin::B31(exp) if exp != b31 => Some(format!("b3:{} (stamped commit has b3:{})", exp.to_crockford(), b31.to_crockford())),
            CommitDigestPin::H3(exp) => {
                let got = crate::chain::verify_commit_v3_frozen(repo, &ContextKeys::new(), &new_oid, true).ok().map(|f| f.digest);
                if got != Some(exp) {
                    Some(format!(
                        "frozen v3 b3:{} (stamped commit has {})",
                        exp.to_crockford(),
                        got.map_or_else(|| "<unavailable>".to_owned(), |d| format!("b3:{}", d.to_crockford()))
                    ))
                } else {
                    None
                }
            }
            CommitDigestPin::LegacyH1(exp) if exp != b3_commit => Some(format!("blake3:{} (stamped commit has blake3:{})", to_hex(&exp), to_hex(&b3_commit))),
            _ => None,
        };
        if let Some(detail) = mismatch {
            return Err(BoltError::stated_digest(format!(
                "ref {} pins BLAKE3 digest {detail} (refusing to overwrite pinned ref)",
                sanitize_for_tty(&target_ref)
            )));
        }
    }
    let out = repo
        .cmd()
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .args(["update-ref", "--no-deref", "-m", "git-bolt: add BLAKE3 commit links", &target_ref, &new_oid.to_hex(), &head_oid.to_hex()])
        .output()
        .map_err(|e| BoltError::policy(format!("git update-ref: {e}")))?;
    if !out.status.success() {
        return Err(BoltError::policy(format!(
            "update-ref after adding BLAKE3 links failed: {}",
            sanitize_for_tty(String::from_utf8_lossy(&out.stderr).trim())
        )));
    }
    cache.persist_stamp();
    let oid_hex = new_oid.to_hex();
    let suffix = if resigned { ", re-signed" } else { "" };
    eprintln!("git-bolt: b3:{} ({} {}{suffix})", b31.to_crockford(), repo.object_format.as_str(), &oid_hex[..7]);
    Ok(())
}

fn head_on_remote(repo: &GitRepo, head_hex: &str) -> Result<bool, BoltError> {
    let on_remote = repo.run_output(["for-each-ref", "--contains", head_hex, "refs/remotes/"]).map_err(BoltError::policy)?;
    if !on_remote.status.success() {
        return Err(BoltError::policy(format!("git for-each-ref --contains failed: {}", String::from_utf8_lossy(&on_remote.stderr).trim())));
    }
    Ok(!on_remote.stdout.is_empty())
}

pub fn run_post_commit_hook() -> Result<(), BoltError> {
    if hook_disabled() {
        return Ok(());
    }
    // Honor Git's `GIT_DIR` in hook context (matching `reference-transaction`) so commits in
    // detached `--git-dir`/`--work-tree` repositories (e.g., bare dotfiles repos) stamp the
    // target repository and never rewrite an unrelated enclosing checkout.
    let mut repo = open_repo_for_hook()?;
    if matched_ignore_path_for_repo(&repo).map_err(BoltError::policy)?.is_some() {
        return Ok(());
    }
    let head_oid = repo.rev_parse_oid("HEAD").map_err(BoltError::policy)?;
    stamp_head(&mut repo, head_oid)
}

pub fn run_post_merge_hook() -> Result<(), BoltError> {
    if hook_disabled() || env::args().nth(2).as_deref() == Some("1") {
        return Ok(());
    }
    let mut repo = open_repo_for_hook()?;
    if matched_ignore_path_for_repo(&repo).map_err(BoltError::policy)?.is_some() {
        return Ok(());
    }
    let head_oid = repo.rev_parse_oid("HEAD").map_err(BoltError::policy)?;
    let (kind, raw) = repo.read_object_oid(&head_oid).map_err(|e| BoltError::policy(e.message))?;
    if kind != ObjKind::Commit {
        return Ok(());
    }
    let parsed = parse_commit_oid(raw, repo.object_format)?;
    if parsed.parents.len() < 2 {
        return Ok(());
    }
    let reflog = repo.run_output(["log", "-g", "-1", "--format=%gs", "HEAD"]).map_err(BoltError::policy)?;
    // Require positive reflog evidence of a freshly created local merge commit so disabled
    // reflogs cannot fail open and rewrite (or re-sign) a fast-forwarded foreign merge commit.
    let reflog_subj = String::from_utf8_lossy(&reflog.stdout);
    let head_hex = head_oid.to_hex();
    if !reflog.status.success() || !reflog_subj.contains(": Merge made by ") {
        if reflog.status.success() && reflog_subj.trim().is_empty() && !head_on_remote(&repo, &head_hex)? {
            eprintln!("git-bolt: skipped merge commit {} (reflog unavailable; enable core.logAllRefUpdates to stamp merges automatically)", &head_hex[..7]);
        }
        return Ok(());
    }
    if head_on_remote(&repo, &head_hex)? {
        return Ok(());
    }
    stamp_head(&mut repo, head_oid)
}

pub fn run_post_rewrite_hook() -> Result<(), BoltError> {
    if hook_disabled() {
        return Ok(());
    }
    let stdin_bytes = read_hook_stdin().map_err(BoltError::policy)?;
    let text = std::str::from_utf8(&stdin_bytes).map_err(|_| BoltError::policy("post-rewrite stdin is not valid UTF-8"))?;
    let mut repo = open_repo_for_hook()?;
    if matched_ignore_path_for_repo(&repo).map_err(BoltError::policy)?.is_some() {
        return Ok(());
    }
    let head_oid = repo.rev_parse_oid("HEAD").map_err(BoltError::policy)?;
    let head_hex = head_oid.to_hex();
    // Require old != new so unchanged fast-forwarded picks (`git rebase -x` / `-r`)
    // are never rewritten, and skip commits already published on a remote.
    let rewritten = text.lines().any(|line| {
        let mut parts = line.split(' ');
        matches!((parts.next(), parts.next()), (Some(old), Some(new)) if new == head_hex && old != new)
    });
    if !rewritten || head_on_remote(&repo, &head_hex)? {
        return Ok(());
    }
    stamp_head(&mut repo, head_oid)
}

/// Format-independent target of a Git `reference-transaction` update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefTarget {
    Delete,
    Object(GitOid),
    Symbolic(Vec<u8>),
}

/// Format-independent record from a Git `reference-transaction` hook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefUpdate {
    pub refname: String,
    pub old_target: RefTarget,
    pub target: RefTarget,
}

/// True for non-bare local branch and operational refs (`HEAD`, `refs/heads/*`,
/// `refs/stash`, `refs/notes/*`, `refs/bisect/*`, `refs/rewritten/*`, `refs/jj/*`, `*_HEAD`, `AUTO_MERGE`)
/// that Git or Jujutsu updates locally without incoming remote commits; these are still verified for
/// BLAKE3 tampering and `+blake3-` ref pins, but are exempt from `bolt.missing` rejection.
fn is_local_operational_ref(is_bare: bool, refname: &str) -> bool {
    if is_bare {
        return false;
    }
    matches!(refname, "HEAD" | "AUTO_MERGE" | "refs/stash")
        || (refname.ends_with("_HEAD") && !refname.contains('/'))
        || refname.starts_with("refs/heads/")
        || refname.starts_with("refs/notes/")
        || refname.starts_with("refs/bisect/")
        || refname.starts_with("refs/rewritten/")
        || refname.starts_with("refs/jj/")
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_single_ref_located(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    refname: &str,
    new_oid: &GitOid,
    missing_policy: MissingPolicy,
    compute_plain_digest: bool,
    session: &mut VerifySession,
    warn: impl FnOnce(String),
) -> Result<Option<bool>, (BoltError, GitOid)> {
    let safe_ref = sanitize_for_tty(refname);
    let is_local_ref = is_local_operational_ref(repo.is_bare, refname);

    let (kind, commit_oid, tree_pin, b3_pin) = crate::anchor::peel_ref_with_anchors(repo, refname, new_oid, true).map_err(|e| (e, *new_oid))?;
    if kind != ObjKind::Commit {
        if b3_pin.is_some() || tree_pin.is_some() {
            return Err((
                BoltError::policy(format!("ref {safe_ref} pins a BLAKE3 commit digest but expected commit or tag, got {}", kind.as_str())),
                commit_oid,
            ));
        }
        session.standalone(repo, ctx, kind, &commit_oid).map_err(|e| (e.prefix(format_args!("ref {safe_ref}")), commit_oid))?;
        return Ok(None);
    }

    if let Some(exp_tree) = tree_pin {
        let actual_tree =
            session.anchored_tree_for(repo, ctx, &commit_oid, exp_tree).map_err(|e| (BoltError::from(e).prefix(format_args!("ref {safe_ref}")), commit_oid))?;
        if actual_tree != *exp_tree.as_bytes() {
            let got_disp = exp_tree.profile().format_digest(&actual_tree);
            return Err((BoltError::stated_digest(format!("ref {safe_ref}: Bolt-Tree expected {}, got {got_disp}", exp_tree.display())), commit_oid));
        }
    }

    // Always verify reachable carrying ancestors even when a local ref's tip is plain
    // under `bolt.missing=ignore`. A Notebook record is not a stopping point for the walk.
    let report = verify_ref_commit_in_session(repo, ctx, &safe_ref, &commit_oid, b3_pin, compute_plain_digest, session).map_err(|e| (e, commit_oid))?;

    if !report.tip_carries_lines() && !is_local_ref {
        if let Some(links) = session.links(&commit_oid)
            && links.records > 0
        {
            let why = if links.current { "current v3 record has incomplete coverage" } else { "copied v3 observations do not fully cover this tip" };
            match missing_policy {
                MissingPolicy::Ignore => {}
                MissingPolicy::Warn => warn(format!("ref {safe_ref}: {why}")),
                MissingPolicy::Error => return Err((BoltError::policy(format!("ref {safe_ref}: {why} (bolt.missing=error)")), commit_oid)),
            }
        } else if let Some(warning) = enforce_missing_policy(missing_policy, refname).map_err(|e| (BoltError::policy(e), commit_oid))? {
            warn(warning);
        }
    }
    Ok(Some(report.tip_carries_lines()))
}

/// Verify a single ref pointing to `new_oid`, enforcing optional `+blake3-` / `Bolt-Tree:` /
/// `Bolt-Commit:` pins and `missing_policy`.
/// Returns `Ok(Some(tip_carries_lines))` for commit/commit-tag targets, or `Ok(None)` for unpinned non-commits.
pub fn verify_single_ref(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    refname: &str,
    new_oid: &GitOid,
    missing_policy: MissingPolicy,
    session: &mut VerifySession,
) -> Result<Option<bool>, BoltError> {
    verify_single_ref_located(repo, ctx, refname, new_oid, missing_policy, false, session, print_warning).map_err(|(e, _)| e)
}

pub(super) fn print_warning(warning: String) {
    eprintln!("git-bolt: warning: {warning}");
}

/// Verify a batch of incoming ref updates under BLAKE3 chain integrity, `bolt.missing` policy,
/// optional `+blake3-<64>` / `Bolt-Tree:` / `Bolt-Commit:` pins, and local Notebook recording.
pub fn verify_ref_batch(repo: &mut GitRepo, updates: &[RefUpdate]) -> Result<(), BoltError> {
    if updates.is_empty() {
        return Ok(());
    }
    if !updates.iter().any(|u| u.target != u.old_target && !crate::index::is_index_ref(&u.refname) && matches!(u.target, RefTarget::Object(_))) {
        return check_updates(repo, updates, MissingPolicy::Ignore, false, &mut VerifySession::new(true), print_warning).map_err(|(e, _)| e);
    }
    let missing_policy = load_missing_policy(repo).map_err(BoltError::policy)?;
    let record_notebook = bolt_notebook_enabled(repo).map_err(BoltError::policy)?;
    let nb_path = if record_notebook { Some(Notebook::default_path().map_err(BoltError::policy)?) } else { None };
    if let Some(path) = &nb_path {
        evidence::check_watched_in_repo(repo, path, false)?;
    }
    let scope = if record_notebook { Scope::Notebook } else { Scope::Storage };
    for reuse in [true, false] {
        repo.reset_batch();
        let mut session = VerifySession::hook(repo, scope, reuse);
        let mut warnings = Vec::new();
        if let Err((err, oids)) = check_updates(repo, updates, missing_policy, record_notebook, &mut session, |w| warnings.push(w)) {
            if let Some(path) = &nb_path
                && err.kind() == FailureKind::StatedDigest
            {
                let expanded: Vec<GitOid> = oids.into_iter().flat_map(|o| evidence::commit_and_root_tree_oids(repo, o)).collect();
                return Err(evidence::capture_disagreeing_objects(repo, path, err, &expanded, false));
            }
            return Err(err);
        }
        let memo = session.into_cache();
        // Do not omit an object that could resolve a detached observation.
        // Retry only a tentative success, never an actual verification error.
        if memo.needs_replay() {
            continue;
        }
        let obs: Vec<_> = if record_notebook { memo.iter_computed_digests().collect() } else { Vec::new() };
        let legacy_h1 = if record_notebook { memo.computed_legacy_h1_commits() } else { std::collections::HashMap::new() };
        if let Some((f, facts, claim_sets)) = memo.into_hook() {
            if !record_notebook {
                if !f.current() {
                    continue;
                }
                let _ = f.publish(None, facts.into_iter(), claim_sets);
            } else if f.prior.is_some() || !obs.is_empty() {
                let path = nb_path.as_deref().expect("notebook path resolved above");
                let receipt = match Notebook::merge_frontier_with_oids(path, &obs, &legacy_h1, f.prior, || f.current()) {
                    Ok(r) => r,
                    Err(fail) => {
                        let oids: Vec<GitOid> = fail.oids.into_iter().collect();
                        return Err(evidence::capture_disagreeing_objects(repo, path, fail.err, &oids, false));
                    }
                };
                drop(obs);
                match receipt {
                    HookMerge::Recheck => continue,
                    HookMerge::Accepted(mark) => {
                        let _ = f.publish(mark, facts.into_iter(), claim_sets);
                    }
                }
            } else if !f.current() {
                continue;
            }
        } else if !obs.is_empty() {
            let path = nb_path.as_deref().expect("notebook path resolved above");
            if let Err(fail) = Notebook::merge_frontier_with_oids(path, &obs, &legacy_h1, None, || true) {
                let oids: Vec<GitOid> = fail.oids.into_iter().collect();
                return Err(evidence::capture_disagreeing_objects(repo, path, fail.err, &oids, false));
            }
        }
        warnings.into_iter().for_each(print_warning);
        return Ok(());
    }
    Err(BoltError::policy("object store changed during verification; retry the ref update"))
}

fn check_updates(
    repo: &mut GitRepo,
    updates: &[RefUpdate],
    missing_policy: MissingPolicy,
    record_notebook: bool,
    session: &mut VerifySession,
    mut warn: impl FnMut(String),
) -> Result<(), (BoltError, Vec<GitOid>)> {
    let ctx = ContextKeys::new();

    for u in updates {
        if u.old_target == u.target {
            continue;
        }
        if crate::index::is_index_ref(&u.refname) {
            if matches!(u.target, RefTarget::Symbolic(_)) {
                return Err((BoltError::policy(format!("{} must be a direct ref and cannot be symbolic", crate::index::INDEX_REF)), Vec::new()));
            }
            continue;
        }
        let new_oid = match &u.target {
            RefTarget::Delete => continue,
            RefTarget::Symbolic(sym) => {
                let targets_index = sym == crate::index::INDEX_REF.as_bytes()
                    || match std::str::from_utf8(sym) {
                        Ok(s) => repo.symref_chain_targets(s, crate::index::is_index_ref).map_err(|e| (BoltError::policy(e), Vec::new()))?,
                        Err(_) => false,
                    };
                if targets_index {
                    return Err((
                        BoltError::policy(format!("ref {} cannot symbolically target {}", sanitize_for_tty(&u.refname), crate::index::INDEX_REF)),
                        Vec::new(),
                    ));
                }
                if extract_digest_pin_from_refname(&u.refname).map_err(|e| (BoltError::policy(e), Vec::new()))?.is_some() {
                    return Err((BoltError::policy(format!("pinned ref {} cannot target a symbolic ref", sanitize_for_tty(&u.refname))), Vec::new()));
                }
                continue;
            }
            RefTarget::Object(oid) => *oid,
        };
        if let Err((err, target)) = verify_single_ref_located(repo, &ctx, &u.refname, &new_oid, missing_policy, record_notebook, session, &mut warn) {
            return Err((err, vec![target]));
        }
    }
    Ok(())
}

fn parse_ref_tx_token(tok_b: &[u8], label: &str, detected: &mut Option<ObjectFormat>) -> Result<RefTarget, String> {
    if let Some(sym) = tok_b.strip_prefix(b"ref:") {
        if sym.is_empty() {
            return Err(format!("malformed reference-transaction {label}: empty symbolic target"));
        }
        return Ok(RefTarget::Symbolic(sym.to_vec()));
    }
    let tok = std::str::from_utf8(tok_b).map_err(|_| format!("malformed reference-transaction {label}: non-UTF-8"))?;
    let oid = GitOid::from_hex_auto(tok).map_err(|e| format!("malformed reference-transaction {label} {tok:?}: {e}"))?;
    let fmt = oid.format();
    if let Some(exp) = *detected
        && fmt != exp
    {
        return Err(format!("malformed reference-transaction {label} {tok:?}: expected {} ({} hex chars), got {}", exp.as_str(), exp.hex_len(), fmt.as_str()));
    }
    if detected.is_none() {
        *detected = Some(fmt);
    }
    Ok(if oid.is_zero() { RefTarget::Delete } else { RefTarget::Object(oid) })
}

/// Strictly parse Git `reference-transaction` stdin lines on exact ASCII spaces (`0x20`),
/// supporting both SHA-1 (40-hex) and SHA-256 (64-hex) repositories.
pub fn parse_ref_transaction_lines(stdin_bytes: &[u8], expected: Option<ObjectFormat>) -> Result<(Vec<RefUpdate>, Option<ObjectFormat>), String> {
    if stdin_bytes.is_empty() {
        return Ok((Vec::new(), None));
    }
    let trimmed = stdin_bytes.strip_suffix(b"\n").unwrap_or(stdin_bytes);
    let mut updates = Vec::new();
    let mut detected_fmt = expected;
    for line in trimmed.split(|&b| b == b'\n') {
        if line.is_empty() {
            return Err("malformed reference-transaction record: empty line".into());
        }
        let Some(first_sp) = line.iter().position(|&b| b == b' ') else {
            return Err("malformed reference-transaction record: missing first ASCII space".into());
        };
        let old_b = &line[..first_sp];
        let rest = &line[first_sp + 1..];
        let Some(second_sp) = rest.iter().position(|&b| b == b' ') else {
            return Err("malformed reference-transaction record: missing second ASCII space".into());
        };
        let new_b = &rest[..second_sp];
        let refname_b = &rest[second_sp + 1..];
        if refname_b.is_empty() || refname_b.contains(&b' ') {
            return Err("malformed reference-transaction record: invalid refname".into());
        }
        let old_target = parse_ref_tx_token(old_b, "old ID", &mut detected_fmt)?;
        let target = parse_ref_tx_token(new_b, "new ID", &mut detected_fmt)?;
        // Git refnames are byte strings; decode lossily if non-UTF-8 so valid
        // non-UTF-8 refnames cannot abort transactions while ASCII hex OIDs
        // remain strictly validated.
        let refname = String::from_utf8_lossy(refname_b).into_owned();
        updates.push(RefUpdate { refname, old_target, target });
    }
    Ok((updates, detected_fmt))
}

fn check_tx_format(detected_fmt: Option<ObjectFormat>, repo: &GitRepo) -> Result<(), BoltError> {
    if let Some(fmt) = detected_fmt
        && fmt != repo.object_format
    {
        return Err(BoltError::policy(format!(
            "reference-transaction OID format {} does not match repository object format {}",
            fmt.as_str(),
            repo.object_format.as_str()
        )));
    }
    Ok(())
}

pub fn run_reference_transaction_hook(phase: &str) -> Result<(), BoltError> {
    if hook_disabled() {
        return Ok(());
    }
    // Audit I3: Fail closed on missing or unrecognized phase arguments so miswired hooks do not
    // silently bypass verification. Git 2.54+ also passes `preparing` before `prepared`.
    match phase {
        "prepared" => {}
        "preparing" | "committed" | "aborted" => return Ok(()),
        other => {
            return Err(BoltError::policy(format!(
                "reference-transaction hook requires phase argument ('preparing', 'prepared', 'committed', or 'aborted'), got {other:?}"
            )));
        }
    }
    let stdin_bytes = read_hook_stdin().map_err(BoltError::policy)?;
    let (updates, detected_fmt) = parse_ref_transaction_lines(&stdin_bytes, None).map_err(BoltError::policy)?;
    // Determine whether this transaction MUST open an existing repository (any non-index object
    // update or any obviously pinned/index symbolic ref) vs. a plain symbolic update that may
    // occur during `git init` before `.git/HEAD` exists yet.
    let must_open_repo = updates.iter().any(|u| {
        (!crate::index::is_index_ref(&u.refname) && matches!(u.target, RefTarget::Object(_)))
            || matches!(
                &u.target,
                RefTarget::Symbolic(sym)
                    if u.refname.contains(crate::hex::B3_PREFIX)
                        || u.refname.contains(crate::hex::BLAKE3_PREFIX)
                        || sym == crate::index::INDEX_REF.as_bytes()
                        || crate::index::is_index_ref(&u.refname)
            )
    });
    let has_any_symref = updates.iter().any(|u| matches!(u.target, RefTarget::Symbolic(_)));
    if !must_open_repo && !has_any_symref {
        if detected_fmt.is_some()
            && let Ok(repo) = open_repo_for_hook()
        {
            check_tx_format(detected_fmt, &repo)?;
        }
        return Ok(());
    }
    let mut repo = match open_repo_for_hook() {
        Ok(r) => r,
        Err(_) if !must_open_repo => return Ok(()),
        Err(e) => return Err(e),
    };
    if matched_ignore_path_for_repo(&repo).map_err(BoltError::policy)?.is_some() {
        return Ok(());
    }
    check_tx_format(detected_fmt, &repo)?;
    verify_ref_batch(&mut repo, &updates)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ref_tx_lines_accepts_non_utf8_refname() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"0000000000000000000000000000000000000000 ");
        raw.extend_from_slice(b"1111111111111111111111111111111111111111 ");
        raw.extend_from_slice(b"refs/heads/bad-\xff-utf8\n");
        let (updates, fmt) = parse_ref_transaction_lines(&raw, None).expect("non-UTF-8 refname must parse");
        assert_eq!(fmt, Some(ObjectFormat::Sha1));
        assert_eq!(updates.len(), 1);
        assert!(updates[0].refname.starts_with("refs/heads/bad-"));
    }
}
