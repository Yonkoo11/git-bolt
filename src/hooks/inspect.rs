//! Read-only inspection, `check`, `fsck`, and `coverage`.

use super::events::{print_warning, verify_single_ref_located};
use super::load_missing_policy;
use crate::canonical::{B3Digest, B31_PROFILE_ID, B31Digest, ContextKeys, sanitize_for_tty};
use crate::chain::{
    AncestryCoverageOid, ChainErrorKind, CommitmentStatus, LinkReport, LinkStatus, TreeCoverage, VerifyReportOid, VerifySession,
    inspect_commit_chain_in_session_oid, peel_to_commit_oid, verify_checked_out_submodules_oid_with_options, verify_commit_v3_frozen,
    verify_ref_commit_in_session,
};
use crate::error::BoltError;
use crate::evidence::EvidenceSink;
use crate::git::{GitRepo, ObjKind};
use crate::hex::{CommitDigestPin, agree, to_hex};

/// Check commit chain and `b31` links independently, preserving typed disagreement
/// vs. policy classification. Handles current `b31` (`+b3-`, v1 nibble) pins as well as
/// read-only frozen `5.0`/`5.1` (`+b3-`, v0 nibble) and legacy (`+blake3-`) ref/tag pins.
pub fn inspect_revision_links(
    repo: &mut GitRepo,
    rev: &str,
    expected_legacy_h1: Option<&B3Digest>,
    expected_b31: Option<&B31Digest>,
    no_shallow: bool,
    verify_submodules: bool,
) -> Result<(VerifyReportOid, Option<LinkReport>), BoltError> {
    let ctx = ContextKeys::new();
    let full_ref = repo.resolve_full_refname(rev).map_err(BoltError::policy)?.unwrap_or_else(|| rev.to_owned());
    let oid = repo.rev_parse_oid(rev).map_err(BoltError::policy)?;
    let (kind, commit_oid, tree_pin, pin_dig) = crate::anchor::peel_ref_with_anchors(repo, &full_ref, &oid, true)?;
    if kind != ObjKind::Commit {
        return Err(BoltError::policy(format!("revision {} expected commit or commit-pointing tag, got {}", sanitize_for_tty(rev), kind.as_str())));
    }

    let pin_h1 = pin_dig.and_then(CommitDigestPin::as_legacy_h1);
    let pin_v3 = pin_dig.and_then(CommitDigestPin::as_h3);
    let pin_b31 = pin_dig.and_then(CommitDigestPin::as_b31);

    let want_h1 = agree(pin_h1, expected_legacy_h1.copied(), |a, b| {
        format!("conflicting legacy BLAKE3 expectations: ref/anchor pins blake3:{}, --expect requests blake3:{}", to_hex(a), to_hex(b))
    })
    .map_err(BoltError::policy)?;

    let want_b31 = agree(pin_b31, expected_b31.copied(), |a, b| {
        format!("conflicting b3 expectations: ref/anchor pins b3:{}, --expect requests b3:{}", a.to_crockford(), b.to_crockford())
    })
    .map_err(BoltError::policy)?;

    let mut session = VerifySession::new(!no_shallow);
    let mut report = inspect_commit_chain_in_session_oid(repo, &ctx, &commit_oid, want_h1.as_ref(), true, &mut session)?;
    if let Some(exp_tree) = tree_pin
        && !report.status.is_failure()
    {
        let actual_tree = session.anchored_tree_for(repo, &ctx, &commit_oid, exp_tree)?;
        if actual_tree != *exp_tree.as_bytes() {
            let got_disp = exp_tree.profile().format_digest(&actual_tree);
            report.status =
                CommitmentStatus::DigestMismatch { message: format!("Bolt-Tree at {} (expected {}, got {got_disp})", commit_oid.to_hex(), exp_tree.display()) };
        }
    }
    if let Some(exp_v3) = pin_v3
        && !report.status.is_failure()
    {
        match verify_commit_v3_frozen(repo, &ctx, &commit_oid, !no_shallow) {
            Ok(frozen) if frozen.digest != exp_v3 => {
                report.status = CommitmentStatus::DigestMismatch {
                    message: format!("ref/anchor pins b3:{}, computed frozen v3 b3:{}", exp_v3.to_crockford(), frozen.digest.to_crockford()),
                };
            }
            Ok(_) => {}
            Err(e) if e.kind == ChainErrorKind::Mismatch => {
                report.status = CommitmentStatus::DigestMismatch { message: e.message };
            }
            Err(e) => return Err(BoltError::from(e)),
        }
    }
    let mut links = session.links(&commit_oid).cloned();
    if let Some(expected) = want_b31
        && !report.status.is_failure()
    {
        let actual =
            links.as_ref().and_then(|l| l.digest).ok_or_else(|| BoltError::policy("cannot verify BLAKE3 expectation: incomplete or ambiguous history"))?;
        if actual != expected {
            report.status = CommitmentStatus::DigestMismatch {
                message: format!(
                    "BLAKE3 digest mismatch at {}: expected b3:{}, computed b3:{}",
                    commit_oid.to_hex(),
                    expected.to_crockford(),
                    actual.to_crockford()
                ),
            };
        }
    }
    if let Some(expected) = want_h1
        && report.status.failure_message().is_none()
        && report.digest != Some(expected)
    {
        return Err(BoltError::policy(format!("pinned legacy BLAKE3 digest blake3:{} could not be verified (shallow boundary?)", to_hex(&expected))));
    }
    if verify_submodules && !report.status.is_failure() {
        verify_checked_out_submodules_oid_with_options(repo, &ctx, &mut report, !no_shallow)?;
        if let Some(links) = links.as_mut() {
            match &mut links.tree {
                TreeCoverage::Verified { .. } => {
                    crate::chain::verify_link_submodules_oid(repo, &ctx, &commit_oid, links, !no_shallow)?;
                }
                TreeCoverage::Uncovered { submodules, .. } => {
                    // H3 used the legacy map; no second checkout walk is necessary.
                    *submodules = report.submodules;
                }
                TreeCoverage::NotMeasured | TreeCoverage::Ambiguous => {}
            }
        }
    }
    Ok((report, links))
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || matches!(c as u32, 0x7f..=0x9f) => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Format structured JSON inspection output (6.0+: single canonical Crockford Base32 `"b3"` digest, version nibble `1`).
pub fn format_inspection_json(report: &VerifyReportOid, links: Option<&LinkReport>) -> String {
    let b3_digest = links.and_then(|l| l.digest);
    let digest_json = match b3_digest {
        Some(d) => json_escape(&d.to_crockford()),
        None => "null".to_owned(),
    };
    let links_json = links.map_or_else(String::new, |l| {
        let tree_b3 = l.tree_digest().map_or_else(|| "null".into(), |h| json_escape(&h.to_crockford()));
        let parents = l.parents.iter().map(|p| json_escape(p.as_str())).collect::<Vec<_>>().join(", ");
        let subs = l.submodules().map_or_else(|| "null".into(), |cov| {
            format!(
                "{{\"native_gitlinks\": {}, \"asserted_blake3_gitlinks\": {}, \"verified_submodules\": {}}}",
                cov.legacy_gitlinks(),
                cov.asserted_blake3_gitlinks,
                cov.verified_submodules
            )
        });
        format!(
            ",\n  \"links\": {{\n    \"status\": {}, \"tree_b3\": {tree_b3},\n    \"records\": {}, \"current\": {}, \"verified\": {}, \"legacy_verified\": {},\n    \"tree\": {}, \"tree_checked\": {}, \"parents\": [{parents}], \"ambiguous\": {},\n    \"submodules\": {subs}\n  }}",
            json_escape(l.status().as_str()),
            l.records,
            l.current,
            l.verified(),
            l.legacy_verified,
            json_escape(l.tree_label()),
            l.tree_checked(),
            l.is_ambiguous()
        )
    });
    let status_detail = match &report.status {
        CommitmentStatus::Stale if links.is_some_and(|l| l.status() == LinkStatus::Partial) => json_escape("current record has incomplete coverage"),
        CommitmentStatus::Verified | CommitmentStatus::Absent | CommitmentStatus::Stale => "null".to_owned(),
        CommitmentStatus::Unsupported { algorithms } => {
            let items: Vec<String> = algorithms.iter().map(|a| json_escape(a)).collect();
            format!("[{}]", items.join(", "))
        }
        CommitmentStatus::Malformed { message } | CommitmentStatus::DigestMismatch { message } => json_escape(message),
    };
    let unknown_json: Vec<String> = report.unknown_companion_algorithms.iter().map(|a| json_escape(a)).collect();
    let (ancestry_kind, grafts_json) = match &report.ancestry {
        AncestryCoverageOid::CompleteToRoots => ("complete_to_roots", String::new()),
        AncestryCoverageOid::ShallowBoundary { grafts } => {
            let items: Vec<String> = grafts.iter().map(|g| json_escape(&g.to_hex())).collect();
            ("shallow_boundary", items.join(", "))
        }
        AncestryCoverageOid::Unverified => ("unverified", String::new()),
    };
    let fmt_str = report.commit_oid.format().as_str();
    format!(
        "{{\n  \"profile\": {},\n  \"commit_{fmt_str}\": {},\n  \"b3\": {digest_json},\n  \"status\": {},\n  \"status_detail\": {status_detail},\n  \"unknown_companion_algorithms\": [{}],\n  \"ancestry\": {{\n    \"kind\": {},\n    \"shallow_grafts\": [{grafts_json}]\n  }},\n  \"submodules\": {{\n    \"legacy_{fmt_str}_gitlinks\": {},\n    \"asserted_blake3_gitlinks\": {},\n    \"verified_submodules\": {}\n  }},\n  \"commits\": {{\n    \"carrying\": {},\n    \"plain\": {}\n  }}{links_json}\n}}",
        json_escape(B31_PROFILE_ID),
        json_escape(&report.commit_oid.to_hex()),
        json_escape(report.status.kind_name()),
        unknown_json.join(", "),
        json_escape(ancestry_kind),
        report.submodules.legacy_gitlinks,
        report.submodules.asserted_blake3_gitlinks,
        report.submodules.verified_submodules,
        report.carrying_commits,
        report.plain_commits,
    )
}

/// Format a non-failing [`VerifyReportOid`] with optional [`LinkReport`] for human output
/// (v5: single canonical 52-char Crockford Base32 `b3:` digest).
pub fn format_inspection_human(rev: &str, report: &VerifyReportOid, links: Option<&LinkReport>) -> String {
    let status = if report.status == CommitmentStatus::Stale && links.is_some_and(|l| l.status() == LinkStatus::Partial) {
        "partial"
    } else {
        report.status.kind_name()
    };
    let header_line = if report.status == CommitmentStatus::Verified {
        format!("OK {}", sanitize_for_tty(rev))
    } else {
        format!("UNVERIFIED ({status}) {}", sanitize_for_tty(rev))
    };
    let digest_str = match links.and_then(|l| l.digest) {
        Some(d) => d.to_crockford(),
        None => "<unavailable: shallow boundary or ambiguous history>".to_owned(),
    };
    let shallow_note = if report.shallow_boundary_hit() { " (shallow boundary reached)" } else { "" };
    let ancestry_desc = match &report.ancestry {
        AncestryCoverageOid::CompleteToRoots => "complete_to_roots".to_owned(),
        AncestryCoverageOid::ShallowBoundary { grafts } => format!("shallow_boundary ({} graft(s))", grafts.len()),
        AncestryCoverageOid::Unverified => "unverified".to_owned(),
    };
    let fmt_str = report.commit_oid.format().as_str();
    let sub_line = if report.submodules.legacy_gitlinks > 0 || report.submodules.asserted_blake3_gitlinks > 0 || report.submodules.verified_submodules > 0 {
        format!(
            "\n  submodules: {} legacy-{fmt_str}, {} asserted-blake3, {} verified",
            report.submodules.legacy_gitlinks, report.submodules.asserted_blake3_gitlinks, report.submodules.verified_submodules
        )
    } else {
        String::new()
    };
    let companion_line = if report.unknown_companion_algorithms.is_empty() {
        String::new()
    } else {
        let safe: Vec<String> = report.unknown_companion_algorithms.iter().map(|a| sanitize_for_tty(a)).collect();
        format!("\n  unknown companion algorithms: {}", safe.join(", "))
    };
    format!(
        "{}\n  b3:      {}\n  status:  {}\n  ancestry: {}\n  commits: {} carrying, {} plain{}{}{}",
        header_line, digest_str, status, ancestry_desc, report.carrying_commits, report.plain_commits, shallow_note, sub_line, companion_line
    )
}

/// Describe link-record coverage for human inspection output (without emitting a second digest).
pub fn format_links_human(links: &LinkReport) -> String {
    let parents = links.parents.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(", ");
    let tree = links.tree_label();
    let subs = links.submodules().filter(|s| *s != Default::default()).map_or_else(String::new, |s| {
        format!("\n  submodules: {} native, {} asserted-blake3, {} verified", s.legacy_gitlinks(), s.asserted_blake3_gitlinks, s.verified_submodules)
    });
    format!("  links:   {} record(s), current: {}, tree: {tree}, parents: [{parents}]{subs}", links.records, links.current)
}

/// Verify all refs in a repository with explicit `allow_shallow` control, reusing one
/// `VerifySession` across refs and capturing disagreeing objects into `sink` when provided.
pub fn fsck_repo(repo: &mut GitRepo, allow_shallow: bool, sink: Option<&EvidenceSink>) -> Result<String, BoltError> {
    if repo.symref_chain_targets("HEAD", crate::index::is_index_ref).map_err(BoltError::policy)? {
        return Err(BoltError::policy(format!("HEAD cannot symbolically target {}", crate::index::INDEX_REF)));
    }
    let refs = repo.refs_with_detached_head(allow_shallow).map_err(BoltError::policy)?;
    let ctx = ContextKeys::new();
    let missing_policy = load_missing_policy(repo).map_err(BoltError::policy)?;
    let mut session = VerifySession::new(allow_shallow);
    let mut checked = 0usize;
    let mut carrying_tips = 0usize;
    for (refname, oid) in &refs {
        if crate::index::is_index_ref(refname) {
            continue;
        }
        let carries = match verify_single_ref_located(repo, &ctx, refname, oid, missing_policy, false, &mut session, print_warning) {
            Ok(c) => c,
            Err((err, target)) => {
                return Err(match sink {
                    Some(s) => s.capture_stated_oid(repo, target, err),
                    None => err,
                });
            }
        };
        checked += 1;
        if carries == Some(true) {
            carrying_tips += 1;
        }
    }
    let carrying_commits = session.verified_carrying_commits();
    if carrying_commits == 0 {
        Ok(format!("git-bolt fsck: {checked} ref(s) checked (0 carrying tips, 0 carrying commits — no BLAKE3 commitments verified)."))
    } else if carrying_tips == 0 {
        Ok(format!("git-bolt fsck: {checked} ref(s) checked (0 carrying tips; {carrying_commits} carrying commit(s) verified in history)."))
    } else {
        Ok(format!("git-bolt fsck: {checked} ref(s) checked ({carrying_tips} carrying tip(s); {carrying_commits} carrying commit(s) verified)."))
    }
}

const DEFAULT_COVERAGE_PLAIN_LIMIT: usize = 10;

/// Report how many ref tips carry BLAKE3 headers, printing all plain tips when `verbose` is true
/// and capturing disagreeing objects into `sink` on stated-digest failures when provided.
pub fn coverage_report(repo: &mut GitRepo, verbose: bool, sink: Option<&EvidenceSink>) -> Result<String, BoltError> {
    if repo.symref_chain_targets("HEAD", crate::index::is_index_ref).map_err(BoltError::policy)? {
        return Err(BoltError::policy(format!("HEAD cannot symbolically target {}", crate::index::INDEX_REF)));
    }
    let ctx = ContextKeys::new();
    let refs = repo.for_each_ref_oid(None).map_err(BoltError::policy)?;
    let missing_policy = load_missing_policy(repo).map_err(BoltError::policy)?;
    let mut session = VerifySession::new(true);
    let mut total_refs = 0usize;
    let mut carrying_refs = 0usize;
    let mut incomplete_refs: Vec<String> = Vec::new();
    let mut plain_refs: Vec<String> = Vec::new();
    for (refname, oid) in &refs {
        if crate::index::is_index_ref(refname) {
            continue;
        }
        let commit_oid = match peel_to_commit_oid(repo, oid) {
            Ok(c) => c,
            Err(e) if e.kind == ChainErrorKind::NotACommit => continue,
            Err(e) => {
                let err = BoltError::from(e).prefix(format_args!("ref {}", sanitize_for_tty(refname)));
                return Err(match sink {
                    Some(s) => s.capture_stated_oid(repo, *oid, err),
                    None => err,
                });
            }
        };
        total_refs += 1;
        let rep = match verify_ref_commit_in_session(repo, &ctx, &sanitize_for_tty(refname), &commit_oid, None, false, &mut session) {
            Ok(r) => r,
            Err(err) => {
                return Err(match sink {
                    Some(s) => s.capture_stated_oid(repo, commit_oid, err),
                    None => err,
                });
            }
        };
        if rep.tip_carries_lines() {
            carrying_refs += 1;
        } else if session.links(&commit_oid).is_some_and(|l| l.records > 0) {
            incomplete_refs.push(refname.clone());
        } else {
            plain_refs.push(refname.clone());
        }
    }
    let mut out = format!("git-bolt coverage (policy: bolt.missing={}): {carrying_refs}/{total_refs} ref tips carry BLAKE3 headers.", missing_policy.as_str());
    let inc_limit = if verbose { incomplete_refs.len() } else { incomplete_refs.len().min(DEFAULT_COVERAGE_PLAIN_LIMIT) };
    for r in &incomplete_refs[..inc_limit] {
        out.push_str(&format!("\n  incomplete b31 tip: {}", sanitize_for_tty(r)));
    }
    if incomplete_refs.len() > inc_limit {
        out.push_str(&format!("\n  ... and {} more incomplete b31 tip(s) (pass --verbose to list all)", incomplete_refs.len() - inc_limit));
    }
    let limit = if verbose { plain_refs.len() } else { plain_refs.len().min(DEFAULT_COVERAGE_PLAIN_LIMIT) };
    for r in &plain_refs[..limit] {
        out.push_str(&format!("\n  plain tip: {}", sanitize_for_tty(r)));
    }
    if plain_refs.len() > limit {
        out.push_str(&format!("\n  ... and {} more (pass --verbose to list all)", plain_refs.len() - limit));
    }
    Ok(out)
}
