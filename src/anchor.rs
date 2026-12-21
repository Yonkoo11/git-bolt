//! Zero-mutation BLAKE3 Anchor Tags (`git bolt tag` / `git bolt verify tag`).
//!
//! Creates and verifies annotated or cryptographically signed Git tags whose
//! signed payload commits to the canonical `b31` 256-bit BLAKE3 tree and commit
//! Merkle roots (`Bolt-Tree: b3:<52-crockford>` and `Bolt-Commit: b3:<52-crockford>`,
//! where char #52's 4-bit version nibble distinguishes `v1` (`'1'`/`'h'`) from frozen
//! Dec 20 `v0` (`'0'`/`'g'`) plus read-only legacy `+blake3-<64-hex>` tags.

use crate::base32::to_crockford_32;
use crate::canonical::{B3Digest, B31Digest, ContextKeys, H3Digest, sanitize_for_tty, sanitize_multiline_stderr, split_header_body};
use crate::chain::{
    ChainError, CommitmentStatus, compute_commit_tree_b31_oid, compute_commit_tree_digest_oid, compute_commit_tree_v3_frozen, peel_to_commit_oid,
    verify_commit_v3_frozen,
};
use crate::error::BoltError;
use crate::evidence::EvidenceSink;
use crate::git::{GitOid, GitRepo, ObjKind};
use crate::hex::{CommitDigestPin, TreeDigestPin, agree, decode_b3_commit_pin, decode_b3_tree_pin, decode_lower_hex, extract_digest_pin_from_refname, to_hex};

/// Signed trailer line committing to the single-commit checkout tree (`b3:<52>`, version nibble `1`).
pub const BOLT_TREE_TRAILER_PREFIX: &str = "Bolt-Tree: b3:";
/// Read-only legacy `Bolt-Tree:` trailer prefix (`blake3:<64-hex>`).
pub const LEGACY_BOLT_TREE_TRAILER_PREFIX: &str = "Bolt-Tree: blake3:";

/// Signed trailer line committing to the full-history canonical `b3` commit Merkle root (version nibble `1`).
pub const BOLT_COMMIT_TRAILER_PREFIX: &str = "Bolt-Commit: b3:";
/// Read-only legacy `Bolt-Commit:` trailer prefix (`blake3:<64-hex>`, historical H1).
pub const LEGACY_BOLT_COMMIT_TRAILER_PREFIX: &str = "Bolt-Commit: blake3:";

/// Validate a tag name or digest-bound tag prefix (`<prefix>` in `<prefix>+b3-<52-crockford>`).
/// Fails closed on empty prefixes, leading `-`/`/`, trailing `/`/`.`, `.lock`,
/// consecutive `//` or `..`, `@{`, whitespace, ASCII control chars, Git ref
/// metacharacters, or an existing `+b3-`/`+blake3-` (or word-boundary `b3-`/`blake3-`) marker.
pub fn validate_tag_prefix(prefix: &str) -> Result<(), String> {
    if prefix.is_empty()
        || prefix.starts_with('-')
        || prefix.starts_with('/')
        || prefix.starts_with("refs/")
        || prefix.ends_with('/')
        || prefix.ends_with('.')
        || prefix.ends_with(".lock")
        || prefix.contains("//")
        || prefix.contains("..")
        || prefix.contains("@{")
    {
        return Err(format!("invalid tag prefix {:?}", sanitize_for_tty(prefix)));
    }
    if prefix.contains("+b3-") || prefix.contains("+blake3-") {
        return Err(format!("tag prefix must not already contain '+b3-' or '+blake3-': {:?}", sanitize_for_tty(prefix)));
    }
    let lower = prefix.to_ascii_lowercase();
    if ["b3-", "blake3-"].iter().any(|stem| {
        lower.starts_with(stem) || lower.contains(&format!(".{stem}")) || lower.contains(&format!("/{stem}")) || lower.contains(&format!("+{stem}"))
    }) {
        return Err(format!("tag prefix must not contain a digest-pin marker ('b3-'/'blake3-'): {:?}", sanitize_for_tty(prefix)));
    }
    match extract_digest_pin_from_refname(prefix) {
        Ok(None) => {}
        Ok(Some(_)) => return Err(format!("tag prefix must not already contain a digest pin: {:?}", sanitize_for_tty(prefix))),
        Err(e) => return Err(format!("tag prefix contains malformed digest pin ({e}): {:?}", sanitize_for_tty(prefix))),
    }
    if prefix.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')) {
        return Err(format!("tag prefix contains whitespace, control, or ref-metacharacters: {:?}", sanitize_for_tty(prefix)));
    }
    for component in prefix.split('/') {
        if component.is_empty() || component.starts_with('.') || component.ends_with(".lock") {
            return Err(format!("invalid path component in tag prefix {:?}", sanitize_for_tty(prefix)));
        }
    }
    Ok(())
}

/// Options for creating a BLAKE3 anchor tag on a plain or carrying repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorTagOptions {
    /// Invoke `git tag -s` to cryptographically sign the tag object (default `true`).
    pub sign: bool,
    /// Append `+blake3-<64-hex>` to the tag name (false keeps plain `<name>`).
    pub digest_name: bool,
    /// Optional human tag message placed above `Bolt-Tree:` / `Bolt-Commit:`.
    pub message: Option<String>,
    /// Allow tagging/verifying across a `.git/shallow` boundary (default false).
    pub allow_shallow: bool,
}

impl Default for AnchorTagOptions {
    fn default() -> Self {
        Self { sign: true, digest_name: false, message: None, allow_shallow: false }
    }
}

/// Which subset of `refs/tags/*` to verify in batch tag verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TagFilter {
    /// Require every tag under `refs/tags/` to carry and pass a BLAKE3 anchor.
    All,
    /// Verify every tag carrying `+blake3-`, `Bolt-Tree:`, or `Bolt-Commit:` (skip plain tags).
    Anchored,
    /// Verify only tags carrying a `+blake3-<64-hex>` suffix in their refname.
    DigestBoundOnly,
}

/// Parsed fields of an annotated/signed Git tag object (strictly before signature armor).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAnchorTag {
    pub inner_name: String,
    pub tree_digest: Option<TreeDigestPin>,
    pub commit_digest: Option<CommitDigestPin>,
}

/// Verified outcome of [`verify_anchor_tag`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAnchorTag {
    pub tag: String,
    pub commit_oid: GitOid,
    pub tree_digest: Option<TreeDigestPin>,
    pub commit_digest: Option<CommitDigestPin>,
    pub digest: B3Digest,
    pub signature_verified: bool,
    pub signer: Option<String>,
}

impl VerifiedAnchorTag {
    /// Honest scope label (`"commit"` vs `"tree"`) matching the actual verified `digest`.
    pub const fn displayed_scope(&self) -> &'static str {
        if self.commit_digest.is_some() { "commit" } else { "tree" }
    }

    /// Format the canonical `OK <tag> (...)` CLI line shared by `verify tag` and `tag --verify`.
    /// Always states explicitly when signature verification was skipped (`--allow-unsigned`).
    pub fn format_ok_line(&self, note_unsigned: bool) -> String {
        let sig_note = match (&self.signer, self.signature_verified) {
            (Some(s), true) => format!(", sig verified: {s}"),
            (None, true) => ", sig verified".to_owned(),
            (_, false) if note_unsigned => ", unsigned allowed, signature not checked".to_owned(),
            (_, false) => ", signature not checked".to_owned(),
        };
        let dig_str = match (self.commit_digest, self.tree_digest) {
            (Some(CommitDigestPin::B31(d)), _) => format!("commit:b3:{}", d.to_crockford()),
            (Some(CommitDigestPin::H3(h)), _) => format!("commit:b3:{}", h.to_crockford()),
            (Some(CommitDigestPin::LegacyH1(d)), _) => format!("commit:blake3:{}", to_hex(&d)),
            (None, Some(TreeDigestPin::B31(d))) => format!("tree:b3:{}", d.to_crockford()),
            (None, Some(TreeDigestPin::H3(d))) => format!("tree:b3:{}", d.to_crockford()),
            (None, Some(TreeDigestPin::LegacyH1(d))) => format!("tree:blake3:{}", to_hex(&d)),
            (None, _) => format!("tree:b3:{}", to_crockford_32(&self.digest)),
        };
        format!("OK {} ({dig_str}{sig_note})", sanitize_for_tty(&self.tag))
    }
}

/// Parse a digest-bound tag name strictly (`<prefix>+b3-<52>`, where char #52's 4-bit version nibble
/// dispatches `v1` -> `B31` and frozen `v0` -> `H3`, or legacy `<prefix>+blake3-<64-hex>`).
pub fn parse_digest_bound_tag_name(tag: &str) -> Result<(&str, CommitDigestPin), String> {
    let bare = bare_tag_name(tag);
    if let Some((prefix, b3_part)) = bare.rsplit_once("+b3-") {
        validate_tag_prefix(prefix)?;
        let pin = decode_b3_commit_pin(b3_part).map_err(|e| format!("invalid b3 digest in tag {:?}: {e}", sanitize_for_tty(bare)))?;
        return Ok((prefix, pin));
    }
    if let Some((prefix, hex_part)) = bare.rsplit_once("+blake3-") {
        validate_tag_prefix(prefix)?;
        let dig = decode_lower_hex::<32>(hex_part).map_err(|e| format!("invalid legacy BLAKE3 digest in tag {:?}: {e}", sanitize_for_tty(bare)))?;
        return Ok((prefix, CommitDigestPin::LegacyH1(dig)));
    }
    Err(format!("tag {:?} is not digest-bound (expected <prefix>+b3-<52-crockford>)", sanitize_for_tty(bare)))
}

/// Verify `rev` (`--no-shallow`, plus `--strict` carrying check when `require_carrying` is true)
/// and format `<prefix>+b3-<52-crockford>` using canonical `b31` (version nibble `1`).
pub fn format_digest_bound_tag(repo: &mut GitRepo, prefix: &str, rev: &str, require_carrying: bool) -> Result<(String, GitOid, B31Digest), BoltError> {
    validate_tag_prefix(prefix).map_err(BoltError::policy)?;
    let (report, links) = crate::hooks::inspect_revision_links(repo, rev, None, None, true, false)?;
    if let CommitmentStatus::DigestMismatch { message } = &report.status {
        return Err(BoltError::stated_digest(message.clone()));
    }
    if let Some(msg) = report.status.failure_message() {
        return Err(BoltError::policy(msg));
    }
    if require_carrying {
        let _ = report.require_verified().map_err(BoltError::policy)?;
    }
    let b31 = links
        .and_then(|l| l.digest)
        .ok_or_else(|| BoltError::policy("missing computed canonical b31 commit digest (shallow boundary or ambiguous history?)"))?;
    let tag = format!("{prefix}+b3-{}", b31.to_crockford());
    Ok((tag, report.commit_oid, b31))
}

/// Create (or verify if already pointing to the exact same commit) a lightweight digest-bound
/// Git tag `<prefix>+b3-<52-crockford>` on `rev` (pass `require_carrying = true` for `--strict`).
pub fn create_lightweight_digest_tag_with_strict(repo: &mut GitRepo, prefix: &str, rev: &str, require_carrying: bool) -> Result<String, BoltError> {
    let (tag, commit_oid, _) = format_digest_bound_tag(repo, prefix, rev, require_carrying)?;
    let full_ref = format!("refs/tags/{tag}");
    let verify_opts = VerifyTagOpts { verify_sig: false, mode: VerifyTagMode::Commit { require_carrying }, allow_shallow: false };
    if let Some(existing_oid) = resolve_tag_ref(repo, &full_ref).map_err(BoltError::policy)? {
        let existing_commit = peel_to_commit_oid(repo, &existing_oid)?;
        if existing_commit != commit_oid {
            return Err(BoltError::policy(format!(
                "tag {:?} already exists on commit {} (requested {})",
                sanitize_for_tty(&tag),
                existing_commit.to_hex(),
                commit_oid.to_hex()
            )));
        }
        let _ = verify_anchor_tag(repo, &tag, verify_opts)?;
        return Ok(tag);
    }

    let commit_hex = commit_oid.to_hex();
    let out = repo
        .cmd()
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .args(["-c", "tag.gpgSign=false", "tag", "--", &tag, &commit_hex])
        .output()
        .map_err(|e| BoltError::policy(format!("git tag: {e}")))?;
    if !out.status.success() {
        return Err(BoltError::policy(format!("git tag failed for {:?}: {}", sanitize_for_tty(&tag), String::from_utf8_lossy(&out.stderr).trim())));
    }
    if let Err(err) = verify_anchor_tag(repo, &tag, verify_opts) {
        let _ = repo.run_output(["update-ref", "--no-deref", "-d", &full_ref, &commit_hex]);
        return Err(err);
    }
    Ok(tag)
}

/// Create a lightweight digest-bound Git tag `<prefix>+b3-<52-crockford>` on `rev` after
/// strict (`--strict --no-shallow`) verification.
pub fn create_lightweight_digest_tag(repo: &mut GitRepo, prefix: &str, rev: &str) -> Result<String, BoltError> {
    create_lightweight_digest_tag_with_strict(repo, prefix, rev, true)
}

/// Strip any trailing PGP / SSH / X.509 armor block from a Git tag body so
/// unsigned text appended after a signature can never be treated as signed.
fn signed_tag_body(body: &[u8]) -> &[u8] {
    let mut offset = 0usize;
    while offset < body.len() {
        let rest = &body[offset..];
        if rest.starts_with(b"-----BEGIN ") {
            return &body[..offset];
        }
        match rest.iter().position(|&b| b == b'\n') {
            Some(nl) => offset += nl + 1,
            None => break,
        }
    }
    body
}

/// Return the raw trailing non-empty paragraph (Git trailer block) of `signed` bytes
/// before EOF/signature armor, so prose quoting `Bolt-Tree:` / `Bolt-Commit:` never
/// triggers false fetch failures.
fn trailing_trailer_paragraph(signed: &[u8]) -> &[u8] {
    let mut end = signed.len();
    while end > 0 {
        let line_start = signed[..end].iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        let line = signed[line_start..end].strip_suffix(b"\r").unwrap_or(&signed[line_start..end]);
        if !line.is_empty() {
            break;
        }
        end = if line_start == 0 { 0 } else { line_start - 1 };
    }
    let mut start = end;
    while start > 0 {
        let line_start = signed[..start].iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        let line = signed[line_start..start].strip_suffix(b"\r").unwrap_or(&signed[line_start..start]);
        if line.is_empty() {
            let after_blank = start.saturating_add(1).min(end);
            return &signed[after_blank..end];
        }
        if line_start == 0 {
            return &signed[..end];
        }
        start = line_start - 1;
    }
    &signed[..end]
}

fn parse_bolt_tree_trailer(slot: &mut Option<TreeDigestPin>, line: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err("malformed tag object: duplicate `Bolt-Tree:` trailer".into());
    }
    if let Some(b3) = line.strip_prefix(BOLT_TREE_TRAILER_PREFIX) {
        *slot = Some(decode_b3_tree_pin(b3).map_err(|e| format!("invalid Bolt-Tree: b3 digest: {e}"))?);
        return Ok(());
    }
    if let Some(hex) = line.strip_prefix(LEGACY_BOLT_TREE_TRAILER_PREFIX) {
        let dig = decode_lower_hex::<32>(hex).map_err(|e| format!("invalid legacy Bolt-Tree: digest: {e}"))?;
        *slot = Some(TreeDigestPin::LegacyH1(dig));
        return Ok(());
    }
    Err(format!("malformed Bolt-Tree: trailer {line:?} (expected `Bolt-Tree: b3:<52-crockford>`)"))
}

fn parse_bolt_commit_trailer(slot: &mut Option<CommitDigestPin>, line: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err("malformed tag object: duplicate `Bolt-Commit:` trailer".into());
    }
    if let Some(b3) = line.strip_prefix(BOLT_COMMIT_TRAILER_PREFIX) {
        *slot = Some(decode_b3_commit_pin(b3).map_err(|e| format!("invalid Bolt-Commit: b3 digest: {e}"))?);
        return Ok(());
    }
    if let Some(hex) = line.strip_prefix(LEGACY_BOLT_COMMIT_TRAILER_PREFIX) {
        let dig = decode_lower_hex::<32>(hex).map_err(|e| format!("invalid legacy Bolt-Commit: digest: {e}"))?;
        *slot = Some(CommitDigestPin::LegacyH1(dig));
        return Ok(());
    }
    Err(format!("malformed Bolt-Commit: trailer {line:?} (expected `Bolt-Commit: b3:<52-crockford>`)"))
}

/// Parse an annotated/signed Git tag object (headers parsed byte-by-byte; body truncated
/// at `-----BEGIN ` and `Bolt-Tree:` / `Bolt-Commit:` matched strictly in the final
/// non-empty trailer paragraph before signature armor, raw-byte scanned).
pub fn parse_anchor_tag_object(raw_tag: &[u8]) -> Result<ParsedAnchorTag, String> {
    let (header, body) = split_header_body(raw_tag);
    let mut inner_name: Option<String> = None;
    for line in header.split(|&b| b == b'\n') {
        if let Some(name_bytes) = line.strip_prefix(b"tag ") {
            if inner_name.is_some() {
                return Err("malformed tag object: duplicate `tag ` header".into());
            }
            let name = std::str::from_utf8(name_bytes).map_err(|_| "malformed tag object: `tag ` header is not valid UTF-8".to_string())?;
            if name.is_empty() {
                return Err("malformed tag object: empty `tag ` header".into());
            }
            inner_name = Some(name.to_owned());
        }
    }
    let inner_name = inner_name.ok_or_else(|| "malformed tag object: missing `tag ` header".to_string())?;

    let mut tree_digest: Option<TreeDigestPin> = None;
    let mut commit_digest: Option<CommitDigestPin> = None;
    if let Some(body_bytes) = body {
        let signed = signed_tag_body(body_bytes);
        let trailers = trailing_trailer_paragraph(signed);
        for raw_line in trailers.split(|&b| b == b'\n') {
            let line_bytes = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            if line_bytes.starts_with(b"Bolt-Tree:") {
                let line = std::str::from_utf8(line_bytes).map_err(|_| "malformed tag object: non-UTF-8 `Bolt-Tree:` trailer".to_string())?;
                parse_bolt_tree_trailer(&mut tree_digest, line)?;
            } else if line_bytes.starts_with(b"Bolt-Commit:") {
                let line = std::str::from_utf8(line_bytes).map_err(|_| "malformed tag object: non-UTF-8 `Bolt-Commit:` trailer".to_string())?;
                parse_bolt_commit_trailer(&mut commit_digest, line)?;
            }
        }
    }
    Ok(ParsedAnchorTag { inner_name, tree_digest, commit_digest })
}

fn tag_body_mentions_bolt_anchor(raw_tag: &[u8]) -> bool {
    let (_, Some(body_bytes)) = split_header_body(raw_tag) else {
        return false;
    };
    let signed = signed_tag_body(body_bytes);
    let trailers = trailing_trailer_paragraph(signed);
    trailers.split(|&b| b == b'\n').any(|raw_line| {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        line.starts_with(b"Bolt-Tree:") || line.starts_with(b"Bolt-Commit:")
    })
}

fn resolve_tag_ref(repo: &GitRepo, full_ref: &str) -> Result<Option<GitOid>, String> {
    let bare = full_ref.strip_prefix("refs/tags/").unwrap_or(full_ref);
    let out = repo.run_output(["for-each-ref", "--format=%(objectname)\t%(refname)", "--", full_ref])?;
    if !out.status.success() {
        let stderr = sanitize_for_tty(String::from_utf8_lossy(&out.stderr).trim());
        return Err(format!("failed to resolve tag {:?}: {stderr}", sanitize_for_tty(bare)));
    }
    for line in out.stdout.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let Some((hex_b, ref_b)) = line.iter().position(|&b| b == b'\t').map(|i| (&line[..i], &line[i + 1..])) else {
            continue;
        };
        if ref_b == full_ref.as_bytes() {
            let hex = std::str::from_utf8(hex_b).map_err(|_| format!("non-UTF-8 oid for tag {:?}", sanitize_for_tty(bare)))?;
            return GitOid::from_hex(hex, repo.object_format).map(Some);
        }
    }
    Ok(None)
}

/// Create a signed (`-s`, default) or annotated (`-a`, `--unsigned`) BLAKE3 anchor tag on `rev`,
/// embedding both `Bolt-Tree: b3:<52-crockford>` and `Bolt-Commit: b3:<52-crockford>` (canonical H3).
pub fn create_anchor_tag(repo: &mut GitRepo, name: &str, rev: &str, opts: &AnchorTagOptions) -> Result<String, BoltError> {
    validate_tag_prefix(name).map_err(BoltError::policy)?;
    if !opts.allow_shallow && repo.has_shallow_grafts() {
        return Err(BoltError::policy("shallow clone: cannot compute complete `Bolt-Commit` digest (fetch full history first)"));
    }
    let oid = repo.rev_parse_oid(rev).map_err(BoltError::policy)?;
    let commit_oid = peel_to_commit_oid(repo, &oid)?;
    let ctx = ContextKeys::new();
    let tree_b31 = compute_commit_tree_b31_oid(repo, &ctx, &commit_oid)?;
    let mut session = crate::chain::VerifySession::new(opts.allow_shallow);
    let _report = crate::chain::verify_commit_chain_in_session_oid(repo, &ctx, &commit_oid, None, true, &mut session)?;
    let b31 = session.links(&commit_oid).and_then(|l| l.digest).ok_or_else(|| BoltError::policy("missing computed canonical b31 commit digest"))?;
    let tree_s = tree_b31.to_crockford();
    let dig_s = b31.to_crockford();

    let tag_name = if opts.digest_name { format!("{name}+b3-{dig_s}") } else { name.to_owned() };
    let full_ref = format!("refs/tags/{tag_name}");
    if resolve_tag_ref(repo, &full_ref).map_err(BoltError::policy)?.is_some() {
        return Err(BoltError::policy(format!("tag {:?} already exists", sanitize_for_tty(&tag_name))));
    }

    let base_msg = opts.message.as_deref().unwrap_or(name).trim_end_matches('\n');
    for raw_line in base_msg.lines() {
        let trimmed_cr = raw_line.trim_end_matches('\r');
        if trimmed_cr.starts_with("-----BEGIN ") {
            return Err(BoltError::policy("tag message must not contain a line starting with `-----BEGIN ` (reserved for signature armor)"));
        }
        if trimmed_cr.starts_with("Bolt-Tree:") || trimmed_cr.starts_with("Bolt-Commit:") {
            return Err(BoltError::policy("tag message must not contain a manual `Bolt-Tree:` or `Bolt-Commit:` line (git-bolt appends them automatically)"));
        }
    }
    let trailers = format!("{BOLT_TREE_TRAILER_PREFIX}{tree_s}\n{BOLT_COMMIT_TRAILER_PREFIX}{dig_s}\n");
    let full_msg = if base_msg.is_empty() { trailers } else { format!("{base_msg}\n\n{trailers}") };

    let commit_hex = commit_oid.to_hex();
    let flag = if opts.sign { "-s" } else { "-a" };
    let mut args = Vec::new();
    if !opts.sign {
        args.extend(["-c", "tag.gpgSign=false"]);
    }
    args.extend(["tag", flag, "--cleanup=verbatim", "-F", "-", "--", &tag_name, &commit_hex]);
    let out = repo
        .cmd()
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut ch| {
            use std::io::Write;
            if let Some(mut stdin) = ch.stdin.take() {
                if let Err(e) = stdin.write_all(full_msg.as_bytes())
                    && e.kind() != std::io::ErrorKind::BrokenPipe
                {
                    let _ = ch.wait_with_output();
                    return Err(e);
                }
            }
            ch.wait_with_output()
        })
        .map_err(|e| BoltError::policy(format!("git tag {flag}: {e}")))?;
    if !out.status.success() {
        let detail = sanitize_multiline_stderr(&String::from_utf8_lossy(&out.stderr));
        let hint = if opts.sign { "\nHint: configure SSH/GPG signing in Git, or pass `--unsigned` for an unsigned BLAKE3 anchor tag." } else { "" };
        return Err(BoltError::policy(format!("git tag {flag} failed for {:?}: {detail}{hint}", sanitize_for_tty(&tag_name))));
    }
    let mut created_oid: Option<GitOid> = None;
    let mut check_written = || -> Result<(), BoltError> {
        let ref_oid = resolve_tag_ref(repo, &full_ref)
            .map_err(BoltError::policy)?
            .ok_or_else(|| BoltError::policy(format!("created tag {:?} not found", sanitize_for_tty(&tag_name))))?;
        created_oid = Some(ref_oid);
        let (kind, raw) = repo.read_object_oid(&ref_oid).map_err(|e| BoltError::policy(e.message))?;
        if kind != ObjKind::Tag {
            return Err(BoltError::policy(format!("created tag {:?} is not an annotated tag object", sanitize_for_tty(&tag_name))));
        }
        let parsed = parse_anchor_tag_object(&raw).map_err(BoltError::policy)?;
        let anchors = TagAnchors::resolve(&full_ref, Some(parsed.clone()))?;
        if parsed.inner_name != tag_name
            || anchors.tree != Some(TreeDigestPin::B31(tree_b31))
            || anchors.commit != Some(CommitDigestPin::B31(b31))
            || peel_to_commit_oid(repo, &ref_oid)? != commit_oid
        {
            return Err(BoltError::policy(format!("created tag {:?} failed read-back integrity check", sanitize_for_tty(&tag_name))));
        }
        Ok(())
    };
    if let Err(err) = check_written() {
        if let Some(old_oid) = created_oid {
            let _ = repo.run_output(["update-ref", "--no-deref", "-d", &full_ref, &old_oid.to_hex()]);
        }
        return Err(err);
    }
    Ok(tag_name)
}

/// Format `git verify-tag` failure output so the actual failure cause leads
/// (Git SSH verification often prints `Good "git" signature...` before `No principal matched.`).
fn format_verify_tag_failure(bare: &str, stderr: &str) -> String {
    let detail = sanitize_multiline_stderr(stderr);
    if detail.contains("No principal matched") {
        return format!("unauthorized signer (No principal matched) for {:?}: {detail}", sanitize_for_tty(bare));
    }
    if detail.contains("no signature found") {
        return format!("unsigned tag {:?} (no signature found)", sanitize_for_tty(bare));
    }
    format!("git verify-tag failed for {:?}: {detail}", sanitize_for_tty(bare))
}

/// Extract an optional signer principal/identity hint from `git verify-tag` stderr for audit logs.
fn extract_signer_hint(stderr: &str) -> Option<String> {
    for line in stderr.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Good \"git\" signature for ") {
            let principal = rest.split(" with ").next().unwrap_or(rest).trim();
            if !principal.is_empty() {
                return Some(sanitize_for_tty(principal));
            }
        }
        if let Some(rest) = t.strip_prefix("gpg: Good signature from ") {
            let principal = rest.trim().trim_matches('"');
            if !principal.is_empty() {
                return Some(sanitize_for_tty(principal));
            }
        }
    }
    None
}

/// Run Git's native `git verify-tag` on an exact immutable tag OID (preventing mutable-ref
/// TOCTOU) using Git's configured SSH/OpenPGP/X.509 verification setup.
fn run_verify_tag_oid(repo: &GitRepo, ref_oid: &GitOid, bare: &str) -> Result<Option<String>, String> {
    let ref_oid_hex = ref_oid.to_hex();
    let sig_out = repo.run_output(["verify-tag", "--", &ref_oid_hex])?;
    let stderr = String::from_utf8_lossy(&sig_out.stderr);
    if !sig_out.status.success() {
        return Err(format_verify_tag_failure(bare, &stderr));
    }
    Ok(extract_signer_hint(&stderr))
}

/// Whether tag verification checks only the single-commit checkout tree (`Bolt-Tree:`)
/// or the full commit history (`Bolt-Commit:` / `+blake3-`), making `tree_only && strict`
/// unrepresentable by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyTagMode {
    TreeOnly,
    Commit { require_carrying: bool },
}

/// Typed options for verifying an anchor or digest-bound Git tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyTagOpts {
    pub verify_sig: bool,
    pub mode: VerifyTagMode,
    pub allow_shallow: bool,
}

fn bare_tag_name(tag_or_ref: &str) -> &str {
    tag_or_ref.strip_prefix("refs/tags/").unwrap_or(tag_or_ref)
}

pub(crate) struct TagAnchors {
    pub(crate) tree: Option<TreeDigestPin>,
    pub(crate) commit: Option<CommitDigestPin>,
    name_commit: Option<CommitDigestPin>,
    body_commit: Option<CommitDigestPin>,
}

impl TagAnchors {
    fn resolve(full_ref: &str, parsed: Option<ParsedAnchorTag>) -> Result<Self, BoltError> {
        let name_commit = extract_digest_pin_from_refname(full_ref).map_err(BoltError::policy)?;
        Self::combine(bare_tag_name(full_ref), name_commit, parsed)
    }

    /// A hook or scan checks the tag header's name for any actual anchor
    /// (body `Bolt-*` trailer OR `+b3-`/`+blake3-` refname pin). Ordinary, unanchored
    /// tags (including non-UTF-8 tag names) can still be given local aliases.
    pub(crate) fn for_update(bare: &str, name_commit: Option<CommitDigestPin>, raw: &[u8]) -> Result<Self, ChainError> {
        if name_commit.is_none() && !tag_body_mentions_bolt_anchor(raw) {
            return Ok(Self { tree: None, commit: None, name_commit: None, body_commit: None });
        }
        let tag = parse_anchor_tag_object(raw).map_err(ChainError::malformed)?;
        Self::combine(bare, name_commit, Some(tag))
            .map_err(|err| if err.is_disagreement() { ChainError::mismatch(err.message()) } else { ChainError::malformed(err.message()) })
    }

    /// Common SPEC §6.1 tag-rename and name/body agreement rules.
    fn combine(bare: &str, name_commit: Option<CommitDigestPin>, parsed: Option<ParsedAnchorTag>) -> Result<Self, BoltError> {
        let (tree, body_commit) = match parsed {
            Some(p) => {
                let inner_name = p.inner_name;
                if inner_name != bare {
                    return Err(BoltError::policy(format!(
                        "tag rename mismatch: ref is {:?} but signed tag header names {:?}",
                        sanitize_for_tty(bare),
                        sanitize_for_tty(&inner_name)
                    )));
                }
                (p.tree_digest, p.commit_digest)
            }
            None => (None, None),
        };
        if let (Some(nc), Some(bc)) = (name_commit, body_commit)
            && nc.profile() != bc.profile()
        {
            return Err(BoltError::policy(format!("tag {:?} mixes {} and {} commit pins", sanitize_for_tty(bare), nc.profile().token(), bc.profile().token())));
        }
        let commit = agree(name_commit, body_commit, |a, b| {
            format!(
                "tag {:?}: its refname pin states {} and its Bolt-Commit body states {}; both cannot match the commit",
                sanitize_for_tty(bare),
                a.display(),
                b.display()
            )
        })
        .map_err(BoltError::stated_digest)?;
        Ok(Self { tree, commit, name_commit, body_commit })
    }

    /// Enforce SPEC §6.1 rule 4 for shallow Tree-only verification.
    fn require_tree_only(&self, bare: &str) -> Result<TreeDigestPin, String> {
        if let Some(nc) = self.name_commit
            && self.body_commit != Some(nc)
        {
            return Err(format!("tag {:?} has digest-bound name without matching signed `Bolt-Commit:` body trailer", sanitize_for_tty(bare)));
        }
        self.tree
            .ok_or_else(|| format!("tag {:?} has no `Bolt-Tree:` trailer for shallow `--tree-only` verification (fetch full history)", sanitize_for_tty(bare)))
    }
}

/// Enforce SPEC §6.1 rule 5: recompute and compare `Bolt-Tree:` against `exp_tree`,
/// dispatching cleanly across `b31`, frozen `5.1.0` `v3`, and legacy `H1`.
fn verify_tree_anchor(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    commit_oid: &GitOid,
    bare: &str,
    exp_tree: TreeDigestPin,
    session: Option<&mut crate::chain::VerifySession>,
) -> Result<(), BoltError> {
    let actual_tree = match session {
        Some(s) => s.anchored_tree_for(repo, ctx, commit_oid, exp_tree)?,
        None => match exp_tree {
            TreeDigestPin::B31(_) => *compute_commit_tree_b31_oid(repo, ctx, commit_oid)?.as_bytes(),
            TreeDigestPin::H3(_) => *compute_commit_tree_v3_frozen(repo, ctx, commit_oid)?.as_bytes(),
            TreeDigestPin::LegacyH1(_) => compute_commit_tree_digest_oid(repo, ctx, commit_oid)?,
        },
    };
    if actual_tree != *exp_tree.as_bytes() {
        let got_disp = exp_tree.profile().format_digest(&actual_tree);
        return Err(BoltError::stated_digest(format!("tag {:?} Bolt-Tree: expected {}, got {got_disp}", sanitize_for_tty(bare), exp_tree.display())));
    }
    Ok(())
}

/// Internal OID-direct verifier avoiding double `refs/tags/` stripping, DWIM ambiguity,
/// and redundant tag reads during `verify_all_anchor_tags_filtered`.
fn verify_anchor_tag_oid(
    repo: &mut GitRepo,
    full_ref: &str,
    ref_oid: &GitOid,
    preloaded: Option<(ObjKind, Vec<u8>)>,
    opts: VerifyTagOpts,
    mut session: Option<&mut crate::chain::VerifySession>,
) -> Result<VerifiedAnchorTag, BoltError> {
    let bare = bare_tag_name(full_ref);
    let (obj_kind, raw_obj) = match preloaded {
        Some(pair) => pair,
        None => repo.read_object_oid(ref_oid).map_err(|e| BoltError::policy(e.message))?,
    };

    let signer = if opts.verify_sig {
        if obj_kind != ObjKind::Tag {
            return Err(BoltError::policy(format!("tag {:?} is lightweight (not a signed tag object)", sanitize_for_tty(bare))));
        }
        run_verify_tag_oid(repo, ref_oid, bare).map_err(BoltError::policy)?
    } else {
        None
    };

    let parsed = if obj_kind == ObjKind::Tag { Some(parse_anchor_tag_object(&raw_obj).map_err(BoltError::policy)?) } else { None };
    let anchors = TagAnchors::resolve(full_ref, parsed)?;
    if anchors.tree.is_none() && anchors.commit.is_none() {
        return Err(BoltError::policy(format!(
            "tag {:?} carries neither `Bolt-Tree:`, `Bolt-Commit:`, nor a `+b3-` / `+blake3-` suffix",
            sanitize_for_tty(bare)
        )));
    }

    let commit_oid = peel_to_commit_oid(repo, ref_oid)?;
    let ctx = ContextKeys::new();

    if let Some(exp_tree) = anchors.tree {
        verify_tree_anchor(repo, &ctx, &commit_oid, bare, exp_tree, session.as_deref_mut())?;
    }

    let (commit_digest, digest) = match opts.mode {
        VerifyTagMode::TreeOnly => (None, *anchors.require_tree_only(bare).map_err(BoltError::policy)?.as_bytes()),
        VerifyTagMode::Commit { require_carrying } => {
            let mut local_session;
            let s = match session {
                Some(existing) => existing,
                None => {
                    local_session = crate::chain::VerifySession::new(opts.allow_shallow);
                    &mut local_session
                }
            };
            let exp_h1 = anchors.commit.and_then(CommitDigestPin::as_legacy_h1);
            let active_allow_shallow = s.allow_shallow;
            let report = crate::chain::verify_commit_chain_in_session_oid(repo, &ctx, &commit_oid, exp_h1.as_ref(), anchors.commit.is_some(), s)?;
            match (anchors.commit, anchors.tree) {
                (Some(CommitDigestPin::B31(exp_b31)), _) => {
                    if require_carrying {
                        let _ = report.require_verified().map_err(BoltError::policy)?;
                    }
                    let actual = s.links(&commit_oid).and_then(|l| l.digest).ok_or_else(|| BoltError::policy("missing computed canonical b3 commit digest"))?;
                    if actual != exp_b31 {
                        return Err(BoltError::stated_digest(format!(
                            "tag {:?} Bolt-Commit: expected b3:{}, got b3:{}",
                            sanitize_for_tty(bare),
                            exp_b31.to_crockford(),
                            actual.to_crockford()
                        )));
                    }
                    (Some(CommitDigestPin::B31(actual)), *actual.as_bytes())
                }
                (Some(CommitDigestPin::H3(exp_h3)), _) => {
                    let frozen = verify_commit_v3_frozen(repo, &ctx, &commit_oid, active_allow_shallow).map_err(|e| match e.kind {
                        crate::chain::ChainErrorKind::Mismatch => BoltError::stated_digest(e.message),
                        _ => BoltError::policy(e.message),
                    })?;
                    if require_carrying && !report.tip_carries_lines() && !frozen.verified {
                        return Err(BoltError::policy(format!(
                            "tag {:?} target {} lacks a verified blake3-v3 (or b31) carrying header (--strict)",
                            sanitize_for_tty(bare),
                            commit_oid.to_hex()
                        )));
                    }
                    if frozen.digest != exp_h3 {
                        return Err(BoltError::stated_digest(format!(
                            "tag {:?} Bolt-Commit: expected b3:{}, got b3:{}",
                            sanitize_for_tty(bare),
                            exp_h3.to_crockford(),
                            frozen.digest.to_crockford()
                        )));
                    }
                    (Some(CommitDigestPin::H3(frozen.digest)), *frozen.digest.as_bytes())
                }
                (Some(CommitDigestPin::LegacyH1(exp_h1)), _) => {
                    if require_carrying {
                        let _ = report.require_verified().map_err(BoltError::policy)?;
                    }
                    let dig = report.digest.ok_or_else(|| BoltError::policy("missing computed legacy BLAKE3 commit digest"))?;
                    if dig != exp_h1 {
                        return Err(BoltError::stated_digest(format!(
                            "tag {:?} Bolt-Commit: expected blake3:{}, got blake3:{}",
                            sanitize_for_tty(bare),
                            to_hex(&exp_h1),
                            to_hex(&dig)
                        )));
                    }
                    (Some(CommitDigestPin::LegacyH1(dig)), dig)
                }
                (None, Some(td)) => {
                    if require_carrying {
                        let _ = report.require_verified().map_err(BoltError::policy)?;
                    }
                    (None, *td.as_bytes())
                }
                (None, None) => unreachable!("checked at least one anchor present above"),
            }
        }
    };

    Ok(VerifiedAnchorTag { tag: bare.to_owned(), commit_oid, tree_digest: anchors.tree, commit_digest, digest, signature_verified: opts.verify_sig, signer })
}

/// Verify an anchor or digest-bound tag (`Bolt-Tree:`, `Bolt-Commit:`, and/or `+blake3-` name),
/// preserving typed disagreement vs. policy error classification.
pub fn verify_anchor_tag(repo: &mut GitRepo, tag: &str, opts: VerifyTagOpts) -> Result<VerifiedAnchorTag, BoltError> {
    let bare = bare_tag_name(tag);
    let full_ref = format!("refs/tags/{bare}");
    let ref_oid = resolve_tag_ref(repo, &full_ref)
        .map_err(BoltError::policy)?
        .ok_or_else(|| BoltError::policy(format!("tag {:?} does not exist", sanitize_for_tty(bare))))?;
    verify_anchor_tag_oid(repo, &full_ref, &ref_oid, None, opts, None)
}

/// Expected digest mode when verifying a publisher-signed anchor tag for a pinned commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorDigestMode {
    Tree { b31: B31Digest, v3: H3Digest, legacy_h1: B3Digest },
    Commit { b31: B31Digest, h3: H3Digest, legacy_h1: B3Digest },
}

impl AnchorDigestMode {
    fn matches_pin(self, pin: CommitDigestPin) -> bool {
        match (self, pin) {
            (Self::Commit { b31, .. }, CommitDigestPin::B31(actual)) => actual == b31,
            (Self::Commit { h3, .. }, CommitDigestPin::H3(actual)) => actual == h3,
            (Self::Commit { legacy_h1, .. }, CommitDigestPin::LegacyH1(actual)) => actual == legacy_h1,
            _ => false,
        }
    }

    fn expected_for_pin(self, pin: CommitDigestPin) -> String {
        match (self, pin) {
            (Self::Commit { b31, .. }, CommitDigestPin::B31(_)) => format!("b3:{}", b31.to_crockford()),
            (Self::Commit { h3, .. }, CommitDigestPin::H3(_)) => format!("b3:{}", h3.to_crockford()),
            (Self::Commit { legacy_h1, .. }, CommitDigestPin::LegacyH1(_)) => format!("blake3:{}", to_hex(&legacy_h1)),
            (Self::Tree { b31, .. }, _) => format!("b3:{}", b31.to_crockford()),
        }
    }
}

/// Find and cryptographically verify (via Git's native `git verify-tag`) at least one
/// signed anchor tag in `repo` whose peeled target commit equals `commit_oid` and whose
/// signed `Bolt-Tree:` (or `Bolt-Commit:` in `Commit` mode) matches `expected`.
///
/// Signatures are checked FIRST so unsigned floating tags (`v1`), unauthorized decoy tags,
/// or renamed alias refs can never DoS a valid signed tag. Returns `BoltError::stated_digest`
/// (exit 2) when an authorized signed tag disagrees with the measured bytes.
pub fn verify_signed_anchor_tag_for_commit(repo: &mut GitRepo, commit_oid: &GitOid, expected: AnchorDigestMode) -> Result<String, BoltError> {
    let tags = repo.for_each_ref_oid(Some("refs/tags")).map_err(BoltError::policy)?;
    let mut verified_label: Option<String> = None;
    let mut candidate_errors: Vec<String> = Vec::new();
    let mut unsigned_conflicts: Vec<String> = Vec::new();

    for (refname, tag_oid) in tags {
        let Ok(peeled) = peel_to_commit_oid(repo, &tag_oid) else {
            continue;
        };
        if peeled != *commit_oid {
            continue;
        }
        let bare = bare_tag_name(&refname);
        let safe_bare = sanitize_for_tty(bare);
        let (kind, raw) = match repo.read_object_oid(&tag_oid) {
            Ok(pair) => pair,
            Err(e) => {
                candidate_errors.push(format!("{safe_bare}: {}", e.message));
                continue;
            }
        };
        if kind != ObjKind::Tag {
            candidate_errors.push(format!("{safe_bare}: lightweight (unsigned)"));
            continue;
        }

        let signer_hint = match run_verify_tag_oid(repo, &tag_oid, bare) {
            Ok(hint) => hint,
            Err(sig_err) => {
                if let Ok(p) = parse_anchor_tag_object(&raw) {
                    let conflict = match expected {
                        AnchorDigestMode::Tree { b31, v3, legacy_h1 } => p.tree_digest.is_some_and(|d| match d {
                            TreeDigestPin::B31(h) => h != b31,
                            TreeDigestPin::H3(h) => h != v3,
                            TreeDigestPin::LegacyH1(h) => h != legacy_h1,
                        }),
                        AnchorDigestMode::Commit { .. } => p.commit_digest.is_some_and(|c| !expected.matches_pin(c)),
                    };
                    if conflict {
                        unsigned_conflicts.push(format!("{safe_bare} (non-authoritative conflicting digest)"));
                    }
                }
                candidate_errors.push(format!("{safe_bare}: {sig_err}"));
                continue;
            }
        };

        let parsed = match parse_anchor_tag_object(&raw) {
            Ok(p) => p,
            Err(e) => {
                candidate_errors.push(format!("{safe_bare}: {e}"));
                continue;
            }
        };
        let anchors = match TagAnchors::resolve(&refname, Some(parsed)) {
            Ok(a) => a,
            Err(err) if err.is_disagreement() => return Err(err),
            Err(err) => {
                candidate_errors.push(format!("{safe_bare}: {}", err.message()));
                continue;
            }
        };
        match expected {
            AnchorDigestMode::Tree { b31: exp_b31, v3: exp_v3, legacy_h1: exp_h1 } => match anchors.require_tree_only(bare) {
                Ok(TreeDigestPin::B31(signed_t)) if signed_t == exp_b31 => {}
                Ok(TreeDigestPin::H3(signed_t)) if signed_t == exp_v3 => {}
                Ok(TreeDigestPin::LegacyH1(signed_t)) if signed_t == exp_h1 => {}
                Ok(signed_pin) => {
                    let exp_disp = match signed_pin {
                        TreeDigestPin::B31(_) => format!("b3:{}", exp_b31.to_crockford()),
                        TreeDigestPin::H3(_) => format!("b3:{}", exp_v3.to_crockford()),
                        TreeDigestPin::LegacyH1(_) => format!("blake3:{}", to_hex(&exp_h1)),
                    };
                    return Err(BoltError::stated_digest(format!(
                        "authorized signed tag {:?}: signed {}, computed {exp_disp}",
                        safe_bare,
                        signed_pin.display()
                    )));
                }
                Err(msg) => {
                    candidate_errors.push(format!("{safe_bare}: {msg}"));
                    continue;
                }
            },
            AnchorDigestMode::Commit { .. } => {
                if let Some(exp_tree) = anchors.tree
                    && let Err(err) = verify_tree_anchor(repo, &ContextKeys::new(), commit_oid, bare, exp_tree, None)
                {
                    if err.is_disagreement() {
                        return Err(err);
                    }
                    candidate_errors.push(format!("{safe_bare}: {err}"));
                    continue;
                }
                match anchors.commit {
                    Some(pin) if expected.matches_pin(pin) => {}
                    Some(pin) => {
                        return Err(BoltError::stated_digest(format!(
                            "authorized signed tag {:?}: signed {}, computed {}",
                            safe_bare,
                            pin.display(),
                            expected.expected_for_pin(pin)
                        )));
                    }
                    None => {
                        candidate_errors.push(format!("{safe_bare}: signed tag has no `Bolt-Commit:` trailer or digest-bound name"));
                        continue;
                    }
                }
            }
        }
        if verified_label.is_none() {
            verified_label = Some(match signer_hint {
                Some(s) => format!("{safe_bare} ({s})"),
                None => safe_bare.clone(),
            });
        }
    }

    if let Some(label) = verified_label {
        if !unsigned_conflicts.is_empty() {
            eprintln!("git-bolt: warning: ignored non-authoritative conflicting tag(s) on {}: {}", commit_oid.to_hex(), unsigned_conflicts.join(", "));
        }
        return Ok(label);
    }
    if candidate_errors.is_empty() {
        Err(BoltError::policy(format!("no signed BLAKE3 anchor tag points to commit {}", commit_oid.to_hex())))
    } else {
        Err(BoltError::policy(format!("no valid signed BLAKE3 anchor tag verified for {} ({})", commit_oid.to_hex(), candidate_errors.join("; "))))
    }
}

/// Peel `oid` under `refname`, extracting any `+b3-`/`+blake3-` refname pin and outer `Bolt-Tree:` /
/// `Bolt-Commit:` tag anchors so hooks, `fsck`, and `scan` enforce the exact same anchor rules.
pub(crate) fn peel_ref_with_anchors(
    repo: &mut GitRepo,
    refname: &str,
    oid: &GitOid,
    allow_refname_pin: bool,
) -> Result<(ObjKind, GitOid, Option<TreeDigestPin>, Option<CommitDigestPin>), BoltError> {
    let safe_ref = sanitize_for_tty(refname);
    let mut commit_pin: Option<CommitDigestPin> = if allow_refname_pin { extract_digest_pin_from_refname(refname).map_err(BoltError::policy)? } else { None };
    let mut tree_pin: Option<TreeDigestPin> = None;
    let mut outer_tag_checked = false;
    let (kind, target_oid) = crate::chain::peel_target_oid(repo, oid, |raw| {
        if !outer_tag_checked && let Some(bare) = refname.strip_prefix("refs/tags/") {
            outer_tag_checked = true;
            let anchors = TagAnchors::for_update(bare, commit_pin, raw)?;
            tree_pin = anchors.tree;
            commit_pin = anchors.commit;
        }
        Ok(())
    })
    .map_err(|e| BoltError::from(e).prefix(format_args!("ref {safe_ref}")))?;
    Ok((kind, target_oid, tree_pin, commit_pin))
}

/// Check whether `refs/tags/<bare>` carries any BLAKE3 anchor (`+b3-`, `+blake3-`, `Bolt-Tree:`, or `Bolt-Commit:`).
pub fn tag_has_bolt_anchor(repo: &mut GitRepo, bare: &str) -> Result<bool, String> {
    let full_ref = format!("refs/tags/{}", bare_tag_name(bare));
    if extract_digest_pin_from_refname(&full_ref)?.is_some() {
        return Ok(true);
    }
    let Some(oid) = resolve_tag_ref(repo, &full_ref)? else {
        return Ok(false);
    };
    let (kind, raw) = repo.read_object_oid(&oid).map_err(|e| e.message)?;
    if kind != ObjKind::Tag || !tag_body_mentions_bolt_anchor(&raw) {
        return Ok(false);
    }
    let parsed = parse_anchor_tag_object(&raw)?;
    Ok(parsed.tree_digest.is_some() || parsed.commit_digest.is_some())
}

/// Verify tags matching `filter` (`All`, `Anchored`, or `DigestBoundOnly`) using a shared
/// `VerifySession` (O(tags + commits)), optionally capturing disagreeing raw object bytes into
/// `sink` on any `StatedDigest` failure.
pub fn verify_all_anchor_tags_in_session(
    repo: &mut GitRepo,
    filter: TagFilter,
    opts: VerifyTagOpts,
    session: &mut crate::chain::VerifySession,
    sink: Option<&EvidenceSink>,
) -> Result<usize, BoltError> {
    if !opts.allow_shallow && !matches!(opts.mode, VerifyTagMode::TreeOnly) && repo.has_shallow_grafts() {
        return Err(BoltError::policy("repository is a shallow clone (unshallow first)"));
    }
    let tags = repo.for_each_ref_oid(Some("refs/tags")).map_err(BoltError::policy)?;
    let mut verified = 0usize;
    for (refname, tag_oid) in tags {
        let preloaded = match filter {
            TagFilter::All => None,
            TagFilter::DigestBoundOnly => {
                if extract_digest_pin_from_refname(&refname).map_err(BoltError::policy)?.is_none() {
                    continue;
                }
                None
            }
            TagFilter::Anchored => {
                let has_name_pin = extract_digest_pin_from_refname(&refname).map_err(BoltError::policy)?.is_some();
                let (kind, _) = repo.object_info_oid(&tag_oid).map_err(|e| BoltError::policy(e.message))?;
                if kind != ObjKind::Tag {
                    if !has_name_pin {
                        continue;
                    }
                    None
                } else {
                    let (kind, raw) = repo.read_object_oid(&tag_oid).map_err(|e| BoltError::policy(e.message))?;
                    let has_body_anchor = tag_body_mentions_bolt_anchor(&raw);
                    if !has_name_pin && !has_body_anchor {
                        continue;
                    }
                    Some((kind, raw))
                }
            }
        };
        if let Err(err) = verify_anchor_tag_oid(repo, &refname, &tag_oid, preloaded, opts, Some(session)) {
            if let Some(s) = sink {
                let target = peel_to_commit_oid(repo, &tag_oid).unwrap_or(tag_oid);
                return Err(s.capture_stated_oid(repo, target, err));
            }
            return Err(err);
        }
        verified += 1;
    }
    Ok(verified)
}

/// Verify tags matching `filter` (`All`, `Anchored`, or `DigestBoundOnly`), preserving
/// structured disagreement vs. policy errors.
pub fn verify_all_anchor_tags(repo: &mut GitRepo, filter: TagFilter, opts: VerifyTagOpts) -> Result<usize, BoltError> {
    let mut session = crate::chain::VerifySession::new(opts.allow_shallow);
    verify_all_anchor_tags_in_session(repo, filter, opts, &mut session, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_anchor_tag_supports_v5_b3_and_legacy_blake3_and_rejects_conflicts() {
        let t_dig = [0xaa; 32];
        let c_dig = [0xbb; 32];
        let evil_dig = [0xcc; 32];
        let t_b3 = crate::base32::to_crockford_32_v0(&t_dig);
        let c_b3 = crate::base32::to_crockford_32_v0(&c_dig);
        let evil_b3 = crate::base32::to_crockford_32_v0(&evil_dig);
        let t_b3_v1 = to_crockford_32(&t_dig);
        let c_b3_v1 = to_crockford_32(&c_dig);
        let t_hex = to_hex(&t_dig);
        let c_hex = to_hex(&c_dig);

        // Frozen Dec 20 v5 Crockford Base32 trailers (version nibble 0 -> '0'/'g'):
        let raw_v5 = format!(
            "object {}\ntype commit\ntag v5.0.0\ntagger Alice <a@e> 1 +0000\n\nRelease v5.0.0\n\nBolt-Tree: b3:{t_b3}\nBolt-Commit: b3:{c_b3}\n-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\nBolt-Tree: b3:{evil_b3}\n",
            "1".repeat(40)
        );
        let p_v5 = parse_anchor_tag_object(raw_v5.as_bytes()).expect("v5 tag must parse and ignore unsigned trailer");
        assert_eq!(p_v5.inner_name, "v5.0.0");
        assert_eq!(p_v5.tree_digest, Some(TreeDigestPin::H3(crate::canonical::H3Digest::from_bytes(t_dig))));
        assert_eq!(p_v5.commit_digest, Some(CommitDigestPin::H3(crate::canonical::H3Digest::from_bytes(c_dig))));

        // Read-only legacy hex trailers:
        let raw_leg = format!(
            "object {}\ntype commit\ntag v1.4.0\ntagger Alice <a@e> 1 +0000\n\nRelease v1.4.0\n\nBolt-Tree: blake3:{t_hex}\nBolt-Commit: blake3:{c_hex}\n",
            "1".repeat(40)
        );
        let p_leg = parse_anchor_tag_object(raw_leg.as_bytes()).expect("legacy tag must parse read-only");
        assert_eq!(p_leg.tree_digest, Some(TreeDigestPin::LegacyH1(t_dig)));
        assert_eq!(p_leg.commit_digest, Some(CommitDigestPin::LegacyH1(c_dig)));

        let dup =
            format!("object {}\ntype commit\ntag v5.0.0\ntagger Alice <a@e> 1 +0000\n\nBolt-Commit: b3:{c_b3}\nBolt-Commit: b3:{evil_b3}\n", "1".repeat(40));
        assert!(parse_anchor_tag_object(dup.as_bytes()).is_err());

        let bad_fmt = format!("object {}\ntype commit\ntag v5.0.0\ntagger Alice <a@e> 1 +0000\n\nBolt-Commit: sha256:{c_hex}\n", "1".repeat(40));
        assert!(parse_anchor_tag_object(bad_fmt.as_bytes()).is_err());

        let mut non_utf8 = format!("object {}\ntype commit\ntag v5.0.0\ntagger Ren", "1".repeat(40)).into_bytes();
        non_utf8.push(0xe9);
        non_utf8.extend_from_slice(format!(" <r@e> 1 +0000\n\nBolt-Tree: b3:{t_b3}\n").as_bytes());
        let p2 = parse_anchor_tag_object(&non_utf8).expect("non-UTF-8 tagger must parse");
        assert_eq!(p2.tree_digest, Some(TreeDigestPin::H3(crate::canonical::H3Digest::from_bytes(t_dig))));

        // Current b31 trailers (still `Bolt-Tree: b3:` with version nibble 1 -> '1'/'h'!) + prose quoting `Bolt-Tree:`:
        let raw_b31 = format!(
            "object {}\ntype commit\ntag v6.0.0\ntagger Alice <a@e> 1 +0000\n\nRelease v6.0.0\n\nExample in prose:\nBolt-Tree: not-a-trailer\n\nBolt-Tree: b3:{t_b3_v1}\nBolt-Commit: b3:{c_b3_v1}\n-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n",
            "1".repeat(40)
        );
        let p_b31 = parse_anchor_tag_object(raw_b31.as_bytes()).expect("b31 tag with prose Bolt-Tree must parse");
        assert_eq!(p_b31.tree_digest, Some(TreeDigestPin::B31(B31Digest::from_bytes(t_dig))));
        assert_eq!(p_b31.commit_digest, Some(CommitDigestPin::B31(B31Digest::from_bytes(c_dig))));

        // Plain release tag whose prose mentions `Bolt-Tree:` in an earlier paragraph is NOT an anchor tag.
        let prose_only =
            format!("object {}\ntype commit\ntag v1.0.0\ntagger Alice <a@e> 1 +0000\n\nBolt-Tree: docs-example\n\nReal final paragraph.\n", "1".repeat(40));
        assert!(!tag_body_mentions_bolt_anchor(prose_only.as_bytes()));
    }
}
