//! Policy (`.bolt/policy`), lockfile (`.bolt/pins.lock`), and fail-closed
//! GitHub Actions workflow `uses:` parsing.
//!
//! Workflow YAML files are strictly read-only — `git-bolt` never writes `# blake3:`
//! comments into `.github/workflows/*.yml`, keeping Dependabot bumps clean.

use crate::base32::{decode_crockford_32, decode_crockford_32_v0, to_crockford_32, to_crockford_32_v0};
use crate::canonical::{B3Digest, DigestProfile, sanitize_for_tty};
use crate::fsutil::read_bounded_regular_file;
use crate::git::GitOid;
use crate::hex::{decode_lower_hex, to_hex};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Header line required at the top of `.bolt/policy` (and personal policy files).
pub const POLICY_HEADER: &str = "# git-bolt-policy-v2";

/// Header line written at the top of `.bolt/pins.lock` (v4: 4-column TSV with `b3:<52-crockford>` v1).
pub const LOCKFILE_HEADER: &str = "# git-bolt-pins-v4";

/// Read-only frozen 5.0/5.1 `.bolt/pins.lock` header (v3: 3-column TSV with `b3:<52-crockford>`).
pub const V3_LOCKFILE_HEADER: &str = "# git-bolt-pins-v3";

/// Read-only legacy `.bolt/pins.lock` header (v2: 3-column TSV with `blake3:<64-hex>`).
pub const LEGACY_LOCKFILE_HEADER: &str = "# git-bolt-pins-v2";

/// Default repo-relative policy path.
pub const DEFAULT_POLICY_REL: &str = ".bolt/policy";

/// Default repo-relative lockfile path.
pub const DEFAULT_LOCKFILE_REL: &str = ".bolt/pins.lock";

/// Digest scope for a dependency pin (`tree` = fast `--depth=1` `b3_tree`;
/// `commit` = full-history `b3_commit` back to root).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PinScope {
    Tree,
    Commit,
}

impl PinScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tree => "tree",
            Self::Commit => "commit",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "tree" => Ok(Self::Tree),
            "commit" => Ok(Self::Commit),
            other => Err(format!("invalid pin scope {other:?} (expected `tree` or `commit`)")),
        }
    }
}

/// Handling of workflow dependencies not explicitly listed in policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnlistedPolicy {
    Error,
    Ignore,
}

impl UnlistedPolicy {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "error" => Ok(Self::Error),
            "ignore" => Ok(Self::Ignore),
            other => Err(format!("invalid `unlisted` policy {other:?} (expected `error` or `ignore`)")),
        }
    }
}

/// A parsed external Git `uses:` reference from a GitHub Actions workflow file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowPin {
    pub source: PathBuf,
    pub line_no: usize,
    pub repo: String,
    pub subpath: Option<String>,
    pub git_ref: String,
    pub git_oid: Option<GitOid>,
}

/// A single human-authored policy layer (`.bolt/policy`, `.git/bolt/policy`, or `~/.config/git-bolt/policy`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyLayer {
    pub label: String,
    pub unlisted: UnlistedPolicy,
    /// Repositories requiring a Git-verified signed anchor tag (`git verify-tag`).
    pub signed_tags: BTreeMap<String, PinScope>,
    /// Explicit `pin <repo> [tree|commit]` requirements declared in policy.
    pub required_pins: BTreeMap<String, PinScope>,
}

/// A machine-maintained entry in `.bolt/pins.lock`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockEntry {
    pub scope: PinScope,
    pub digest: B3Digest,
    pub profile: DigestProfile,
}

impl LockEntry {
    pub fn display_digest(self) -> String {
        match self.profile {
            DigestProfile::B31 => format!("{}:b3:{}", self.scope.as_str(), to_crockford_32(&self.digest)),
            DigestProfile::V3 => format!("{}:b3:{}", self.scope.as_str(), to_crockford_32_v0(&self.digest)),
            DigestProfile::H1 => format!("{}:blake3:{}", self.scope.as_str(), to_hex(&self.digest)),
        }
    }
}

/// Validate a GitHub `owner` or `repo` path segment strictly.
pub fn is_valid_repo_segment(seg: &str) -> bool {
    !seg.is_empty() && seg != "." && seg != ".." && !seg.starts_with('-') && seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Normalize GitHub `owner/repo` slugs to ASCII lowercase; lowercase URL scheme & host
/// (preserving `user:password@` userinfo and path case!).
pub fn normalize_repo_key(repo: &str) -> String {
    if let Some((scheme, rest)) = repo.split_once("://") {
        let lower_scheme = scheme.to_ascii_lowercase();
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let lower_auth = match authority.rsplit_once('@') {
            Some((userinfo, host)) => format!("{userinfo}@{}", host.to_ascii_lowercase()),
            None => authority.to_ascii_lowercase(),
        };
        format!("{lower_scheme}://{lower_auth}{}", &rest[authority_end..])
    } else {
        repo.to_ascii_lowercase()
    }
}

pub fn validate_remote_spec(spec: &str, allow_custom_remotes: bool) -> Result<(), String> {
    if spec.is_empty() || spec.starts_with('-') || spec.chars().any(|c| c.is_control() || c.is_ascii_whitespace()) {
        return Err(format!("invalid remote repository specifier {:?}", sanitize_for_tty(spec)));
    }
    if spec.starts_with("https://") || spec.starts_with("http://") || spec.starts_with("file://") || spec.starts_with("ssh://") {
        if allow_custom_remotes {
            return Ok(());
        }
        return Err(format!("refusing custom URL remote specifier {:?} (pass --allow-custom-remotes or --map to opt in)", sanitize_for_tty(spec)));
    }
    if let Some((owner, repo)) = spec.split_once('/') {
        if !repo.contains('/') && is_valid_repo_segment(owner) && is_valid_repo_segment(repo) {
            return Ok(());
        }
    }
    Err(format!("unsupported remote repository specifier {:?} (expected `owner/repo`)", sanitize_for_tty(spec)))
}

fn for_each_headered_line(path: &Path, expected_header: &str, kind: &str, mut f: impl FnMut(usize, &str) -> Result<(), String>) -> Result<(), String> {
    let raw = read_bounded_regular_file(path)?;
    let mut lines = raw.lines().enumerate();
    let Some((_, first)) = lines.next() else {
        return Err(format!("{}:1: empty {kind} (expected header {expected_header:?})", path.display()));
    };
    if first.trim_end_matches('\r') != expected_header {
        return Err(format!("{}:1: expected header {expected_header:?}", path.display()));
    }
    for (idx, raw_line) in lines {
        f(idx + 1, raw_line.trim_end_matches('\r'))?;
    }
    Ok(())
}

/// Parse a strict `# git-bolt-policy-v2` file.
pub fn parse_policy_file(path: &Path, label: &str) -> Result<PolicyLayer, String> {
    let mut unlisted: Option<UnlistedPolicy> = None;
    let mut signed_tags: BTreeMap<String, PinScope> = BTreeMap::new();
    let mut required_pins: BTreeMap<String, PinScope> = BTreeMap::new();

    for_each_headered_line(path, POLICY_HEADER, "policy file", |lineno, raw_line| {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
        }
        if let Some(rest) = line.strip_prefix("unlisted") {
            let Some(rhs) = rest.trim_start().strip_prefix('=') else {
                return Err(format!("{}:{lineno}: expected `unlisted = error|ignore`", path.display()));
            };
            if unlisted.is_some() {
                return Err(format!("{}:{lineno}: duplicate `unlisted` directive", path.display()));
            }
            unlisted = Some(UnlistedPolicy::parse(rhs.trim()).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?);
            return Ok(());
        }

        let mut toks = line.split_whitespace();
        let (directive, target) = match toks.next().unwrap_or("") {
            "signed-tag" => ("signed-tag", &mut signed_tags),
            "pin" => ("pin", &mut required_pins),
            other => return Err(format!("{}:{lineno}: unknown policy directive {:?}", path.display(), sanitize_for_tty(other))),
        };
        let (Some(repo_tok), scope_tok, None) = (toks.next(), toks.next(), toks.next()) else {
            return Err(format!("{}:{lineno}: expected `{directive} <owner/repo> [tree|commit]`", path.display()));
        };
        validate_remote_spec(repo_tok, true).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
        let repo = normalize_repo_key(repo_tok);
        let scope = scope_tok.map_or(Ok(PinScope::Tree), PinScope::parse).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
        if target.insert(repo.clone(), scope).is_some() {
            return Err(format!("{}:{lineno}: duplicate `{directive}` rule for {repo:?}", path.display()));
        }
        Ok(())
    })?;

    Ok(PolicyLayer { label: label.to_owned(), unlisted: unlisted.unwrap_or(UnlistedPolicy::Error), signed_tags, required_pins })
}

/// Parse a strict 4-column `# git-bolt-pins-v4` (`b3:<52>` v1) or read-only 3-column
/// `# git-bolt-pins-v3` (`b3:<52>`) / `# git-bolt-pins-v2` (`blake3:<64-hex>`) lockfile.
pub fn parse_lockfile(path: &Path) -> Result<BTreeMap<(String, GitOid), LockEntry>, String> {
    let raw = read_bounded_regular_file(path)?;
    let mut lines = raw.lines().enumerate();
    let Some((_, first)) = lines.next() else {
        return Err(format!("{}:1: empty lockfile (expected header {LOCKFILE_HEADER:?})", path.display()));
    };
    let header = first.trim_end_matches('\r');
    let profile = match header {
        LOCKFILE_HEADER => DigestProfile::B31,
        V3_LOCKFILE_HEADER => DigestProfile::V3,
        LEGACY_LOCKFILE_HEADER => DigestProfile::H1,
        _ => return Err(format!("{}:1: expected header {LOCKFILE_HEADER:?} (or legacy {V3_LOCKFILE_HEADER:?} / {LEGACY_LOCKFILE_HEADER:?})", path.display())),
    };

    let mut out: BTreeMap<(String, GitOid), LockEntry> = BTreeMap::new();
    for (idx, raw_line) in lines {
        let lineno = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut cols = line.split('\t');
        let (repo_col, oid_col, scope, digest) = match profile {
            DigestProfile::B31 => {
                let (Some(repo_col), Some(oid_col), Some(scope_col), Some(dig_col), None) = (cols.next(), cols.next(), cols.next(), cols.next(), cols.next())
                else {
                    return Err(format!("{}:{lineno}: expected 4 tab-separated columns `<repo>\\t<oid>\\t<tree|commit>\\tb3:<52-crockford>`", path.display()));
                };
                let scope = PinScope::parse(scope_col).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
                let b3 = dig_col.strip_prefix("b3:").ok_or_else(|| {
                    format!("{}:{lineno}: invalid digest column {:?} (expected `b3:<52-crockford>`)", path.display(), sanitize_for_tty(dig_col))
                })?;
                let digest = decode_crockford_32(b3).map_err(|e| format!("{}:{lineno}: invalid b3 digest: {e}", path.display()))?;
                (repo_col, oid_col, scope, digest)
            }
            DigestProfile::V3 => {
                let (Some(repo_col), Some(oid_col), Some(digest_col), None) = (cols.next(), cols.next(), cols.next(), cols.next()) else {
                    return Err(format!("{}:{lineno}: expected 3 tab-separated columns `<repo>\\t<oid>\\t(tree|commit):b3:<52-crockford>`", path.display()));
                };
                let (scope, b3) = digest_col
                    .split_once(":b3:")
                    .and_then(|(s, h)| PinScope::parse(s).ok().map(|sc| (sc, h)))
                    .ok_or_else(|| format!("{}:{lineno}: invalid legacy v3 digest column {:?}", path.display(), sanitize_for_tty(digest_col)))?;
                let digest = decode_crockford_32_v0(b3).map_err(|e| format!("{}:{lineno}: invalid legacy v3 b3 digest: {e}", path.display()))?;
                (repo_col, oid_col, scope, digest)
            }
            DigestProfile::H1 => {
                let (Some(repo_col), Some(oid_col), Some(digest_col), None) = (cols.next(), cols.next(), cols.next(), cols.next()) else {
                    return Err(format!("{}:{lineno}: expected 3 tab-separated columns `<repo>\\t<oid>\\t(tree|commit):blake3:<64-hex>`", path.display()));
                };
                let (scope, hex) = digest_col
                    .split_once(":blake3:")
                    .and_then(|(s, h)| PinScope::parse(s).ok().map(|sc| (sc, h)))
                    .ok_or_else(|| format!("{}:{lineno}: invalid legacy v2 digest column {:?}", path.display(), sanitize_for_tty(digest_col)))?;
                let digest = decode_lower_hex::<32>(hex).map_err(|e| format!("{}:{lineno}: invalid blake3 digest: {e}", path.display()))?;
                (repo_col, oid_col, scope, digest)
            }
        };
        validate_remote_spec(repo_col, true).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
        let repo = normalize_repo_key(repo_col);
        let oid = GitOid::from_hex_auto(oid_col).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
        let entry = LockEntry { scope, digest, profile };
        match out.entry((repo, oid)) {
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(entry);
            }
            std::collections::btree_map::Entry::Occupied(o) if *o.get() != entry => {
                let prev = *o.get();
                let (repo, _) = o.key();
                return Err(format!(
                    "{}:{lineno}: conflicting lockfile entries for {}@{}: {} vs {}",
                    path.display(),
                    repo,
                    oid.to_hex(),
                    prev.display_digest(),
                    entry.display_digest()
                ));
            }
            std::collections::btree_map::Entry::Occupied(_) => {}
        }
    }
    Ok(out)
}

/// Resolve the user's global personal policy path (`$XDG_CONFIG_HOME/git-bolt/policy`
/// or `~/.config/git-bolt/policy`).
pub fn default_user_policy_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("git-bolt").join("policy"));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(|h| PathBuf::from(h).join(".config").join("git-bolt").join("policy"))
}

// --- Fail-closed GitHub Actions workflow YAML `uses:` scanner (block-scalar & flow-aware) ---

/// Scan a YAML quoted scalar starting at `bytes[start]` (`b'"'` or `b'\''`).
/// Returns `(end_idx, closed, has_escape)` where `end_idx` is the closing quote
/// index (or `bytes.len()` if unclosed).
fn scan_yaml_quoted(bytes: &[u8], start: usize) -> (usize, bool, bool) {
    let q = bytes[start];
    let mut i = start + 1;
    let mut has_escape = false;
    while i < bytes.len() {
        if q == b'"' && bytes[i] == b'\\' {
            has_escape = true;
            i = (i + 2).min(bytes.len());
            continue;
        }
        if q == b'\'' && bytes[i] == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
            i += 2;
            continue;
        }
        if bytes[i] == q {
            return (i, true, has_escape);
        }
        i += 1;
    }
    (bytes.len(), false, has_escape)
}

fn strip_yaml_dashes(mut s: &str) -> &str {
    while let Some(rest) = s.strip_prefix('-').filter(|r| r.is_empty() || r.starts_with(char::is_whitespace)) {
        s = rest.trim_start();
    }
    s
}

/// Split a YAML mapping line into `(key, value)` at the first quote-aware `is_yaml_colon_sep`.
fn split_yaml_key_value(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut at_node_start = true;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if at_node_start && matches!(b, b'\'' | b'"') {
            let (end, closed, _) = scan_yaml_quoted(bytes, i);
            if !closed {
                return None;
            }
            i = end + 1;
            at_node_start = false;
            continue;
        }
        if is_yaml_colon_sep(bytes, i) {
            return Some((&s[..i], &s[i + 1..]));
        }
        at_node_start = false;
        i += 1;
    }
    None
}

/// Fail-closed backstop: true when `code` contains `uses` followed by optional whitespace and `:`
/// at a word boundary, regardless of flow quote-continuation tricks.
fn contains_flow_uses_key(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i + 5 <= bytes.len() {
        if &bytes[i..i + 4] == b"uses" {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_';
            if prev_ok {
                let mut j = i + 4;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if bytes.get(j) == Some(&b':') {
                    return true;
                }
                if matches!(bytes.get(j), Some(b'"' | b'\'')) {
                    let mut k = j + 1;
                    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if bytes.get(k) == Some(&b':') {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn strip_yaml_comment_outside_quotes(line: &str, starts_in_plain: bool, starts_in_flow: bool) -> Result<&str, &'static str> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut at_node_start = !starts_in_plain;
    let mut flow_depth = usize::from(starts_in_flow);
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if matches!(b, b'{' | b'[') && (flow_depth > 0 || at_node_start) {
            flow_depth += 1;
            at_node_start = true;
            i += 1;
            continue;
        }
        if matches!(b, b'}' | b']') && flow_depth > 0 {
            flow_depth -= 1;
            at_node_start = false;
            i += 1;
            continue;
        }
        if (flow_depth > 0 && matches!(b, b',' | b'?'))
            || (at_node_start && b == b'?' && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace()))
            || is_yaml_colon_sep(bytes, i)
            || (at_node_start && b == b'-' && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace()))
        {
            at_node_start = true;
            i += 1;
            continue;
        }
        if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return Ok(&line[..i]);
        }
        if at_node_start && matches!(b, b'\'' | b'"') {
            let (end, closed, _) = scan_yaml_quoted(bytes, i);
            if !closed {
                return Err("multi-line quoted YAML scalar is not supported; use a single-line string or block scalar (`|` / `>`)");
            }
            i = end + 1;
            at_node_start = false;
            continue;
        }
        if at_node_start && matches!(b, b'&' | b'!') {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b',' | b'{' | b'}' | b'[' | b']') {
                i += 1;
            }
            continue;
        }
        at_node_start = false;
        i += 1;
    }
    Ok(line)
}

fn split_yaml_value(rhs: &str) -> Result<&str, &'static str> {
    let trimmed = rhs.trim_start();
    if matches!(trimmed.as_bytes().first(), Some(b'\'' | b'"')) {
        let (end, closed, has_escape) = scan_yaml_quoted(trimmed.as_bytes(), 0);
        if !closed {
            return Err("multi-line quoted YAML scalar is not supported; use a single-line string or block scalar (`|` / `>`)");
        }
        if has_escape {
            return Err("escaped characters inside quoted `uses:` value are not supported; use an unescaped string");
        }
        return Ok(&trimmed[1..end]);
    }
    Ok(strip_yaml_comment_outside_quotes(trimmed, false, false)?.trim())
}

/// True when `r` is a valid YAML block-scalar indicator (`|` or `>` followed by at most
/// one chomping indicator `+`/`-` and/or one indentation digit `1`..=`9`).
fn is_yaml_block_scalar_header(r: &str) -> bool {
    let Some(rest) = r.strip_prefix('|').or_else(|| r.strip_prefix('>')) else {
        return false;
    };
    let mut saw_chomp = false;
    let mut saw_digit = false;
    for b in rest.bytes() {
        if matches!(b, b'+' | b'-') && !saw_chomp {
            saw_chomp = true;
        } else if (b'1'..=b'9').contains(&b) && !saw_digit {
            saw_digit = true;
        } else {
            return false;
        }
    }
    true
}

/// True when `bytes[i]` is a YAML mapping value separator `:` (not an embedded colon such
/// as `https://...` or `ubuntu:22.04`).
fn is_yaml_colon_sep(bytes: &[u8], i: usize) -> bool {
    bytes[i] == b':' && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace() || matches!(bytes[i + 1], b',' | b'}' | b']'))
}

/// Strip a leading YAML document-start marker (`---`) and any number of leading node
/// properties (`&anchor`, `!tag`) separated by ASCII whitespace.
fn strip_yaml_doc_and_properties(mut s: &str) -> &str {
    loop {
        let t = s.trim_start();
        if let Some(rest) = t.strip_prefix("---") {
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                s = rest.trim_start();
                continue;
            }
        }
        if t.starts_with('&') || t.starts_with('!') {
            if let Some((_, rest)) = t.split_once(char::is_whitespace) {
                s = rest.trim_start();
                continue;
            }
        }
        return t;
    }
}

fn line_opens_flow(after_dash: &str) -> bool {
    let stripped = strip_yaml_doc_and_properties(after_dash);
    if stripped.starts_with('{') || stripped.starts_with('[') {
        return true;
    }
    if let Some((_, v)) = split_yaml_key_value(stripped) {
        let val = strip_yaml_doc_and_properties(v);
        if val.starts_with('{') || val.starts_with('[') {
            return true;
        }
    }
    false
}

/// Scan a comment-stripped workflow line in flow context using YAML 1.2 node-start quote rules.
/// Returns `Ok((has_uses_key, bracket_delta, ends_in_plain_scalar))` or `Err(reason)` on
/// unclosed/multi-line quoted scalars so continuation lines cannot hide `uses:` keys or
/// desynchronize `flow_depth`.
fn scan_flow_line(code: &str, starts_in_plain: bool) -> Result<(bool, isize, bool), &'static str> {
    let bytes = code.as_bytes();
    let mut i = 0usize;
    let mut expect_key = !starts_in_plain;
    let mut at_node_start = !starts_in_plain;
    let mut delta = 0isize;
    let mut saw_uses = contains_flow_uses_key(code);
    let mut ends_in_plain = starts_in_plain;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if matches!(b, b'{' | b'[') {
            delta += 1;
            expect_key = true;
            at_node_start = true;
            ends_in_plain = false;
            i += 1;
            continue;
        }
        if matches!(b, b',' | b'?') {
            expect_key = true;
            at_node_start = true;
            ends_in_plain = false;
            i += 1;
            continue;
        }
        if matches!(b, b'}' | b']') {
            delta -= 1;
            expect_key = false;
            at_node_start = false;
            ends_in_plain = false;
            i += 1;
            continue;
        }
        // Always consume `:` (including JSON-style `"key":"val"`) so `i` strictly advances.
        if b == b':' {
            expect_key = false;
            at_node_start = true;
            ends_in_plain = false;
            i += 1;
            continue;
        }
        let (tok, is_suspicious_escape, is_quoted) = if at_node_start && (b == b'"' || b == b'\'') {
            let (end, closed, has_escape) = scan_yaml_quoted(bytes, i);
            if !closed {
                return Err("multi-line or unclosed quoted YAML scalar in flow collection is not supported");
            }
            let inner = &code[i + 1..end];
            i = end + 1;
            ends_in_plain = false;
            (inner, b == b'"' && has_escape, true)
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b',' | b'{' | b'}' | b'[' | b']') && !is_yaml_colon_sep(bytes, i) {
                i += 1;
            }
            if i == start {
                i += 1;
            }
            ends_in_plain = true;
            (&code[start..i], false, false)
        };
        if at_node_start && !is_quoted && (tok.starts_with('&') || tok.starts_with('!')) {
            // Node properties (`&anchor`, `!!str`) attach to the following node token.
            ends_in_plain = false;
            continue;
        }
        let rest = code[i..].trim_start();
        let followed_by_colon = rest.starts_with(':');
        let could_colon_next_line = rest.is_empty();
        if expect_key && !is_quoted && tok.starts_with('*') && (followed_by_colon || could_colon_next_line) {
            saw_uses = true;
        }
        if expect_key && (followed_by_colon || could_colon_next_line) && (tok == "uses" || is_suspicious_escape) {
            saw_uses = true;
        }
        expect_key = false;
        at_node_start = false;
    }
    Ok((saw_uses, delta, ends_in_plain))
}

fn detect_unsupported_uses_syntax(after_dash: &str, in_flow: bool, starts_in_plain: bool) -> Result<Option<(isize, bool)>, &'static str> {
    let stripped = strip_yaml_doc_and_properties(after_dash);
    if stripped.strip_prefix("\"uses\"").or_else(|| stripped.strip_prefix("'uses'")).is_some_and(|rest| rest.trim_start().starts_with(':')) {
        return Err("quoted `uses` key is not supported; use plain `uses: owner/repo@<sha>`");
    }
    if stripped.starts_with('"') {
        let (end, closed, has_esc) = scan_yaml_quoted(stripped.as_bytes(), 0);
        if has_esc && (!closed || stripped[end + 1..].trim_start().starts_with(':')) {
            return Err("escaped or multi-line quoted YAML mapping key is not supported; use plain `uses: owner/repo@<sha>`");
        }
    }
    if stripped.strip_prefix('?').is_some_and(|r| r.is_empty() || r.starts_with(char::is_whitespace)) {
        return Err("explicit YAML `?` mapping key is not supported; use plain `uses: owner/repo@<sha>`");
    }
    if stripped.starts_with('*') {
        return Err("YAML alias mapping key (`*...`) is not supported; use plain `uses: owner/repo@<sha>`");
    }
    if stripped != after_dash && stripped.strip_prefix("uses").is_some_and(|r| r.trim_start().starts_with(':')) {
        return Err("anchored, tagged, or document-prefixed `uses:` key is not supported; use plain `uses: owner/repo@<sha>`");
    }
    let is_flow_line = in_flow || line_opens_flow(after_dash);
    if is_flow_line {
        let (has_uses, delta, ends_in_plain) = scan_flow_line(stripped, in_flow && starts_in_plain)?;
        if has_uses {
            return Err("flow-collection `{ uses: ... }` is not supported; use standard block `uses: owner/repo@<sha>`");
        }
        return Ok(Some((delta, ends_in_plain)));
    }
    if (stripped.contains('{') || stripped.contains('[')) && contains_flow_uses_key(stripped) {
        return Err("flow-collection `{ uses: ... }` is not supported; use standard block `uses: owner/repo@<sha>`");
    }
    Ok(None)
}

enum UsesLine {
    Pin(WorkflowPin),
    IgnoredUses,
    NonUses { flow_update: Option<(isize, bool)> },
}

#[derive(Default)]
struct YamlBlockState {
    block_indent: Option<usize>,
    flow_depth: usize,
    flow_in_plain: bool,
}

impl YamlBlockState {
    fn scan_line(&mut self, source: &Path, line_no: usize, line: &str) -> Result<Option<WorkflowPin>, String> {
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let trimmed = line.trim_start();
        if let Some(bi) = self.block_indent {
            if trimmed.is_empty() || indent > bi {
                return Ok(None);
            }
            self.block_indent = None;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(None);
        }
        let code = strip_yaml_comment_outside_quotes(trimmed, self.flow_depth > 0 && self.flow_in_plain, self.flow_depth > 0)
            .map_err(|r| format!("{}:{line_no}: {r}", source.display()))?;
        let after_dash = strip_yaml_dashes(code);
        match parse_uses_after_dash(source, line_no, after_dash, self.flow_depth > 0, self.flow_in_plain)? {
            UsesLine::Pin(pin) => Ok(Some(pin)),
            UsesLine::IgnoredUses => Ok(None),
            UsesLine::NonUses { flow_update } => {
                if let Some((delta, ends_in_plain)) = flow_update {
                    // YAML forbids block scalars inside flow collections; only update flow state.
                    self.flow_depth = self.flow_depth.saturating_add_signed(delta);
                    self.flow_in_plain = self.flow_depth > 0 && ends_in_plain;
                    return Ok(None);
                }
                // Measure the actual mapping-key column so `- name: |` followed by sibling `uses:`
                // at column `indent + 2` exits the block scalar cleanly instead of skipping `uses:`.
                let key_indent = indent + (code.len() - after_dash.len());
                if let Some((key, rhs)) = split_yaml_key_value(after_dash) {
                    if key.trim() == "uses" {
                        return Ok(None);
                    }
                    let val = strip_yaml_doc_and_properties(rhs);
                    if is_yaml_block_scalar_header(val.trim()) {
                        self.block_indent = Some(key_indent);
                        return Ok(None);
                    }
                    if matches!(val.as_bytes().first(), Some(b'"' | b'\'')) && !scan_yaml_quoted(val.as_bytes(), 0).1 {
                        return Err(format!(
                            "{}:{line_no}: multi-line quoted YAML scalar is not supported; use a single-line string or block scalar (`|` / `>`)",
                            source.display()
                        ));
                    }
                }
                Ok(None)
            }
        }
    }
}

fn parse_uses_after_dash(source: &Path, line_no: usize, after_dash: &str, in_flow: bool, flow_in_plain: bool) -> Result<UsesLine, String> {
    let Some(rhs) = (!in_flow).then(|| after_dash.strip_prefix("uses").and_then(|s| s.trim_start().strip_prefix(':'))).flatten() else {
        let flow_update =
            detect_unsupported_uses_syntax(after_dash, in_flow, flow_in_plain).map_err(|reason| format!("{}:{line_no}: {reason}", source.display()))?;
        return Ok(UsesLine::NonUses { flow_update });
    };
    let val = split_yaml_value(rhs).map_err(|r| format!("{}:{line_no}: {r}", source.display()))?;
    if val.is_empty() || val.starts_with('|') || val.starts_with('>') || val.starts_with('&') || val.starts_with('*') || val.contains("${{") {
        return Err(format!(
            "{}:{line_no}: unsupported `uses:` syntax ({:?}); write single-line `uses: owner/repo@<sha>`",
            source.display(),
            sanitize_for_tty(val)
        ));
    }
    if val.starts_with("./") || val.starts_with(".\\") || val.starts_with("docker://") {
        return Ok(UsesLine::IgnoredUses);
    }
    let Some((target, git_ref)) = val.rsplit_once('@') else {
        return Err(format!("{}:{line_no}: `uses:` entry {:?} is missing `@<ref>`", source.display(), sanitize_for_tty(val)));
    };
    let Some((owner, rest)) = target.split_once('/') else {
        return Err(format!("{}:{line_no}: invalid GitHub `owner/repo` in `uses:` {:?}", source.display(), sanitize_for_tty(val)));
    };
    let (repo_name, subpath) = match rest.split_once('/') {
        Some((r, sub)) => (r, Some(sub.to_owned())),
        None => (rest, None),
    };
    if !is_valid_repo_segment(owner) || !is_valid_repo_segment(repo_name) {
        return Err(format!("{}:{line_no}: invalid GitHub `owner/repo` in `uses:` {:?}", source.display(), sanitize_for_tty(val)));
    }
    Ok(UsesLine::Pin(WorkflowPin {
        source: source.to_path_buf(),
        line_no,
        repo: format!("{}/{}", owner.to_ascii_lowercase(), repo_name.to_ascii_lowercase()),
        subpath,
        git_ref: git_ref.to_owned(),
        git_oid: GitOid::from_hex_auto(git_ref).ok(),
    }))
}

/// Parse a single workflow YAML line for an external `uses: owner/repo[/path]@<ref>` pin.
pub fn parse_workflow_uses_line(source: &Path, line_no: usize, line: &str) -> Result<Option<WorkflowPin>, String> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }
    let code = strip_yaml_comment_outside_quotes(trimmed, false, false).map_err(|r| format!("{}:{line_no}: {r}", source.display()))?;
    let after_dash = strip_yaml_dashes(code);
    match parse_uses_after_dash(source, line_no, after_dash, false, false)? {
        UsesLine::Pin(pin) => Ok(Some(pin)),
        UsesLine::IgnoredUses | UsesLine::NonUses { .. } => Ok(None),
    }
}

/// Validate that a workflow file uses only standard LF/CRLF line breaks (rejecting bare CR,
/// Unicode line breaks U+0085/U+2028/U+2029, and C0 controls other than TAB/LF/CR that YAML
/// 1.1 parsers may split differently from Rust `str::lines()`).
fn validate_workflow_line_breaks(path: &Path, raw: &str) -> Result<(), String> {
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\r' && bytes.get(i + 1) != Some(&b'\n') {
            return Err(format!("{}: contains bare CR (`\\r`) line break (ambiguous YAML line splitting)", path.display()));
        }
        if b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r') {
            return Err(format!("{}: contains disallowed control byte 0x{b:02x}", path.display()));
        }
    }
    if raw.chars().any(|c| matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}')) {
        return Err(format!("{}: contains non-ASCII YAML line separator (U+0085/U+2028/U+2029)", path.display()));
    }
    Ok(())
}

/// Parse all external `uses:` references from a GitHub Actions workflow YAML file.
pub fn parse_workflow_file(path: &Path) -> Result<Vec<WorkflowPin>, String> {
    let raw = read_bounded_regular_file(path)?;
    validate_workflow_line_breaks(path, &raw)?;
    let mut pins = Vec::new();
    let mut block = YamlBlockState::default();
    for (idx, line) in raw.lines().enumerate() {
        if let Some(pin) = block.scan_line(path, idx + 1, line)? {
            pins.push(pin);
        }
    }
    Ok(pins)
}

/// Collect workflow YAML files from explicit paths (files or directories), deduplicating
/// overlapping inputs while preserving first-occurrence order.
pub fn collect_workflow_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut push_unique = |p: PathBuf| {
        let key = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if seen.insert(key) {
            out.push(p);
        }
    };
    for p in paths {
        let meta = fs::symlink_metadata(p).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                format!("workflow path does not exist: {}", p.display())
            } else {
                format!("cannot inspect workflow path {}: {e}", p.display())
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlinked workflow path: {}", p.display()));
        }
        if meta.file_type().is_file() {
            push_unique(p.clone());
        } else if meta.file_type().is_dir() {
            let mut entries: Vec<PathBuf> = Vec::new();
            for entry in fs::read_dir(p).map_err(|e| format!("read dir {}: {e}", p.display()))? {
                let path = entry.map_err(|e| format!("read dir entry {}: {e}", p.display()))?.path();
                if matches!(path.extension().and_then(|s| s.to_str()), Some("yml" | "yaml")) {
                    entries.push(path);
                }
            }
            entries.sort();
            for f in entries {
                let fmeta = fs::symlink_metadata(&f).map_err(|e| format!("stat {}: {e}", f.display()))?;
                if fmeta.file_type().is_symlink() {
                    return Err(format!("refusing symlinked workflow file: {}", f.display()));
                }
                if fmeta.file_type().is_file() {
                    push_unique(f);
                }
            }
        } else {
            return Err(format!("unsupported workflow path: {}", p.display()));
        }
    }
    Ok(out)
}
