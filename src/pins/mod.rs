//! Read-only GitHub Actions & `.bolt/pins.lock` BLAKE3 pin verification
//! (`git bolt verify pins` & `git bolt lock`).
//!
//! - Workflow YAML files are strictly read-only (zero inline `# blake3:` comments,
//!   keeping Dependabot bumps clean).
//! - Default verification uses `--depth=1` `Bolt-Tree` (`b3_tree`) with `git ls-remote --tags`
//!   tag discovery in ephemeral temp repos (zero 281 MB clones, zero `--cache-dir` surface).
//! - Supports clean `.bolt/policy` (human) + `.bolt/pins.lock` (machine) separation and
//!   additive `--personal` policy overlays (`.git/bolt/policy` + `~/.config/git-bolt/policy`).

pub mod policy;

use crate::anchor::{AnchorDigestMode, verify_signed_anchor_tag_for_commit};
use crate::base32::to_crockford_32;
use crate::canonical::{B3Digest, ContextKeys, DigestProfile, sanitize_for_tty, sanitize_multiline_stderr};
use crate::chain::{
    ChainError, compute_commit_tree_b31_oid, compute_commit_tree_digest_oid, compute_commit_tree_v3_frozen, parse_commit_oid, peel_to_commit_oid,
    verify_commit_v3_frozen,
};
use crate::error::{BoltError, FailureKind};
use crate::evidence::{self, EvidenceSink};
use crate::fsutil::{FileLock, LockError, atomic_write_new_file, refuse_symlink};
use crate::git::{GitOid, GitRepo, ObjKind, ObjectFormat, TempDirGuard, resolve_real_git, scrubbed_git_cmd};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Output;

pub use policy::{
    DEFAULT_LOCKFILE_REL, DEFAULT_POLICY_REL, LOCKFILE_HEADER, LockEntry, POLICY_HEADER, PinScope, PolicyLayer, UnlistedPolicy, WorkflowPin,
    collect_workflow_files, default_user_policy_path, is_valid_repo_segment, normalize_repo_key, parse_lockfile, parse_policy_file, parse_workflow_file,
    parse_workflow_uses_line, validate_remote_spec,
};

/// Default GitHub base URL used to turn `owner/repo` slugs into clone URLs.
pub const DEFAULT_GITHUB_BASE: &str = "https://github.com";

/// Runtime options for [`verify_pins`] and [`lock_pins`].
#[derive(Clone, Debug)]
pub struct PinOptions {
    pub github_base: String,
    pub remote_map: BTreeMap<String, String>,
    pub allow_custom_remotes: bool,
    /// Force full-history `Bolt-Commit` verification on every pin (overrides `tree` scope).
    pub full_history: bool,
    /// Explicit CLI override for `unlisted` policy (`None` = use additive policy layers).
    pub unlisted_override: Option<UnlistedPolicy>,
}

impl Default for PinOptions {
    fn default() -> Self {
        Self {
            github_base: DEFAULT_GITHUB_BASE.to_owned(),
            remote_map: BTreeMap::new(),
            allow_custom_remotes: false,
            full_history: false,
            unlisted_override: None,
        }
    }
}

impl PinOptions {
    fn effective_unlisted(&self, layers: &[PolicyLayer]) -> UnlistedPolicy {
        self.unlisted_override.unwrap_or_else(|| {
            if layers.is_empty() || layers.iter().any(|l| l.unlisted == UnlistedPolicy::Error) { UnlistedPolicy::Error } else { UnlistedPolicy::Ignore }
        })
    }
}

/// Summary returned by a clean [`verify_pins`] run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinVerifyReport {
    pub files_scanned: usize,
    pub pins_verified: usize,
    pub pins_skipped_unlisted: usize,
    pub unique_commits_checked: usize,
    pub verified_lines: Vec<String>,
}

#[derive(Clone, Debug)]
struct FetchedPin {
    commit_oid: GitOid,
    /// Current canonical `b31` digest (`Tree` or `Commit` scope).
    digest: B3Digest,
    /// Frozen `5.0`/`5.1` `blake3-v3` digest (for read-only `# git-bolt-pins-v3` verification/upgrade).
    v3_digest: Option<B3Digest>,
    /// Read-only legacy `H1` digest (for `# git-bolt-pins-v2` verification/upgrade).
    legacy_h1_digest: Option<B3Digest>,
    /// Tip tree digests computed inside the same temp repo for `Tree -> Commit` scope upgrades.
    tip_tree_digest: Option<B3Digest>,
    tip_tree_v3_digest: Option<B3Digest>,
    tip_tree_legacy_h1_digest: Option<B3Digest>,
    commit_raw: Option<Vec<u8>>,
    tree_raw: Option<(GitOid, Vec<u8>)>,
    /// `Some(Ok(tag_label))` / `Some(Err(err))` when signed-tag verification ran.
    tag_status: Option<Result<String, BoltError>>,
}

impl FetchedPin {
    fn digest_for(&self, profile: DigestProfile) -> B3Digest {
        match profile {
            DigestProfile::B31 => self.digest,
            DigestProfile::V3 => self.v3_digest.unwrap_or(self.digest),
            DigestProfile::H1 => self.legacy_h1_digest.unwrap_or(self.digest),
        }
    }

    fn tip_tree_for(&self, profile: DigestProfile) -> B3Digest {
        match profile {
            DigestProfile::B31 => self.tip_tree_digest.expect("Commit fetch always computes tip_tree_digest"),
            DigestProfile::V3 => self.tip_tree_v3_digest.expect("Commit fetch always computes tip_tree_v3_digest"),
            DigestProfile::H1 => self.tip_tree_legacy_h1_digest.expect("Commit fetch always computes tip_tree_legacy_h1_digest"),
        }
    }
}

struct PinFetchCache<'a> {
    map: HashMap<(String, GitOid, PinScope), Result<FetchedPin, BoltError>>,
    sink: Option<&'a EvidenceSink>,
}

const MAX_PIN_FETCH_THREADS: usize = 6;

impl<'a> PinFetchCache<'a> {
    fn new(sink: Option<&'a EvidenceSink>) -> Self {
        Self { map: HashMap::new(), sink }
    }

    /// Prefetch distinct `(url, oid, scope)` targets in parallel (bounded to 6 worker threads)
    /// while preserving 100% deterministic per-task evaluation and disagreement precedence.
    fn prefetch(&mut self, requests: Vec<(String, GitOid, PinScope, bool)>) {
        let mut merged: BTreeMap<(String, GitOid, PinScope), bool> = BTreeMap::new();
        for (url, oid, scope, need_signed_tag) in requests {
            let entry = merged.entry((url, oid, scope)).or_insert(false);
            *entry |= need_signed_tag;
        }
        let queue: Vec<((String, GitOid, PinScope), bool)> = merged
            .into_iter()
            .filter(|(k, need_signed)| match self.map.get(k) {
                Some(Ok(hit)) => *need_signed && hit.tag_status.is_none(),
                Some(Err(_)) => false,
                None => true,
            })
            .collect();
        if queue.len() <= 1 {
            return;
        }
        let sink = self.sink;
        let workers = queue.len().min(MAX_PIN_FETCH_THREADS);
        let work = std::sync::Mutex::new(std::collections::VecDeque::from(queue));
        let results: std::sync::Mutex<Vec<((String, GitOid, PinScope), Result<FetchedPin, BoltError>)>> = std::sync::Mutex::new(Vec::new());
        std::thread::scope(|s| {
            for _ in 0..workers {
                let work = &work;
                let results = &results;
                s.spawn(move || {
                    loop {
                        let next = work.lock().ok().and_then(|mut q| q.pop_front());
                        let Some(((url, oid, scope), need_signed)) = next else {
                            break;
                        };
                        let res = fetch_and_compute(&url, oid, scope, need_signed, sink);
                        if let Ok(mut out) = results.lock() {
                            out.push(((url, oid, scope), res));
                        }
                    }
                });
            }
        });
        if let Ok(done) = results.into_inner() {
            for (k, v) in done {
                self.map.insert(k, v);
            }
        }
    }

    fn get_or_fetch(&mut self, url: &str, oid: GitOid, scope: PinScope, need_signed_tag: bool) -> Result<&FetchedPin, BoltError> {
        let key = (url.to_owned(), oid, scope);
        let need_fetch = match self.map.get(&key) {
            Some(Ok(hit)) => need_signed_tag && hit.tag_status.is_none(),
            Some(Err(_)) => false,
            None => true,
        };
        if need_fetch {
            let fetched = fetch_and_compute(url, oid, scope, need_signed_tag, self.sink);
            self.map.insert(key.clone(), fetched);
        }
        match self.map.get(&key).expect("just inserted or verified present") {
            Ok(hit) => Ok(hit),
            Err(e) => Err(e.clone()),
        }
    }

    fn unique_commits(&self) -> usize {
        self.map.iter().filter_map(|((u, _, _), v)| v.as_ref().ok().map(|hit| (u.as_str(), hit.commit_oid))).collect::<BTreeSet<_>>().len()
    }
}

fn resolve_remote_url(repo: &str, opts: &PinOptions) -> Result<String, String> {
    let norm = normalize_repo_key(repo);
    if let Some((_, mapped)) = opts.remote_map.iter().find(|(k, _)| normalize_repo_key(k) == norm) {
        return Ok(mapped.clone());
    }
    validate_remote_spec(repo, opts.allow_custom_remotes)?;
    if repo.contains("://") {
        return Ok(repo.to_owned());
    }
    let base = opts.github_base.trim_end_matches('/');
    Ok(format!("{base}/{norm}.git"))
}

fn run_temp_git<I, S>(real_git: &Path, dir: &Path, args: I, ctx: &str) -> Result<Output, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    scrubbed_git_cmd(real_git, None).current_dir(dir).env("GIT_TERMINAL_PROMPT", "0").args(args).output().map_err(|e| format!("{ctx}: {e}"))
}

fn ensure_git_ok(out: &Output, ctx: &str) -> Result<(), String> {
    if !out.status.success() {
        return Err(format!("{ctx} failed: {}", sanitize_multiline_stderr(&String::from_utf8_lossy(&out.stderr))));
    }
    Ok(())
}

fn init_bare_temp(real_git: &Path, dir: &Path, fmt: ObjectFormat) -> Result<(), String> {
    let args: &[&str] = match fmt {
        ObjectFormat::Sha1 => &["init", "--bare", "--object-format=sha1", "--quiet"],
        ObjectFormat::Sha256 => &["init", "--bare", "--object-format=sha256", "--quiet"],
    };
    let out = run_temp_git(real_git, dir, args, "git init --bare")?;
    ensure_git_ok(&out, "git init --bare")
}

fn is_safe_remote_refname(refname: &str) -> bool {
    !refname.is_empty()
        && !refname.starts_with('-')
        && !refname.contains("..")
        && !refname.contains('*')
        && !refname.contains(':')
        && !refname.contains("@{")
        && !refname.ends_with('/')
        && !refname.ends_with('.')
        && !refname.ends_with(".lock")
        && !refname.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b'?' | b'[' | b'\\'))
}

/// Redact any embedded `userinfo@` credentials from a remote URL before printing in logs/errors.
fn redact_url_for_tty(url: &str) -> String {
    let redacted = if let Some(scheme_end) = url.find("://") {
        let rest = &url[scheme_end + 3..];
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if let Some(at_pos) = rest[..auth_end].rfind('@') { format!("{}***@{}", &url[..scheme_end + 3], &rest[at_pos + 1..]) } else { url.to_owned() }
    } else {
        url.to_owned()
    };
    sanitize_for_tty(&redacted)
}

/// Query `git ls-remote [--tags]` to find safe remote ref(s) pointing to `oid_hex`.
fn ls_remote_matching_refs(real_git: &Path, dir: &Path, remote_url: &str, oid_hex: &str, tags_only: bool) -> Result<Vec<String>, String> {
    let mut args = vec!["ls-remote"];
    if tags_only {
        args.push("--tags");
    }
    args.extend(["--", remote_url]);
    let ctx = format!("git ls-remote {}", redact_url_for_tty(remote_url));
    let out = run_temp_git(real_git, dir, &args, &ctx)?;
    ensure_git_ok(&out, &ctx)?;
    let mut refs = BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some((sha, refname)) = line.split_once('\t') else {
            continue;
        };
        if sha != oid_hex {
            continue;
        }
        let clean = refname.strip_suffix("^{}").unwrap_or(refname);
        let allowed = clean.starts_with("refs/tags/") || (!tags_only && clean.starts_with("refs/heads/"));
        if allowed && is_safe_remote_refname(clean) {
            refs.insert(clean.to_owned());
        }
    }
    Ok(refs.into_iter().collect())
}

fn run_temp_fetch(real_git: &Path, dir: &Path, remote_url: &str, shallow: bool, force: bool, refspecs: &[String]) -> Result<Output, String> {
    let mut args: Vec<&str> = vec!["fetch", "--no-tags", "--quiet"];
    if force {
        args.push("--force");
    }
    if shallow {
        args.push("--depth=1");
    }
    args.extend(["--", remote_url]);
    args.extend(refspecs.iter().map(String::as_str));
    run_temp_git(real_git, dir, &args, &format!("git fetch {}", redact_url_for_tty(remote_url)))
}

fn map_chain_err(safe_url: &str, oid_hex: &str, e: ChainError) -> BoltError {
    BoltError::from(e).prefix(format_args!("remote {safe_url}@{oid_hex}"))
}

fn fetch_and_compute(remote_url: &str, oid: GitOid, scope: PinScope, need_signed_tag: bool, sink: Option<&EvidenceSink>) -> Result<FetchedPin, BoltError> {
    let real_git = resolve_real_git().map_err(BoltError::policy)?;
    let tmp = TempDirGuard::create("pins-fetch").map_err(BoltError::policy)?;
    init_bare_temp(&real_git, tmp.path(), oid.format()).map_err(BoltError::policy)?;
    let oid_hex = oid.to_hex();
    let safe_url = redact_url_for_tty(remote_url);
    let shallow = scope == PinScope::Tree;

    if need_signed_tag {
        let tag_refs = ls_remote_matching_refs(&real_git, tmp.path(), remote_url, &oid_hex, true).map_err(BoltError::policy)?;
        if !tag_refs.is_empty() {
            let specs: Vec<String> = tag_refs.iter().map(|tr| format!("+{tr}:{tr}")).collect();
            let out = run_temp_fetch(&real_git, tmp.path(), remote_url, shallow, false, &specs).map_err(BoltError::policy)?;
            ensure_git_ok(&out, &format!("git fetch tags {safe_url} ({oid_hex})")).map_err(BoltError::policy)?;
        }
    }

    let has_oid = run_temp_git(&real_git, tmp.path(), ["cat-file", "-e", &format!("{oid_hex}^{{commit}}")], "git cat-file").is_ok_and(|o| o.status.success());
    if !has_oid {
        let direct = run_temp_fetch(&real_git, tmp.path(), remote_url, shallow, false, std::slice::from_ref(&oid_hex)).map_err(BoltError::policy)?;
        if !direct.status.success() {
            let fb_specs =
                if let Some(matched) = ls_remote_matching_refs(&real_git, tmp.path(), remote_url, &oid_hex, false).ok().and_then(|v| v.into_iter().next()) {
                    vec![format!("+{matched}:refs/bolt-tmp/target")]
                } else {
                    vec!["refs/heads/*:refs/bolt-tmp/heads/*".into(), "refs/tags/*:refs/bolt-tmp/tags/*".into()]
                };
            let fb = run_temp_fetch(&real_git, tmp.path(), remote_url, shallow, true, &fb_specs).map_err(BoltError::policy)?;
            ensure_git_ok(&fb, &format!("git fetch {safe_url} ({oid_hex})")).map_err(BoltError::policy)?;
        }
    }

    let mut repo = GitRepo::open(Some(tmp.path())).map_err(BoltError::policy)?;
    let commit_oid = peel_to_commit_oid(&mut repo, &oid).map_err(|e| map_chain_err(&safe_url, &oid_hex, e))?;
    let ctx = ContextKeys::new();

    let capture_chain = |repo: &mut GitRepo, e: ChainError| -> BoltError {
        let err = map_chain_err(&safe_url, &oid_hex, e);
        match sink {
            Some(s) => s.capture_stated_oid(repo, commit_oid, err),
            None => err,
        }
    };
    let (digest, v3_digest, legacy_h1_digest, tip_tree_digest, tip_tree_v3_digest, tip_tree_legacy_h1_digest, anchor_mode) = match scope {
        PinScope::Tree => {
            let td_b31 = match compute_commit_tree_b31_oid(&mut repo, &ctx, &commit_oid) {
                Ok(td) => td,
                Err(e) => return Err(capture_chain(&mut repo, e)),
            };
            let td_v3 = match compute_commit_tree_v3_frozen(&mut repo, &ctx, &commit_oid) {
                Ok(td) => td,
                Err(e) => return Err(capture_chain(&mut repo, e)),
            };
            let td_h1 = match compute_commit_tree_digest_oid(&mut repo, &ctx, &commit_oid) {
                Ok(td) => td,
                Err(e) => return Err(capture_chain(&mut repo, e)),
            };
            (
                *td_b31.as_bytes(),
                Some(*td_v3.as_bytes()),
                Some(td_h1),
                Some(*td_b31.as_bytes()),
                Some(*td_v3.as_bytes()),
                Some(td_h1),
                AnchorDigestMode::Tree { b31: td_b31, v3: td_v3, legacy_h1: td_h1 },
            )
        }
        PinScope::Commit => {
            let mut session = crate::chain::VerifySession::new(false);
            let rep = match crate::chain::verify_commit_chain_in_session_oid(&mut repo, &ctx, &commit_oid, None, true, &mut session) {
                Ok(rep) => rep,
                Err(e) => return Err(capture_chain(&mut repo, e)),
            };
            let h1 = rep.digest.ok_or_else(|| BoltError::policy(format!("remote {safe_url}@{oid_hex}: missing computed legacy commit digest")))?;
            let b31 = session
                .links(&commit_oid)
                .and_then(|l| l.digest)
                .ok_or_else(|| BoltError::policy(format!("remote {safe_url}@{oid_hex}: missing computed canonical b31 commit digest")))?;
            let frozen_v3 = match verify_commit_v3_frozen(&mut repo, &ctx, &commit_oid, false) {
                Ok(r) => r,
                Err(e) => return Err(capture_chain(&mut repo, e)),
            };
            let td_b31 = match compute_commit_tree_b31_oid(&mut repo, &ctx, &commit_oid) {
                Ok(td) => *td.as_bytes(),
                Err(e) => return Err(capture_chain(&mut repo, e)),
            };
            let td_h1 = match compute_commit_tree_digest_oid(&mut repo, &ctx, &commit_oid) {
                Ok(td) => td,
                Err(e) => return Err(capture_chain(&mut repo, e)),
            };
            (
                *b31.as_bytes(),
                Some(*frozen_v3.digest.as_bytes()),
                Some(h1),
                Some(td_b31),
                Some(*frozen_v3.tree.as_bytes()),
                Some(td_h1),
                AnchorDigestMode::Commit { b31, h3: frozen_v3.digest, legacy_h1: h1 },
            )
        }
    };

    let capture_commit_raw = sink.is_some();
    let commit_raw = if capture_commit_raw { repo.read_object_oid(&commit_oid).ok().map(|(_, raw)| raw) } else { None };
    let tree_raw = if capture_commit_raw && scope == PinScope::Tree {
        commit_raw
            .as_ref()
            .and_then(|raw| parse_commit_oid(raw.clone(), repo.object_format).ok())
            .and_then(|parsed| repo.read_object_oid(&parsed.tree).ok().map(|(_, raw)| (parsed.tree, raw)))
    } else {
        None
    };
    let tag_status = need_signed_tag.then(|| verify_signed_anchor_tag_for_commit(&mut repo, &commit_oid, anchor_mode));
    Ok(FetchedPin {
        commit_oid,
        digest,
        v3_digest,
        legacy_h1_digest,
        tip_tree_digest,
        tip_tree_v3_digest,
        tip_tree_legacy_h1_digest,
        commit_raw,
        tree_raw,
        tag_status,
    })
}

fn capture_pin_evidence(sink: Option<&EvidenceSink>, hit: &FetchedPin, upgraded: &mut Vec<BoltError>) -> Option<String> {
    let sink = sink?;
    let (ev_dir, read_only) = (sink.evidence_dir(), sink.read_only());
    let real_git = match resolve_real_git() {
        Ok(g) => g,
        Err(e) => return Some(format!("evidence NOT saved for {}: {e}", hit.commit_oid.to_hex())),
    };
    let mut notes = Vec::new();
    match hit.commit_raw.as_deref() {
        Some(raw) => match evidence::capture_raw_object_bytes(ev_dir, &real_git, hit.commit_oid, ObjKind::Commit, raw, read_only) {
            Ok(note) => notes.push(note),
            Err(b) => upgraded.push(b),
        },
        None => notes.push(format!("evidence NOT saved for {}: raw commit bytes unavailable", hit.commit_oid.to_hex())),
    }
    if let Some((tree_oid, tree_bytes)) = hit.tree_raw.as_ref() {
        match evidence::capture_raw_object_bytes(ev_dir, &real_git, *tree_oid, ObjKind::Tree, tree_bytes, read_only) {
            Ok(note) => notes.push(note),
            Err(b) => upgraded.push(b),
        }
    }
    if notes.is_empty() { None } else { Some(notes.join("\n")) }
}

/// Single-pass resolved policy summary shared identically by `verify_pins` and `lock_pins`.
/// Each layer is evaluated independently and combined by conjunction (AND), so an additive
/// `--personal` layer declaring `signed-tag` can only tighten requirements and can never waive
/// a repo layer's lockfile requirement (`SPEC.md §6.3`).
struct RepoPolicy {
    signed_layers: Vec<String>,
    has_required_pin: bool,
    needs_lock: bool,
    scope: PinScope,
}

impl RepoPolicy {
    fn resolve(repo: &str, layers: &[PolicyLayer], full_history: bool) -> Self {
        let mut signed_layers = Vec::new();
        let mut has_required_pin = false;
        let mut needs_lock = layers.is_empty();
        let mut scope = if full_history { PinScope::Commit } else { PinScope::Tree };
        for layer in layers {
            let has_signed = layer.signed_tags.get(repo).copied();
            let has_pin = layer.required_pins.get(repo).copied();
            if let Some(sc) = has_signed {
                signed_layers.push(layer.label.clone());
                scope = scope.max(sc);
            }
            if let Some(sc) = has_pin {
                has_required_pin = true;
                scope = scope.max(sc);
            }
            let layer_requires_lock = has_pin.is_some() || (has_signed.is_none() && layer.unlisted == UnlistedPolicy::Error);
            needs_lock |= layer_requires_lock;
        }
        Self { signed_layers, has_required_pin, needs_lock, scope }
    }

    fn is_governed(&self) -> bool {
        !self.signed_layers.is_empty() || self.has_required_pin
    }

    fn is_signed_only(&self) -> bool {
        !self.signed_layers.is_empty() && !self.needs_lock
    }

    fn needs_lock(&self) -> bool {
        self.needs_lock
    }
}

#[derive(Default)]
struct ErrorCollector {
    stated: BTreeMap<(String, GitOid), (Vec<String>, String)>,
    other: BTreeMap<(String, GitOid), (Vec<String>, BoltError)>,
    pre: BTreeMap<(String, String), (Vec<String>, String)>,
    upgraded: Vec<BoltError>,
}

impl ErrorCollector {
    fn push_pre(&mut self, repo: &str, ref_key: String, loc: String, msg: String) {
        self.pre.entry((repo.to_owned(), ref_key)).or_insert_with(|| (Vec::new(), msg)).0.push(loc);
    }

    fn push_verify(&mut self, repo: &str, oid: GitOid, loc: String, err: BoltError) {
        if err.is_proof() || matches!(err.kind(), FailureKind::DetectorRefused(_)) {
            self.upgraded.push(err);
        } else if err.kind() == FailureKind::StatedDigest {
            self.stated.entry((repo.to_owned(), oid)).or_insert_with(|| (Vec::new(), err.message().to_owned())).0.push(loc);
        } else {
            self.other.entry((repo.to_owned(), oid)).or_insert_with(|| (Vec::new(), err)).0.push(loc);
        }
    }

    /// One error for the run. Preserves typed failure kinds (never flattening `OwnFiles` or
    /// disagreement kinds to exit 1) while placing stated-digest lines ahead of policy lines.
    fn finish(self) -> Result<(), BoltError> {
        let mut all: Vec<BoltError> = self.upgraded;
        let has_non_policy_other = self.other.values().any(|(_, e)| e.kind() != FailureKind::PolicyOrInvalid);
        if all.is_empty() && !has_non_policy_other {
            let line = |(locs, msg): (Vec<String>, String)| format!("{}: {msg}", locs.join(", "));
            let mut stated: Vec<String> = self.stated.into_values().map(line).collect();
            let other: Vec<String> =
                self.other.into_values().map(|(locs, e)| format!("{}: {}", locs.join(", "), e.message())).chain(self.pre.into_values().map(line)).collect();
            if stated.is_empty() {
                return if other.is_empty() { Ok(()) } else { Err(BoltError::policy(other.join("\n"))) };
            }
            stated.extend(other.into_iter().map(|l| format!("also: {l}")));
            return Err(BoltError::stated_digest(stated.join("\n")));
        }
        for (locs, msg) in self.stated.into_values() {
            all.push(BoltError::stated_digest(format!("{}: {msg}", locs.join(", "))));
        }
        for (locs, err) in self.other.into_values() {
            all.push(err.prefix(locs.join(", ")));
        }
        for (locs, msg) in self.pre.into_values() {
            all.push(BoltError::policy(format!("{}: {msg}", locs.join(", "))));
        }
        if all.is_empty() { Ok(()) } else { Err(BoltError::join(all)) }
    }

    /// Finish the run, joining any witness-backed evidence upgrades (exit 4 / detector refusal)
    /// cleanly without nesting an already-formatted `also:` block under a stated-digest banner.
    fn finish_with_upgrades(mut self, extra_upgraded: Vec<BoltError>) -> Result<(), BoltError> {
        self.upgraded.extend(extra_upgraded);
        self.finish()
    }
}

/// Evaluate all workflow `uses:` pins and standalone lockfile entries against one or more
/// additive [`PolicyLayer`]s (repo `.bolt/policy`, plus optional `.git/bolt/policy` and
/// `~/.config/git-bolt/policy` when `--personal` is enabled).
pub fn verify_pins(
    workflow_files: &[PathBuf],
    layers: &[PolicyLayer],
    lock_entries: &BTreeMap<(String, GitOid), LockEntry>,
    opts: &PinOptions,
    sink: Option<&EvidenceSink>,
) -> Result<PinVerifyReport, BoltError> {
    let mut wf_pins = Vec::new();
    for wf in workflow_files {
        wf_pins.extend(parse_workflow_file(wf).map_err(BoltError::policy)?);
    }

    let effective_unlisted = opts.effective_unlisted(layers);

    let mut errors = ErrorCollector::default();
    let mut skipped_unlisted = 0usize;

    struct CheckTask {
        loc: String,
        repo: String,
        url: String,
        oid: GitOid,
        scope: PinScope,
        expected_lock: Option<LockEntry>,
        signed_layers: Vec<String>,
    }
    let mut tasks: Vec<CheckTask> = Vec::new();
    let mut seen_lock_keys: BTreeSet<(String, GitOid)> = BTreeSet::new();

    for pin in &wf_pins {
        let loc = format!("{}:{}", pin.source.display(), pin.line_no);
        let policy = RepoPolicy::resolve(&pin.repo, layers, opts.full_history);

        let Some(oid) = pin.git_oid else {
            if policy.is_governed() || effective_unlisted == UnlistedPolicy::Error {
                let msg = format!("UNPINNED REF: `{}@{}` must pin a full 40/64-hex commit SHA", pin.repo, sanitize_for_tty(&pin.git_ref));
                errors.push_pre(&pin.repo, pin.git_ref.clone(), loc, msg);
            } else {
                skipped_unlisted += 1;
            }
            continue;
        };

        let lock_hit = lock_entries.get(&(pin.repo.clone(), oid)).copied();
        let req_scope = lock_hit.map_or(policy.scope, |le| {
            seen_lock_keys.insert((pin.repo.clone(), oid));
            policy.scope.max(le.scope)
        });

        if !policy.is_governed() && lock_hit.is_none() {
            if effective_unlisted == UnlistedPolicy::Ignore {
                skipped_unlisted += 1;
                continue;
            }
            let msg = format!(
                "UNLISTED / MISSING PIN: no `.bolt/policy` signed-tag rule or `.bolt/pins.lock` entry for `{}@{}` (run `git bolt lock` to pin, or add a `signed-tag` rule)",
                pin.repo,
                oid.to_hex()
            );
            errors.push_pre(&pin.repo, oid.to_hex(), loc, msg);
            continue;
        }

        if policy.needs_lock() && lock_hit.is_none() {
            let msg = format!(
                "MISSING PIN: no recorded digest in `.bolt/pins.lock` for `{}@{}` (if this is a routine Dependabot bump, inspect the commit and run `git bolt lock`)",
                pin.repo,
                oid.to_hex()
            );
            errors.push_pre(&pin.repo, oid.to_hex(), loc, msg);
            continue;
        }
        if let Some(le) = lock_hit {
            if req_scope == PinScope::Commit && le.scope == PinScope::Tree && !policy.is_signed_only() {
                let msg = format!(
                    "MISSING PIN: policy/`--full-history` requires full-history `commit` pin for `{}@{}` but `.bolt/pins.lock` only holds a `tree` pin (run `git bolt lock`)",
                    pin.repo,
                    oid.to_hex()
                );
                errors.push_pre(&pin.repo, oid.to_hex(), loc, msg);
                continue;
            }
        }

        let url = match resolve_remote_url(&pin.repo, opts) {
            Ok(u) => u,
            Err(msg) => {
                errors.push_pre(&pin.repo, oid.to_hex(), loc, msg);
                continue;
            }
        };
        tasks.push(CheckTask { loc, repo: pin.repo.clone(), url, oid, scope: req_scope, expected_lock: lock_hit, signed_layers: policy.signed_layers });
    }

    // Standalone `.bolt/pins.lock` entries follow the exact same `RepoPolicy::resolve` rules.
    for ((repo, oid), entry) in lock_entries {
        if seen_lock_keys.contains(&(repo.clone(), *oid)) {
            continue;
        }
        let policy = RepoPolicy::resolve(repo, layers, opts.full_history);
        let req_scope = policy.scope.max(entry.scope);
        if req_scope == PinScope::Commit && entry.scope == PinScope::Tree && !policy.is_signed_only() {
            let msg = format!(
                "MISSING PIN: policy/`--full-history` requires full-history `commit` pin for standalone `{repo}@{}` but `.bolt/pins.lock` only holds a `tree` pin",
                oid.to_hex()
            );
            errors.push_pre(repo, oid.to_hex(), DEFAULT_LOCKFILE_REL.to_owned(), msg);
            continue;
        }
        let url = match resolve_remote_url(repo, opts) {
            Ok(u) => u,
            Err(msg) => {
                errors.push_pre(repo, oid.to_hex(), DEFAULT_LOCKFILE_REL.to_owned(), msg);
                continue;
            }
        };
        tasks.push(CheckTask {
            loc: DEFAULT_LOCKFILE_REL.to_owned(),
            repo: repo.clone(),
            url,
            oid: *oid,
            scope: req_scope,
            expected_lock: Some(*entry),
            signed_layers: policy.signed_layers,
        });
    }

    let mut computed = PinFetchCache::new(sink);
    let prefetch_reqs: Vec<_> = tasks
        .iter()
        .flat_map(|t| {
            let need_signed = !t.signed_layers.is_empty();
            let mut v = Vec::new();
            if let Some(le) = t.expected_lock
                && !(need_signed && t.scope == PinScope::Commit && le.scope == PinScope::Tree)
            {
                v.push((t.url.clone(), t.oid, le.scope, need_signed && le.scope == t.scope));
            }
            if need_signed {
                v.push((t.url.clone(), t.oid, t.scope, true));
            }
            v
        })
        .collect();
    computed.prefetch(prefetch_reqs);
    let mut verified_lines: Vec<String> = Vec::new();
    let mut verified_logged: BTreeSet<(String, GitOid)> = BTreeSet::new();
    let mut verified = 0usize;
    let mut upgraded: Vec<BoltError> = Vec::new();

    for task in tasks {
        let res: Result<(Option<(PinScope, B3Digest)>, Vec<String>), BoltError> = (|| {
            let mut last_observed: Option<(PinScope, B3Digest)> = None;
            let mut verified_via: Vec<String> = Vec::new();
            let need_signed = !task.signed_layers.is_empty();

            if let Some(lock_ent) = task.expected_lock {
                // When signed-tag verification needs full Commit scope for a Tree lock entry,
                // verify both from the SAME Commit-scope fetch so a remote cannot serve two objects.
                let (observed_dig, lock_fetch) = if need_signed && task.scope == PinScope::Commit && lock_ent.scope == PinScope::Tree {
                    let hit = computed.get_or_fetch(&task.url, task.oid, PinScope::Commit, true)?;
                    (hit.tip_tree_for(lock_ent.profile), hit)
                } else {
                    let hit = computed.get_or_fetch(&task.url, task.oid, lock_ent.scope, need_signed && lock_ent.scope == task.scope)?;
                    (hit.digest_for(lock_ent.profile), hit)
                };
                last_observed = Some((lock_ent.scope, lock_fetch.digest));
                if observed_dig != lock_ent.digest {
                    let obs_fmt = lock_ent.profile.format_digest(&observed_dig);
                    let mut msg = format!(
                        "`{}@{}` ({}): locked {}, fetched {obs_fmt}",
                        task.repo,
                        task.oid.to_hex(),
                        lock_ent.scope.as_str(),
                        lock_ent.display_digest(),
                    );
                    if let Some(note) = capture_pin_evidence(sink, lock_fetch, &mut upgraded) {
                        msg = format!("{msg}\n{note}");
                    }
                    return Err(BoltError::stated_digest(msg));
                }
                verified_via.push(format!("pins.lock ({})", lock_ent.scope.as_str()));
            }

            if !task.signed_layers.is_empty() {
                let fetched = computed.get_or_fetch(&task.url, task.oid, task.scope, true)?;
                last_observed = Some((task.scope, fetched.digest));
                match fetched.tag_status.as_ref() {
                    Some(Ok(lbl)) => verified_via.push(format!("tag {lbl} [{}]", task.signed_layers.join("+"))),
                    Some(Err(e)) => {
                        let mut err = e.clone().prefix(format_args!(
                            "[{}] SIGNED TAG VERIFICATION FAILED on `{}@{}`",
                            task.signed_layers.join("+"),
                            task.repo,
                            task.oid.to_hex(),
                        ));
                        if err.kind() == FailureKind::StatedDigest
                            && let Some(note) = capture_pin_evidence(sink, fetched, &mut upgraded)
                        {
                            err = err.with_note(note);
                        }
                        return Err(err);
                    }
                    None => {
                        return Err(BoltError::policy(format!(
                            "[{}] SIGNED TAG VERIFICATION FAILED on `{}@{}`: no verified signed BLAKE3 anchor tag found",
                            task.signed_layers.join("+"),
                            task.repo,
                            task.oid.to_hex(),
                        )));
                    }
                }
            }
            Ok((last_observed, verified_via))
        })();

        match res {
            Err(err) => errors.push_verify(&task.repo, task.oid, task.loc, err),
            Ok((last_observed, verified_via)) => {
                verified += 1;
                if verified_logged.insert((task.repo.clone(), task.oid)) {
                    if let Some((obs_scope, obs)) = last_observed {
                        let oid_hex = task.oid.to_hex();
                        let b3_str = to_crockford_32(&obs);
                        verified_lines.push(format!(
                            "  OK {}@{} <- {} [{}:b3:{}...]",
                            task.repo,
                            &oid_hex[..12],
                            verified_via.join(" + "),
                            obs_scope.as_str(),
                            &b3_str[..12]
                        ));
                    }
                }
            }
        }
    }

    errors.finish_with_upgrades(upgraded)?;

    Ok(PinVerifyReport {
        files_scanned: workflow_files.len(),
        pins_verified: verified,
        pins_skipped_unlisted: skipped_unlisted,
        unique_commits_checked: computed.unique_commits(),
        verified_lines,
    })
}

/// Compute and atomically update `.bolt/pins.lock` for all non-signed-tag SHA-pinned
/// workflow `uses:` lines (never touching `.github/workflows/*.yml`).
pub fn lock_pins(
    workflow_files: &[PathBuf],
    layers: &[PolicyLayer],
    lockfile_path: &Path,
    check_only: bool,
    opts: &PinOptions,
    sink: Option<&EvidenceSink>,
) -> Result<(usize, usize, usize), BoltError> {
    let parent = lockfile_path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        refuse_symlink(dir).map_err(BoltError::policy)?;
    }
    // Place the advisory lock inside `.git/` (when inside a repo) rather than in the tracked
    // `.bolt/` worktree directory so `git bolt lock` never leaves an untracked `.pins.lock.lock`.
    let _lock = if check_only {
        None
    } else {
        let lock_target = parent
            .and_then(|d| GitRepo::open(Some(d)).ok())
            .or_else(|| GitRepo::open(None).ok())
            .map_or_else(|| lockfile_path.to_path_buf(), |r| r.git_dir.join("bolt-pins-lock"));
        Some(FileLock::acquire(&lock_target).map_err(LockError::into_bolt_error)?)
    };
    let existing = match fs::symlink_metadata(lockfile_path) {
        Ok(_) => parse_lockfile(lockfile_path).map_err(BoltError::policy)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
        Err(e) => return Err(BoltError::policy(format!("stat {}: {e}", lockfile_path.display()))),
    };

    let mut desired: BTreeMap<(String, GitOid), LockEntry> = BTreeMap::new();
    let mut workflow_repos: BTreeSet<String> = BTreeSet::new();
    let mut computed = PinFetchCache::new(sink);
    let mut checked = 0usize;

    let effective_unlisted = opts.effective_unlisted(layers);
    let mut unpinned_errors = ErrorCollector::default();

    let mut lock_plan: Vec<(String, GitOid, PinScope, String)> = Vec::new();
    for wf in workflow_files {
        for pin in parse_workflow_file(wf).map_err(BoltError::policy)? {
            let policy = RepoPolicy::resolve(&pin.repo, layers, opts.full_history);
            let Some(oid) = pin.git_oid else {
                if policy.is_governed() || effective_unlisted == UnlistedPolicy::Error {
                    let loc = format!("{}:{}", pin.source.display(), pin.line_no);
                    unpinned_errors.push_pre(
                        &pin.repo,
                        pin.git_ref.clone(),
                        loc,
                        format!(
                            "UNPINNED REF: `{}@{}` must pin a full 40/64-hex commit SHA before running `git bolt lock`",
                            pin.repo,
                            sanitize_for_tty(&pin.git_ref)
                        ),
                    );
                }
                continue;
            };
            if policy.is_signed_only() {
                // Keep any pre-existing lockfile rows for signed-only repos intact rather than
                // dropping them without verification.
                continue;
            }
            workflow_repos.insert(pin.repo.clone());
            let url = resolve_remote_url(&pin.repo, opts).map_err(BoltError::policy)?;
            lock_plan.push((pin.repo, oid, policy.scope, url));
        }
    }
    unpinned_errors.finish()?;

    let lock_prefetch: Vec<_> = lock_plan
        .iter()
        .flat_map(|(repo, oid, scope, url)| {
            let mut v = vec![(url.clone(), *oid, *scope, false)];
            if let Some(&prev) = existing.get(&(repo.clone(), *oid))
                && prev.scope == PinScope::Commit
                && *scope == PinScope::Tree
            {
                v.push((url.clone(), *oid, prev.scope, false));
            }
            v
        })
        .collect();
    computed.prefetch(lock_prefetch);

    let mut lock_errors = ErrorCollector::default();
    let mut upgraded: Vec<BoltError> = Vec::new();
    let lock_loc = lockfile_path.display().to_string();
    for (repo, oid, scope, url) in lock_plan {
        let key = (repo.clone(), oid);
        let fetched = match computed.get_or_fetch(&url, oid, scope, false) {
            Ok(hit) => hit,
            Err(err) => {
                lock_errors.push_verify(&repo, oid, lock_loc.clone(), err);
                continue;
            }
        };
        checked += 1;

        let entry = LockEntry { scope, digest: fetched.digest, profile: DigestProfile::B31 };
        if let Some(&prev) = existing.get(&key) {
            // Always verify against the previously recorded scope and profile before upgrading to `b31`!
            let (observed_prev, hit_for_ev) = if prev.scope == entry.scope {
                (fetched.digest_for(prev.profile), Some(fetched))
            } else if prev.scope == PinScope::Tree && entry.scope == PinScope::Commit {
                (fetched.tip_tree_for(prev.profile), Some(fetched))
            } else {
                match computed.get_or_fetch(&url, oid, prev.scope, false) {
                    Ok(hit) => (hit.digest_for(prev.profile), Some(hit)),
                    Err(err) => {
                        lock_errors.push_verify(&repo, oid, lock_loc.clone(), err);
                        continue;
                    }
                }
            };
            if observed_prev != prev.digest {
                let obs_fmt = prev.profile.format_digest(&observed_prev);
                let mut msg = format!(
                    "refusing to overwrite `{}` entry for `{}@{}` ({} != {obs_fmt})",
                    lockfile_path.display(),
                    repo,
                    oid.to_hex(),
                    prev.display_digest(),
                );
                if let Some(hit) = hit_for_ev
                    && let Some(note) = capture_pin_evidence(sink, hit, &mut upgraded)
                {
                    msg = format!("{msg}\n{note}");
                }
                lock_errors.push_verify(&repo, oid, lock_loc.clone(), BoltError::stated_digest(msg));
                continue;
            }
            if prev.scope == PinScope::Commit && entry.scope == PinScope::Tree {
                lock_errors.push_verify(
                    &repo,
                    oid,
                    lock_loc.clone(),
                    BoltError::policy(format!(
                        "refusing to downgrade `{}` entry for `{}@{}` from `commit` to `tree` (pass `--full-history` or set `pin {} commit`)",
                        lockfile_path.display(),
                        repo,
                        oid.to_hex(),
                        repo
                    )),
                );
                continue;
            }
        }
        desired.insert(key, entry);
    }
    lock_errors.finish_with_upgrades(upgraded)?;

    // Preserve standalone lockfile entries for repositories not rewritten by scanned workflows
    // (dropping any unupgraded legacy_h1 flag only when rewritten via workflow lock).
    for (k, &v) in &existing {
        if !workflow_repos.contains(&k.0) {
            desired.entry(k.clone()).or_insert(v);
        }
    }

    let added = desired.iter().filter(|(k, v)| existing.get(*k) != Some(*v)).count();
    let pruned = existing.keys().filter(|k| !desired.contains_key(*k)).count();
    let has_legacy_remaining = desired.values().any(|v| v.profile != DigestProfile::B31);
    let would_write = added > 0 || pruned > 0 || fs::symlink_metadata(lockfile_path).is_err();
    if would_write && has_legacy_remaining {
        return Err(BoltError::policy(format!(
            "cannot mix pre-b31 standalone entries when writing `{LOCKFILE_HEADER}` in {} (remove stale standalone v2/v3 entries first)",
            lockfile_path.display()
        )));
    }
    if !check_only && would_write {
        if let Some(parent) = lockfile_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| BoltError::policy(format!("create lockfile dir {}: {e}", parent.display())))?;
        }
        atomic_write_new_file(lockfile_path, false, |w| {
            writeln!(w, "{LOCKFILE_HEADER}").map_err(|e| format!("write lockfile header: {e}"))?;
            for ((repo, oid), entry) in &desired {
                writeln!(w, "{repo}\t{}\t{}\tb3:{}", oid.to_hex(), entry.scope.as_str(), to_crockford_32(&entry.digest))
                    .map_err(|e| format!("write lockfile entry: {e}"))?;
            }
            Ok(())
        })
        .map_err(BoltError::policy)?;
    }

    Ok((checked, added, pruned))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_uses_parser_handles_pinned_floating_subpath_quoted_and_rejects_malformed() {
        let p = Path::new(".github/workflows/ci.yml");
        let sha = "a".repeat(40);

        let pin = parse_workflow_uses_line(p, 10, &format!("      - uses: Actions/Checkout@{sha} # v4.2.2")).unwrap().unwrap();
        assert_eq!(pin.repo, "actions/checkout");
        assert_eq!(pin.subpath, None);
        assert_eq!(pin.git_oid, Some(GitOid::Sha1([0xaa; 20])));

        let rw = parse_workflow_uses_line(p, 11, &format!("    uses: 'my-org/shared/.github/workflows/ci.yml@{sha}'")).unwrap().unwrap();
        assert_eq!(rw.repo, "my-org/shared");
        assert_eq!(rw.subpath.as_deref(), Some(".github/workflows/ci.yml"));

        let floating = parse_workflow_uses_line(p, 12, "      - uses: actions/checkout@v4").unwrap().unwrap();
        assert_eq!(floating.git_oid, None);

        assert!(parse_workflow_uses_line(p, 13, "      - uses: ./local-action").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 14, "      - uses: docker://alpine:3.20").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 15, "      # uses: actions/checkout@v4").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 16, "      - run: echo \"uses\"").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 17, &format!("      - uses: -evil/repo@{sha}")).is_err());
    }

    /// A run with a stated digest that disagrees and a policy error: the disagreement
    /// leads, whatever the repositories' names sort to, and the policy lines say `also:`.
    #[test]
    fn a_mixed_run_reports_the_stated_digest_first_and_marks_the_rest() {
        let mut errors = ErrorCollector::default();
        errors.push_verify("a/repo", GitOid::Sha1([1; 20]), "ci.yml:3".into(), BoltError::policy("not locked"));
        errors.push_verify("z/repo", GitOid::Sha1([2; 20]), "ci.yml:9".into(), BoltError::stated_digest("locked blake3:aa, fetched blake3:bb"));
        errors.push_pre("m/repo", "v1".into(), "ci.yml:5".into(), "not a full SHA".into());
        let err = errors.finish().unwrap_err();
        assert_eq!(err.kind(), FailureKind::StatedDigest);
        assert_eq!(err.message(), "ci.yml:9: locked blake3:aa, fetched blake3:bb\nalso: ci.yml:3: not locked\nalso: ci.yml:5: not a full SHA");
        // Policy errors alone keep exit 1 and carry no mark; none at all is no error.
        let mut errors = ErrorCollector::default();
        errors.push_verify("a/repo", GitOid::Sha1([1; 20]), "ci.yml:3".into(), BoltError::policy("not locked"));
        let err = errors.finish().unwrap_err();
        assert_eq!((err.kind(), err.message()), (FailureKind::PolicyOrInvalid, "ci.yml:3: not locked"));
        assert!(ErrorCollector::default().finish().is_ok());
    }
}
