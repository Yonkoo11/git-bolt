//! Git 2.54+ native `[hook]` setup, hook handlers, `check`, `fsck`, `coverage`, and `doctor`.

mod doctor;
mod events;
mod inspect;

pub use crate::anchor::{parse_digest_bound_tag_name, validate_tag_prefix};
pub use doctor::{DoctorReport, doctor_repair, doctor_report, doctor_report_json, status_report, status_report_json};
pub use events::{
    RefTarget, RefUpdate, parse_ref_transaction_lines, run_post_commit_hook, run_post_merge_hook, run_post_rewrite_hook, run_reference_transaction_hook,
    verify_ref_batch, verify_single_ref,
};
pub use inspect::{coverage_report, format_inspection_human, format_inspection_json, format_links_human, fsck_repo, inspect_revision_links, json_escape};

use crate::canonical::sanitize_for_tty;
use crate::error::BoltError;
use crate::git::{GitRepo, resolve_real_git, scrubbed_git_cmd};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// Missing-header enforcement mode from Git's `bolt.missing` config key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingPolicy {
    Ignore,
    Warn,
    Error,
}

impl MissingPolicy {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "ignore" => Ok(Self::Ignore),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            other => Err(format!("invalid bolt.missing policy {other:?} (expected ignore, warn, or error)")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// Enforce `bolt.missing` for an unpinned ref whose tip carries no BLAKE3 headers.
/// Returns `Ok(Some(warning))` under `Warn`, `Ok(None)` under `Ignore`, or `Err` under `Error`.
pub fn enforce_missing_policy(policy: MissingPolicy, refname: &str) -> Result<Option<String>, String> {
    match policy {
        MissingPolicy::Ignore => Ok(None),
        MissingPolicy::Warn => Ok(Some(format!("ref {} carries no BLAKE3 headers", sanitize_for_tty(refname)))),
        MissingPolicy::Error => Err(format!("ref {} has no BLAKE3 bolt headers (bolt.missing=error)", sanitize_for_tty(refname))),
    }
}

pub(super) const HOOK_EVENTS: [&str; 4] = ["post-commit", "post-merge", "post-rewrite", "reference-transaction"];

pub(super) fn normalize_hook_exe_path(raw: &str, windows_style: bool) -> String {
    if !windows_style {
        return raw.to_owned();
    }
    let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") { format!(r"\\{unc}") } else { raw.strip_prefix(r"\\?\").unwrap_or(raw).to_owned() };
    // Git for Windows executes hook commands through MSYS2 sh; stripping the
    // verbatim `\\?\` prefix and using forward slashes avoids shell failures.
    stripped.replace('\\', "/")
}

pub(super) fn current_exe_str() -> Result<String, String> {
    let exe = env::current_exe().map_err(|e| format!("locate git-bolt executable: {e}"))?;
    let canon = fs::canonicalize(&exe).unwrap_or(exe);
    let s = canon.to_str().ok_or_else(|| "non-UTF-8 executable path".to_string())?;
    Ok(normalize_hook_exe_path(s, cfg!(windows)))
}

pub(crate) fn env_flag_enabled(name: &str) -> bool {
    env::var_os(name).is_some_and(|v| v == "1" || v == "true")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum HookMode {
    Off,
    ReadOnly,
    StampCommits,
}

impl HookMode {
    pub(super) fn events(self) -> &'static [&'static str] {
        match self {
            Self::Off => &[],
            Self::ReadOnly => &["reference-transaction"],
            Self::StampCommits => &HOOK_EVENTS,
        }
    }

    pub(super) fn classify(configured: &[&str]) -> Option<Self> {
        if configured.is_empty() {
            Some(Self::Off)
        } else if configured == ["reference-transaction"] {
            Some(Self::ReadOnly)
        } else if configured.len() == HOOK_EVENTS.len() {
            Some(Self::StampCommits)
        } else {
            None
        }
    }
}

fn run_git_config(real_git: &Path, global: bool, args: &[&str], ok_codes: &[i32]) -> Result<(), String> {
    let mut cmd = scrubbed_git_cmd(real_git, None);
    cmd.arg("config").arg(if global { "--global" } else { "--local" });
    let out = cmd.args(args).output().map_err(|e| format!("git config {}: {e}", args.join(" ")))?;
    if !out.status.success() && !out.status.code().is_some_and(|c| ok_codes.contains(&c)) {
        return Err(format!("git config {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

fn posix_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub(super) fn supports_native_config_hooks(real_git: &Path) -> bool {
    scrubbed_git_cmd(real_git, None).args(["hook", "list", "-h"]).output().is_ok_and(|o| {
        let txt = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        txt.contains("git hook list")
    })
}

fn configure_hooks(global: bool, mode: HookMode) -> Result<(), String> {
    let real_git = resolve_real_git()?;
    let active = mode.events();
    let exe = if !active.is_empty() {
        if !supports_native_config_hooks(&real_git) {
            return Err("git-bolt enable requires Git 2.54+ native config hooks (`git hook list`); \
                 on older Git versions use zero-hook `git bolt scan`, `git bolt verify`, or `git bolt fetch`"
                .into());
        }
        Some(current_exe_str()?)
    } else {
        None
    };
    for event in HOOK_EVENTS {
        let section = format!("hook.bolt-{event}");
        let ev_key = format!("{section}.event");
        let cmd_key = format!("{section}.command");
        // Clear the entire `hook.bolt-<event>` section first so stray keys (e.g. `enabled = false`)
        // cannot survive `git bolt enable` or `disable` (git exits 128 when section does not exist).
        run_git_config(&real_git, global, &["--remove-section", &section], &[128])?;
        if let Some(ref exe_str) = exe
            && active.contains(&event)
        {
            run_git_config(&real_git, global, &["--replace-all", &ev_key, event], &[])?;
            run_git_config(&real_git, global, &["--replace-all", &cmd_key, &hook_command_for(exe_str, event, global, active)], &[])?;
        }
    }
    if exe.is_some() {
        run_git_config(&real_git, global, &["--replace-all", "bolt.notebook", "true"], &[])?;
    } else {
        run_git_config(&real_git, global, &["--unset-all", "bolt.notebook"], &[5])?;
    }
    Ok(())
}

/// Install Git 2.54+ native `[hook]` entries for **read-only verification** (v2 default):
/// installs `hook.bolt-reference-transaction`, enables automatic sharded local Notebook
/// recording (`bolt.notebook = true`), and removes any commit-rewriting hooks
/// (`post-commit`, `post-merge`, `post-rewrite`) in that scope so commits are never mutated.
pub fn enable_bolt_read_only(global: bool) -> Result<(), String> {
    configure_hooks(global, HookMode::ReadOnly)
}

/// Install all four Git 2.54+ native `[hook]` entries (`hook.bolt-*`; leaves `core.hooksPath`
/// untouched) for advanced per-commit header stamping (`--stamp-commits`).
pub fn enable_bolt(global: bool) -> Result<(), String> {
    configure_hooks(global, HookMode::StampCommits)
}

/// POSIX `sh` snippet stored in `hook.bolt-<event>.command`. Git appends `"$@"` to it, so the final `exec`
/// must stay last for the hook arguments to reach git-bolt. If the binary is gone (for example after
/// `cargo uninstall`) the snippet fails closed and prints the path and a recovery command, which cannot be
/// `git bolt disable` because that needs the missing binary.
pub(super) fn hook_command(exe: &str, event: &str, global: bool) -> String {
    hook_command_for(exe, event, global, &HOOK_EVENTS)
}

pub(super) fn hook_command_for(exe: &str, event: &str, global: bool, active_events: &[&str]) -> String {
    let q_exe = posix_single_quote(exe);
    let scope = if global { "--global" } else { "--local" };
    let remove_cmd = if active_events.len() == 1 {
        format!("git config {scope} --remove-section hook.bolt-{}", active_events[0])
    } else {
        let events = active_events.join(" ");
        format!("for e in {events}; do git config {scope} --remove-section hook.bolt-$e; done")
    };
    // The path is passed as a `printf` argument so no character in it can alter the message format.
    let hint = format!(
        "printf 'git-bolt: %s is missing or not executable, so this Git operation is blocked. \
         Reinstall git-bolt, or remove its hooks with: {remove_cmd}\\n' {q_exe} >&2"
    );
    format!("[ -x {q_exe} ] || {{ {hint}; exit 1; }}; exec {q_exe} __hook-{event}")
}

/// Add a validated global `bolt.ignorePaths` directory prefix (`git config --global --add`).
/// Rejects empty, relative, filesystem-root, and `~//` entries before touching Git config.
/// Returns `Ok((entry, added))` (`added == false` if already configured).
pub fn add_ignore_path(raw: &str) -> Result<(String, bool), String> {
    let trimmed = raw.trim();
    if resolve_ignore_prefix(trimmed).is_none() {
        return Err(format!(
            "invalid bolt.ignorePaths entry {:?}: expected an absolute directory path or ~/... (not empty, relative, or a filesystem root)",
            sanitize_for_tty(raw)
        ));
    }
    let real_git = resolve_real_git()?;
    let existing = scrubbed_git_cmd(&real_git, None)
        .args(["config", "--global", "--null", "--get-all", "--", "bolt.ignorePaths"])
        .output()
        .map_err(|e| format!("read global bolt.ignorePaths: {e}"))?;
    match existing.status.code() {
        Some(0) => {
            if existing.stdout.split(|&b| b == 0).any(|entry| entry == trimmed.as_bytes()) {
                return Ok((trimmed.to_owned(), false));
            }
        }
        Some(1) => {}
        _ => return Err(format!("read global bolt.ignorePaths failed: {}", sanitize_for_tty(String::from_utf8_lossy(&existing.stderr).trim()))),
    }
    run_git_config(&real_git, true, &["--add", "bolt.ignorePaths", trimmed], &[])?;
    Ok((trimmed.to_owned(), true))
}

/// Remove a global `bolt.ignorePaths` entry (`git config --global --fixed-value --unset-all`).
/// Returns `Ok(true)` if an entry was removed, `Ok(false)` if it was not configured globally.
pub fn remove_ignore_path(raw: &str) -> Result<bool, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("bolt.ignorePaths entry to remove must not be empty".to_owned());
    }
    let real_git = resolve_real_git()?;
    let out = scrubbed_git_cmd(&real_git, None)
        .args(["config", "--global", "--fixed-value", "--unset-all", "--", "bolt.ignorePaths", trimmed])
        .output()
        .map_err(|e| format!("git config --global --unset-all bolt.ignorePaths: {e}"))?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(5) => Ok(false),
        _ => Err(format!("git config --global --unset-all bolt.ignorePaths failed: {}", sanitize_for_tty(String::from_utf8_lossy(&out.stderr).trim()))),
    }
}

/// Remove the four `hook.bolt-*` config entries and `bolt.notebook`.
pub fn disable_bolt(global: bool) -> Result<(), String> {
    configure_hooks(global, HookMode::Off)
}

/// Set the missing-header policy (`ignore` | `warn` | `error`) via `bolt.missing`.
pub fn set_missing_policy(global: bool, policy: &str) -> Result<(), String> {
    let parsed = MissingPolicy::parse(policy)?;
    let real_git = resolve_real_git()?;
    run_git_config(&real_git, global, &["--replace-all", "bolt.missing", parsed.as_str()], &[])
}

/// Read all of hook stdin without an arbitrary byte cap (so massive ref-transactions
/// and monorepo `post-rewrite` batches are never rejected).
pub(super) fn read_hook_stdin() -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    io::stdin().read_to_end(&mut buf).map_err(|e| format!("read stdin: {e}"))?;
    Ok(buf)
}

/// Read up to `limit` bytes from stdin, failing closed if more bytes are present.
pub fn read_bounded_stdin(limit: usize) -> Result<Vec<u8>, String> {
    let take_n = limit.checked_add(1).ok_or_else(|| "stdin limit too large".to_string())?;
    let take_u64 = u64::try_from(take_n).map_err(|_| "stdin limit too large".to_string())?;
    let mut buf = Vec::new();
    let mut limited = io::stdin().take(take_u64);
    limited.read_to_end(&mut buf).map_err(|e| format!("read stdin: {e}"))?;
    if buf.len() > limit {
        return Err(format!("stdin exceeds {limit}-byte limit"));
    }
    Ok(buf)
}

pub(super) fn parse_git_bool_output(key: &str, out: &std::process::Output) -> Result<Option<bool>, String> {
    match out.status.code() {
        Some(1) => Ok(None),
        Some(0) => match String::from_utf8_lossy(&out.stdout).trim() {
            "true" => Ok(Some(true)),
            "false" => Ok(Some(false)),
            other => Err(format!("invalid {key} value {:?} (expected true or false)", sanitize_for_tty(other))),
        },
        _ => Err(format!("invalid {key} value: {}", sanitize_for_tty(String::from_utf8_lossy(&out.stderr).trim()))),
    }
}

fn repo_config_bool(repo: &GitRepo, key: &str, default: bool) -> Result<bool, String> {
    Ok(parse_git_bool_output(key, &repo.run_output(["config", "--type=bool", "--get", "--", key])?)?.unwrap_or(default))
}

pub(super) fn load_resign_enabled(repo: &GitRepo) -> Result<bool, String> {
    repo_config_bool(repo, "bolt.resign", true)
}

pub(super) fn hook_disabled() -> bool {
    env_flag_enabled("GIT_BOLT_SKIP_HOOK")
}

pub(super) fn bolt_notebook_enabled(repo: &GitRepo) -> Result<bool, String> {
    if env_flag_enabled("GIT_BOLT_NO_NOTEBOOK") {
        return Ok(false);
    }
    repo_config_bool(repo, "bolt.notebook", false)
}

/// Read and strictly validate `bolt.missing` (`ignore` | `warn` | `error`, default `ignore`).
pub fn load_missing_policy(repo: &GitRepo) -> Result<MissingPolicy, String> {
    match repo.config_get_checked("bolt.missing")? {
        None => Ok(MissingPolicy::Ignore),
        Some(raw) => MissingPolicy::parse(&raw),
    }
}

/// Parsed global/system `bolt.ignorePaths` config entries, separated from any
/// disallowed non-global (e.g. repo-local) entries so callers can ignore them
/// safely and `git bolt doctor` can warn explicitly.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct IgnorePathsConfig {
    pub(super) active: Vec<String>,
    pub(super) invalid: Vec<String>,
    pub(super) local_ignored: Vec<String>,
}

fn home_dir_for_tilde() -> Option<PathBuf> {
    env::var_os("HOME").filter(|v| !v.is_empty()).or_else(|| env::var_os("USERPROFILE").filter(|v| !v.is_empty())).map(PathBuf::from)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn resolve_ignore_prefix(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = if trimmed == "~" {
        home_dir_for_tilde()?
    } else if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| if cfg!(windows) { trimmed.strip_prefix(r"~\") } else { None }) {
        if rest.starts_with('/') || (cfg!(windows) && rest.starts_with('\\')) {
            return None;
        }
        let rel = Path::new(rest);
        if rel.is_absolute() || rel.has_root() || matches!(rel.components().next(), Some(Component::Prefix(_))) {
            return None;
        }
        home_dir_for_tilde()?.join(rel)
    } else {
        PathBuf::from(trimmed)
    };
    if !expanded.is_absolute() {
        return None;
    }
    let normalized = normalize_lexical(&expanded);
    // Reject filesystem roots (`/`, `C:\`, `/tmp/..`, `~//`) so a typo can never silently disarm
    // hooks across an entire filesystem.
    if !normalized.components().any(|c| matches!(c, Component::Normal(_))) {
        return None;
    }
    Some(normalized)
}

/// Resolve a configured `bolt.ignorePaths` prefix safely for on-disk matching:
/// walks components checking `symlink_metadata` so user-owned or repo-tracked symlinks (e.g.
/// `~/src/proj/tmp -> /` or `/tmp/evil -> /`) are REFUSED, while OS root-owned symlinks such as
/// macOS `/tmp -> /private/tmp` and `/var -> /private/var` still resolve cleanly.
fn canonicalize_safe_ignore_prefix(prefix: &Path) -> Option<PathBuf> {
    let mut cur = PathBuf::new();
    for comp in prefix.components() {
        cur.push(comp.as_os_str());
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        let meta = fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.uid() != 0 {
                    return None;
                }
            }
            #[cfg(not(unix))]
            {
                return None;
            }
        }
    }
    let canon = fs::canonicalize(prefix).ok()?;
    if !canon.components().any(|c| matches!(c, Component::Normal(_))) {
        return None;
    }
    Some(canon)
}

pub(super) fn parse_ignore_paths_output(raw: &[u8]) -> IgnorePathsConfig {
    let mut cfg = IgnorePathsConfig::default();
    let mut fields = raw.split(|&b| b == 0);
    while let Some(scope_b) = fields.next() {
        if scope_b.is_empty() {
            break;
        }
        let Some(val_b) = fields.next() else {
            break;
        };
        let scope = String::from_utf8_lossy(scope_b);
        let val = String::from_utf8_lossy(val_b).trim().to_owned();
        if matches!(scope.as_ref(), "global" | "system") {
            if resolve_ignore_prefix(&val).is_some() {
                cfg.active.push(val);
            } else {
                cfg.invalid.push(val);
            }
        } else if !val.is_empty() {
            cfg.local_ignored.push(val);
        }
    }
    cfg
}

pub(super) fn load_ignore_paths(real_git: &Path, git_dir: Option<&Path>) -> Result<IgnorePathsConfig, String> {
    let out = scrubbed_git_cmd(real_git, git_dir)
        .args(["config", "--null", "--show-scope", "--get-all", "--", "bolt.ignorePaths"])
        .output()
        .map_err(|e| format!("read bolt.ignorePaths: {e}"))?;
    match out.status.code() {
        Some(1) => Ok(IgnorePathsConfig::default()),
        Some(0) => Ok(parse_ignore_paths_output(&out.stdout)),
        _ => Err(format!("read bolt.ignorePaths failed: {}", sanitize_for_tty(String::from_utf8_lossy(&out.stderr).trim()))),
    }
}

pub(super) fn match_ignored_path(git_dir: &Path, active_entries: &[String]) -> Option<String> {
    if active_entries.is_empty() {
        return None;
    }
    // Never fold `..` lexically before `canonicalize` (folding `/tmp/link/../prod` would point to
    // the wrong directory), and fail closed (do not skip hooks) if `git_dir` cannot be canonicalized.
    let abs_git_dir = if git_dir.is_absolute() { git_dir.to_path_buf() } else { env::current_dir().ok()?.join(git_dir) };
    let canon_git_dir = fs::canonicalize(&abs_git_dir).ok()?;
    for raw in active_entries {
        let Some(prefix) = resolve_ignore_prefix(raw) else {
            continue;
        };
        if let Some(c_prefix) = canonicalize_safe_ignore_prefix(&prefix)
            && canon_git_dir.starts_with(&c_prefix)
        {
            return Some(raw.clone());
        }
    }
    None
}

/// Return the matching global/system `bolt.ignorePaths` entry if `repo`'s Git directory
/// (`repo.git_dir`) lives under an ignored directory prefix. Strictly ignores non-global
/// (e.g. repo-local `.git/config` or worktree) entries so a cloned repository can never
/// disable hooks on itself; matching against `git_dir` also ensures a linked worktree
/// checked out under `/tmp` for a protected repository still runs hooks.
pub(super) fn matched_ignore_path_for_repo(repo: &GitRepo) -> Result<Option<String>, String> {
    let real_git = resolve_real_git()?;
    let cfg = load_ignore_paths(&real_git, Some(&repo.git_dir))?;
    Ok(match_ignored_path(&repo.git_dir, &cfg.active))
}

/// Open the repository targeted by a Git hook, honoring Git's `GIT_DIR` when set
/// (e.g. during `git clone` or detached `--git-dir` invocations).
pub(super) fn open_repo_for_hook() -> Result<GitRepo, BoltError> {
    match env::var_os("GIT_DIR").filter(|v| !v.is_empty()) {
        Some(gd) => GitRepo::open_with_git_dir(std::path::Path::new(&gd)),
        None => GitRepo::open(None),
    }
    .map_err(BoltError::policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_hook_exe_path_strips_windows_verbatim_prefix() {
        assert_eq!(normalize_hook_exe_path(r"\\?\C:\Users\john\.cargo\bin\git-bolt.exe", true), "C:/Users/john/.cargo/bin/git-bolt.exe");
        assert_eq!(normalize_hook_exe_path(r"\\?\UNC\server\share\git-bolt.exe", true), "//server/share/git-bolt.exe");
        assert_eq!(normalize_hook_exe_path("/usr/local/bin/git-bolt", false), "/usr/local/bin/git-bolt");
    }

    #[test]
    fn parse_ignore_paths_enforces_global_system_scope_and_absolute_paths() {
        #[cfg(unix)]
        let (p1, p2, p3, root_bad) = ("/tmp", "/dev/shm", "/home/user/victim", "/");
        #[cfg(windows)]
        let (p1, p2, p3, root_bad) = (r"C:\Temp", r"C:\Scratch", r"C:\Users\victim", r"C:\");
        let raw = format!("global\0{p1}\0system\0{p2}\0local\0{p3}\0global\0relative/dir\0global\0\0global\0{root_bad}\0global\0~//\0");
        let cfg = parse_ignore_paths_output(raw.as_bytes());
        assert_eq!(cfg.active, vec![p1, p2]);
        assert_eq!(cfg.local_ignored, vec![p3]);
        assert_eq!(cfg.invalid, vec!["relative/dir", "", root_bad, "~//"]);
    }

    #[test]
    fn match_ignored_path_respects_component_boundaries_and_blocks_symlinks() {
        let base = env::temp_dir().join(format!("git-bolt-ignore-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ignored = base.join("ephem");
        let repo_in = ignored.join("r1").join(".git");
        let repo_sibling = base.join("ephem2").join("r2").join(".git");
        let protected = base.join("protected").join(".git");
        for d in [&repo_in, &repo_sibling, &protected] {
            fs::create_dir_all(d).unwrap();
        }
        let active = vec![format!("{}/", ignored.display())];
        assert!(match_ignored_path(&repo_in, &active).is_some());
        assert_eq!(match_ignored_path(&repo_sibling, &active), None);
        assert_eq!(match_ignored_path(&protected, &active), None);

        // Symlink inside ignored dir pointing to a protected repo MUST NOT disable hooks!
        #[cfg(unix)]
        {
            let link_in_ignored = ignored.join("link-to-protected");
            std::os::unix::fs::symlink(base.join("protected"), &link_in_ignored).unwrap();
            assert_eq!(match_ignored_path(&link_in_ignored.join(".git"), &active), None);

            // User-owned symlink AT the configured ignore prefix pointing to `base` MUST be refused!
            // (Skip only when running tests as UID 0, where every freshly created symlink is root-owned.)
            let evil_prefix = base.join("evil-prefix");
            std::os::unix::fs::symlink(&base, &evil_prefix).unwrap();
            use std::os::unix::fs::MetadataExt;
            if fs::symlink_metadata(&evil_prefix).unwrap().uid() != 0 {
                assert_eq!(match_ignored_path(&protected, &[evil_prefix.to_string_lossy().into_owned()]), None);
            }
        }
        let _ = fs::remove_dir_all(&base);
    }
}
