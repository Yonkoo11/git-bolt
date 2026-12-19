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
use std::path::Path;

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
            run_git_config(&real_git, global, &["--replace-all", &cmd_key, &hook_command(exe_str, event, global)], &[])?;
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
    let q_exe = posix_single_quote(exe);
    let scope = if global { "--global" } else { "--local" };
    let events = HOOK_EVENTS.join(" ");
    // The path is passed as a `printf` argument so no character in it can alter the message format.
    let hint = format!(
        "printf 'git-bolt: %s is missing or not executable, so this Git operation is blocked. \
         Reinstall git-bolt, or remove its hooks with: \
         for e in {events}; do git config {scope} --remove-section hook.bolt-$e; done\\n' {q_exe} >&2"
    );
    format!("[ -x {q_exe} ] || {{ {hint}; exit 1; }}; exec {q_exe} __hook-{event}")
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
}
