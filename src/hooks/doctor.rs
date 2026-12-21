//! Read-only environment diagnostics (`git bolt doctor`) and repository onboarding status (`git bolt status`).

use super::inspect::json_escape;
use super::{
    HOOK_EVENTS, HookMode, MissingPolicy, bolt_notebook_enabled, current_exe_str, env_flag_enabled, hook_command, hook_command_for, parse_git_bool_output,
    supports_native_config_hooks,
};
use crate::canonical::sanitize_for_tty;
use crate::chain::{is_carrying_commit, peel_to_commit_oid};
use crate::error::FailureKind;
use crate::git::{GitOid, GitRepo, ObjKind, is_executable_file, resolve_real_git, scrubbed_git_cmd};
use crate::notebook::{Notebook, RepairMode};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckLevel {
    Pass,
    Info,
    Warn,
    Fail,
    Repaired,
    Hint,
}

impl CheckLevel {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
            Self::Repaired => "REPAIRED",
            Self::Hint => "HINT",
        }
    }
}

/// Read-only environment and hook diagnostics for `git bolt doctor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoctorReport {
    pub lines: Vec<String>,
    pub ok: bool,
}

fn unquote_posix_single_quoted(s: &str) -> Option<(String, &str)> {
    let rest = s.strip_prefix('\'')?;
    let mut out = String::new();
    let mut cur = rest;
    while let Some(idx) = cur.find('\'') {
        out.push_str(&cur[..idx]);
        cur = &cur[idx + 1..];
        if let Some(after) = cur.strip_prefix("\\''") {
            out.push('\'');
            cur = after;
        } else {
            return Some((out, cur));
        }
    }
    None
}

/// Extract the configured `git-bolt` executable path from a `hook.bolt-*.command` value.
pub(crate) fn extract_hook_exe_path(cmd: &str) -> Option<String> {
    if let Some(rest) = cmd.trim().strip_prefix("[ -x ") {
        if let Some((path, tail)) = unquote_posix_single_quoted(rest) {
            if tail.starts_with(" ] ||") {
                return Some(path);
            }
        }
    }
    let tail = cmd.rsplit_once("; exec ").map_or(cmd.trim(), |(_, rhs)| rhs.trim());
    let tail = tail.strip_prefix("exec ").map_or(tail, str::trim_start);
    if tail.starts_with('\'') {
        let (path, _) = unquote_posix_single_quoted(tail)?;
        return Some(path);
    }
    let tok = tail.split_whitespace().next()?;
    (!tok.is_empty()).then(|| tok.to_owned())
}

fn git_version_line(git_bin: &Path) -> Option<String> {
    let out = scrubbed_git_cmd(git_bin, None).arg("--version").output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

impl DoctorReport {
    fn push(&mut self, level: CheckLevel, msg: impl std::fmt::Display) {
        if level == CheckLevel::Fail {
            self.ok = false;
        }
        self.lines.push(format!("{} {msg}", level.as_str()));
    }
}

/// `git bolt doctor --repair [--set-aside-conflicts]`: repair damaged Notebook files, and
/// under [`RepairMode::SetAsideConflicts`], move conflicting shards' snapshots and watch notes into
/// `evidence/` before rewriting active shards with only the non-conflicting records.
pub fn doctor_repair(mode: RepairMode) -> DoctorReport {
    use crate::notebook::Repair;
    let mut rep = DoctorReport { lines: Vec::new(), ok: true };
    let path = match Notebook::default_path() {
        Ok(p) => p,
        Err(e) => {
            rep.push(CheckLevel::Fail, format!("notebook: {e}"));
            return rep;
        }
    };
    match Notebook::repair_and_sweep_at(&path, mode) {
        Err(e) => rep.push(CheckLevel::Fail, format!("notebook: {e}")),
        Ok((done, orphans)) => {
            if done.is_empty() && orphans.count == 0 && orphans.legacy_locks == 0 {
                rep.push(CheckLevel::Pass, format!("notebook: {} (every file loads; nothing to repair)", path.display()));
            }
            for (file, repair) in done {
                match repair {
                    Repair::Repaired { kept, dropped, cause, backup } => rep.push(
                        CheckLevel::Repaired,
                        format!(
                            "notebook: {}: kept {kept} record(s), dropped {dropped} line(s) ({cause}); the damaged file is unchanged at {}",
                            file.display(),
                            backup.display()
                        ),
                    ),
                    Repair::ConflictsSetAside { kept, dropped, set_aside, cause, evidence_snapshot, evidence_dir } => rep.push(
                        CheckLevel::Repaired,
                        format!(
                            "notebook: {}: kept {kept} record(s), dropped {dropped} line(s), set aside {set_aside} conflicting ID(s) ({cause}); unchanged file and watch note(s) saved in {} (snapshot: {})",
                            file.display(),
                            evidence_dir.display(),
                            evidence_snapshot.display()
                        ),
                    ),
                    Repair::RefusedConflict(why) => {
                        rep.push(CheckLevel::Fail, format!("notebook: {why}; nothing in it was changed"));
                        rep.push(
                            CheckLevel::Hint,
                            "notebook: run `git bolt doctor --repair --set-aside-conflicts` to copy this file into evidence/, keep watching the conflicting Git ID(s), and resume with all other records",
                        );
                    }
                    Repair::Refused(why) => rep.push(CheckLevel::Fail, format!("notebook: {why}; nothing in it was changed")),
                }
            }
            if orphans.count > 0 {
                rep.push(CheckLevel::Repaired, format!("notebook: removed {} orphaned .bolt.tmp.* file(s) ({} bytes reclaimed)", orphans.count, orphans.bytes));
            }
            if orphans.legacy_locks > 0 {
                rep.push(CheckLevel::Repaired, format!("notebook: removed {} leftover legacy .<xx>.tsv.lock file(s)", orphans.legacy_locks));
            }
        }
    }
    rep
}

fn notebook_disabled_reason(real_git: &Path) -> Result<Option<&'static str>, String> {
    if env_flag_enabled("GIT_BOLT_NO_NOTEBOOK") {
        return Ok(Some("GIT_BOLT_NO_NOTEBOOK=1"));
    }
    let out = scrubbed_git_cmd(real_git, None)
        .args(["config", "--type=bool", "--get", "--", "bolt.notebook"])
        .output()
        .map_err(|e| format!("could not read bolt.notebook ({e})"))?;
    match parse_git_bool_output("bolt.notebook", &out)? {
        Some(false) => Ok(Some("bolt.notebook=false")),
        Some(true) | None => Ok(None),
    }
}

/// True iff hook-triggered local Notebook recording is actually enabled (matching `bolt_notebook_enabled`
/// and `status --json`: requires `bolt.notebook = true` and `GIT_BOLT_NO_NOTEBOOK` unset).
fn hook_notebook_recording_enabled(real_git: &Path) -> Result<bool, String> {
    if env_flag_enabled("GIT_BOLT_NO_NOTEBOOK") {
        return Ok(false);
    }
    let out = scrubbed_git_cmd(real_git, None)
        .args(["config", "--type=bool", "--get", "--", "bolt.notebook"])
        .output()
        .map_err(|e| format!("could not read bolt.notebook ({e})"))?;
    Ok(parse_git_bool_output("bolt.notebook", &out)? == Some(true))
}

/// Run read-only onboarding and configuration diagnostics (`git bolt doctor`).
pub fn doctor_report() -> DoctorReport {
    diagnose(None)
}

/// Static, path-free summary and optional remediation for each `doctor --json` check code
/// (never interpolates local filesystem paths, executable names, or arbitrary config values).
fn doctor_code_meta(code: &str, level: CheckLevel) -> (&'static str, Option<&'static str>) {
    match code {
        "git.resolve" => ("Could not resolve a usable Git binary", Some("Install Git 2.54+ on PATH or set GIT_BOLT_REAL_GIT")),
        "git.version" if level == CheckLevel::Pass => ("Git supports native 2.54+ config hooks", None),
        "git.version" => ("Git lacks 2.54+ native config hooks", Some("Upgrade to Git 2.54+ or use `git bolt scan` and `git bolt fetch`")),
        "git.ide" => (
            "System Git lacks Git 2.54+ hooks; IDEs hardcoding it bypass git-bolt silently without failing",
            Some("Point your IDE's git.path setting at your Git 2.54+ binary"),
        ),
        "hook.binary" if level == CheckLevel::Pass => ("Configured hook binary is present and executable", None),
        "hook.binary" => ("Configured hook binary is missing or not executable", Some("Reinstall git-bolt or run `git bolt enable`")),
        "hook.mode" if level == CheckLevel::Pass => ("git-bolt hooks are configured and active", None),
        "hook.mode" => ("git-bolt hooks are not enabled or need review", Some("Run `git bolt enable` (or `--stamp-commits`)")),
        "hooks.partial" => ("Incomplete git-bolt hook configuration", Some("Run `git bolt enable` or `git bolt enable --stamp-commits` to repair")),
        "hooks.skipped" => ("GIT_BOLT_SKIP_HOOK is set; hooks are bypassed", Some("Unset GIT_BOLT_SKIP_HOOK to resume hook verification")),
        "policy.missing" if level == CheckLevel::Pass => ("bolt.missing policy is valid", None),
        "policy.missing" => ("bolt.missing policy is invalid or unreadable", Some("Run `git bolt policy --missing ignore|warn|error`")),
        "policy.resign" if level == CheckLevel::Pass => ("bolt.resign policy is valid", None),
        "policy.resign" => ("bolt.resign policy is invalid or unreadable", Some("Set bolt.resign to true or false")),
        "policy.ignore_paths" => ("Global/system bolt.ignorePaths exclusions are active", None),
        "policy.ignore_paths_invalid" => {
            ("bolt.ignorePaths contains an invalid entry that was ignored", Some("Use absolute paths or ~/... via `git bolt policy --ignore-path <dir>`"))
        }
        "policy.ignore_paths_local" => {
            ("Non-global bolt.ignorePaths entry was ignored for security", Some("Configure exclusions globally with `git bolt policy --ignore-path <dir>`"))
        }
        "policy.notebook" => ("bolt.notebook policy is invalid or unreadable", Some("Set bolt.notebook to true or false")),
        "notebook.disabled" => ("Local Notebook recording is disabled", None),
        "notebook.writable" if level == CheckLevel::Pass => ("Local Notebook directory is writable", None),
        "notebook.writable" => ("Local Notebook directory is not writable", Some("Check permissions or set GIT_BOLT_NOTEBOOK=<writable-dir>")),
        "notebook.stats" => ("Local Notebook loaded cleanly", None),
        "notebook.integrity" => ("Local Notebook has damaged or conflicting file(s)", Some("Run `git bolt doctor --repair` (or `--set-aside-conflicts`)")),
        "notebook.repair_hint" => ("Repair command available for local Notebook", Some("Run `git bolt doctor --repair` (or `--set-aside-conflicts`)")),
        "notebook.orphans" => {
            ("Orphaned .bolt.tmp.* temporary file(s) found in Notebook", Some("Run `git bolt doctor --repair` or `git bolt notebook compact`"))
        }
        "notebook.legacy_tsv" => ("Legacy v1-v4 .tsv shards can be folded into pure-binary .nb", Some("Run `git bolt notebook compact`")),
        "notebook.legacy_locks" => {
            ("Leftover legacy .<xx>.tsv.lock file(s) found in Notebook", Some("Run `git bolt notebook compact` or `git bolt doctor --repair`"))
        }
        "repository.format" => ("Git repository detected and readable", None),
        "repository.hooks_ignored" if level == CheckLevel::Warn => (
            "Current repository matches bolt.ignorePaths; hooks are skipped",
            Some("Remove the prefix with `git bolt policy --unignore-path <dir>` if hooks should run here"),
        ),
        "repository.hooks_ignored" => ("Could not evaluate bolt.ignorePaths for current repository", Some("Check global Git config for bolt.ignorePaths")),
        "repository.shallow" => {
            ("Shallow clone cannot verify plain ancestry past shallow boundary", Some("Run `git fetch --unshallow` for complete history checks"))
        }
        "head.carrying" => ("HEAD commit carries verified BLAKE3 commitment headers", None),
        "head.plain" => ("HEAD commit is plain (no bolt-* headers)", None),
        "head.unborn" => ("Repository HEAD is unborn (no commits yet)", None),
        "head.unavailable" => ("Repository HEAD could not be read", None),
        "head.invalid" => ("Repository HEAD commit is malformed", Some("Inspect HEAD with `git bolt check HEAD`")),
        _ => ("Diagnostic check", None),
    }
}

/// Emit stable categories from the same checks without exposing local paths,
/// arbitrary configuration values or executable names in machine output.
pub fn doctor_report_json() -> (bool, String) {
    let mut checks = Vec::new();
    let report = diagnose(Some(&mut checks));
    let version = json_escape(env!("CARGO_PKG_VERSION"));
    let json = format!(r#"{{"schema_version":1,"command":"doctor","version":{version},"ok":{},"checks":[{}]}}"#, report.ok, checks.join(","));
    (report.ok, json)
}

fn diagnose(mut checks: Option<&mut Vec<String>>) -> DoctorReport {
    let mut rep = DoctorReport { lines: Vec::new(), ok: true };
    let mut push = |code: &'static str, level: CheckLevel, msg: String| {
        if let Some(checks) = &mut checks {
            let (summary, remediation) = doctor_code_meta(code, level);
            let rem_json = remediation.map_or_else(|| "null".to_owned(), json_escape);
            checks.push(format!(r#"{{"code":"{code}","level":"{}","summary":{},"remediation":{rem_json}}}"#, level.as_str(), json_escape(summary)));
        }
        rep.push(level, msg);
    };

    let real_git = match resolve_real_git() {
        Ok(p) => p,
        Err(e) => {
            push("git.resolve", CheckLevel::Fail, format!("git: {e}"));
            return rep;
        }
    };
    let ver = git_version_line(&real_git).unwrap_or_else(|| "unknown version".into());
    let native = supports_native_config_hooks(&real_git);
    if native {
        push("git.native_hooks", CheckLevel::Pass, format!("git: {} ({ver}; native config hooks supported)", real_git.display()));
    } else {
        push(
            "git.native_hooks",
            CheckLevel::Fail,
            format!(
                "git: {} ({ver}; requires Git 2.54+ native config hooks — upgrade Git for automatic hooks, or use zero-hook `git bolt scan`, `git bolt verify`, or `git bolt fetch`)",
                real_git.display()
            ),
        );
    }

    #[cfg(unix)]
    {
        let sys_git = Path::new("/usr/bin/git");
        if is_executable_file(sys_git) {
            let sys_canon = fs::canonicalize(sys_git).unwrap_or_else(|_| sys_git.to_path_buf());
            if sys_canon != real_git && !supports_native_config_hooks(sys_git) {
                let sys_ver = git_version_line(sys_git).unwrap_or_else(|| "unknown version".into());
                push(
                    "git.ide",
                    CheckLevel::Warn,
                    format!(
                        "ide-git: /usr/bin/git ({sys_ver}) lacks Git 2.54+ hooks; IDEs hardcoding /usr/bin/git will bypass git-bolt silently without failing (set git.path to {})",
                        real_git.display()
                    ),
                );
            }
        }
    }

    match HookInventory::read(&real_git, native) {
        Err(e) => push("hooks.review", CheckLevel::Fail, format!("hooks: {e}")),
        Ok(inv) => {
            for event in HOOK_EVENTS {
                if let Some(entries) = inv.commands.get(event) {
                    for (scope, cmd_str) in entries {
                        match extract_hook_exe_path(cmd_str) {
                            Some(exe) if is_executable_file(Path::new(&exe)) => {
                                push("hook.binary", CheckLevel::Pass, format!("hook.{event} ({scope}): {}", sanitize_for_tty(&exe)))
                            }
                            Some(exe) => {
                                let hint = if matches!(scope.as_str(), "local" | "global") {
                                    format!("reinstall git-bolt or run `git config --{scope} --remove-section hook.bolt-{event}`")
                                } else {
                                    format!("reinstall git-bolt or remove `hook.bolt-{event}` from {scope} Git config")
                                };
                                push(
                                    "hook.binary",
                                    CheckLevel::Fail,
                                    format!("hook.{event} ({scope}): binary missing or not executable: {} ({hint})", sanitize_for_tty(&exe)),
                                );
                            }
                            None => push("hook.binary", CheckLevel::Fail, format!("hook.{event} ({scope}): could not parse executable path from command")),
                        }
                    }
                }
            }
            let nb_hook_active = hook_notebook_recording_enabled(&real_git).unwrap_or(false);
            match &inv.onboarding {
                OnboardingState::Off => {
                    push(
                        "hooks.off",
                        CheckLevel::Info,
                        "hooks: no `hook.bolt-*` entries configured (zero-hook mode; run `git bolt enable` for automatic read-only fetch verification + local notebook)".to_owned(),
                    );
                }
                OnboardingState::Verify { .. } => {
                    let msg = if nb_hook_active {
                        "hooks: read-only verification mode (`reference-transaction` + local notebook; commits are never rewritten)".to_owned()
                    } else {
                        "hooks: read-only verification mode (`reference-transaction`; local notebook recording inactive; commits are never rewritten)"
                            .to_owned()
                    };
                    push("hooks.verify", CheckLevel::Pass, msg);
                }
                OnboardingState::Stamp { .. } => push("hooks.stamp", CheckLevel::Pass, "hooks: per-commit stamping mode (all 4 hooks active)".to_owned()),
                OnboardingState::Partial { missing } => push(
                    "hooks.partial",
                    CheckLevel::Warn,
                    format!(
                        "hooks: incomplete hook config (missing: {}); run `git bolt enable` or `git bolt enable --stamp-commits` to repair",
                        missing.join(", ")
                    ),
                ),
                OnboardingState::UnsupportedGit => push(
                    "hooks.review",
                    CheckLevel::Warn,
                    "hooks: configured hook entries will not run because Git does not support 2.54+ native config hooks".to_owned(),
                ),
                OnboardingState::Review => push(
                    "hooks.review",
                    CheckLevel::Warn,
                    "hooks: could not confirm configured hook mode (missing event binding, mixed scope, or edited command; run `git bolt enable` to repair)"
                        .to_owned(),
                ),
            }
        }
    }

    // Effective policy keys (works both inside and outside a repo).
    let missing_out = scrubbed_git_cmd(&real_git, None).args(["config", "--get", "--", "bolt.missing"]).output();
    match missing_out {
        Ok(o) if o.status.success() => {
            let raw = String::from_utf8_lossy(&o.stdout);
            let val = raw.trim_end_matches(['\r', '\n']);
            match MissingPolicy::parse(val) {
                Ok(p) => push("policy.missing", CheckLevel::Pass, format!("policy: bolt.missing = {}", p.as_str())),
                Err(e) => push("policy.missing", CheckLevel::Fail, format!("policy: {e}")),
            }
        }
        Ok(o) if o.status.code() == Some(1) => push("policy.missing", CheckLevel::Pass, "policy: bolt.missing = ignore (default)".to_owned()),
        Ok(o) => push(
            "policy.missing",
            CheckLevel::Fail,
            format!("policy: could not read bolt.missing: {}", sanitize_for_tty(String::from_utf8_lossy(&o.stderr).trim())),
        ),
        Err(e) => push("policy.missing", CheckLevel::Fail, format!("policy: could not read bolt.missing ({e})")),
    }

    match scrubbed_git_cmd(&real_git, None).args(["config", "--type=bool", "--get", "--", "bolt.resign"]).output() {
        Ok(o) => match parse_git_bool_output("bolt.resign", &o) {
            Ok(Some(b)) => push("policy.resign", CheckLevel::Pass, format!("policy: bolt.resign = {b}")),
            Ok(None) => push("policy.resign", CheckLevel::Pass, "policy: bolt.resign = true (default)".to_owned()),
            Err(e) => push("policy.resign", CheckLevel::Fail, format!("policy: {e}")),
        },
        Err(e) => push("policy.resign", CheckLevel::Warn, format!("policy: could not read bolt.resign ({e})")),
    }

    match super::load_ignore_paths(&real_git, None) {
        Ok(cfg) => {
            if !cfg.active.is_empty() {
                let shown: Vec<String> = cfg.active.iter().map(|s| sanitize_for_tty(s)).collect();
                push("policy.ignore_paths", CheckLevel::Info, format!("policy: bolt.ignorePaths = {}", shown.join(", ")));
            }
            if !cfg.invalid.is_empty() {
                let shown: Vec<String> = cfg.invalid.iter().map(|s| format!("{:?}", sanitize_for_tty(s))).collect();
                push(
                    "policy.ignore_paths_invalid",
                    CheckLevel::Warn,
                    format!("policy: bolt.ignorePaths contains relative or empty entry ({}) — ignored (use absolute paths or ~/...)", shown.join(", ")),
                );
            }
            if !cfg.local_ignored.is_empty() {
                push(
                    "policy.ignore_paths_local",
                    CheckLevel::Warn,
                    "policy: non-global bolt.ignorePaths is ignored for security (configure globally with `git config --global --add bolt.ignorePaths <dir>`)"
                        .to_owned(),
                );
            }
        }
        Err(e) => push("policy.ignore_paths", CheckLevel::Warn, format!("policy: {e}")),
    }

    // Warn explicitly if GIT_BOLT_SKIP_HOOK is active in the environment.
    if env_flag_enabled("GIT_BOLT_SKIP_HOOK") {
        push("hooks.skipped", CheckLevel::Warn, "hooks: GIT_BOLT_SKIP_HOOK is set — git-bolt hooks are currently bypassed".to_owned());
    }

    let mut opened_repo = GitRepo::open(None).ok();

    // Notebook writability & integrity check (#141, #181, #184).
    match notebook_disabled_reason(&real_git) {
        Err(e) => push("policy.notebook", CheckLevel::Fail, format!("policy: {e}")),
        Ok(Some(reason)) => {
            push("notebook.disabled", CheckLevel::Info, format!("notebook: disabled via {reason}"));
            // Still perform read-only maintenance discovery on an already-existing Notebook dir
            // without creating files or testing writability.
            if let Ok(nb_path) = Notebook::default_path()
                && fs::symlink_metadata(&nb_path).is_ok_and(|m| m.file_type().is_dir())
            {
                if let Ok(orphans) = crate::notebook::scan_orphan_tmp_files(&nb_path)
                    && orphans.count > 0
                {
                    push(
                        "notebook.orphans",
                        CheckLevel::Warn,
                        format!(
                            "notebook: {} orphaned .bolt.tmp.* file(s) ({} bytes); run `git bolt doctor --repair` to remove them",
                            orphans.count, orphans.bytes
                        ),
                    );
                }
                let (legacy_tsv_count, legacy_tsv_bytes) = crate::notebook::count_legacy_tsv_shards(&nb_path);
                if legacy_tsv_count > 0 {
                    push(
                        "notebook.legacy_tsv",
                        CheckLevel::Info,
                        format!(
                            "notebook: {legacy_tsv_count} legacy .tsv shard(s) ({legacy_tsv_bytes} bytes) can be folded into .nb with `git bolt notebook compact`"
                        ),
                    );
                }
                let legacy_locks = crate::notebook::count_stale_legacy_tsv_locks(&nb_path);
                if legacy_locks > 0 {
                    push(
                        "notebook.legacy_locks",
                        CheckLevel::Info,
                        format!(
                            "notebook: {legacy_locks} leftover legacy .<xx>.tsv.lock file(s); run `git bolt notebook compact` or `git bolt doctor --repair` to remove them"
                        ),
                    );
                }
            }
        }
        Ok(None) => match Notebook::default_path() {
            Err(e) => push("notebook.writable", CheckLevel::Fail, format!("notebook: {e}")),
            Ok(nb_path) => {
                match crate::notebook::check_notebook_writable(&nb_path) {
                    Ok(()) => push("notebook.writable", CheckLevel::Pass, format!("notebook: {} (writable)", nb_path.display())),
                    Err(e) => push("notebook.writable", CheckLevel::Fail, format!("notebook: {e}")),
                }
                match Notebook::count_entries_at(&nb_path) {
                    Ok(total_entries) => {
                        let (wal_entries, wal_limit) = crate::notebook::wal_stats_at(&nb_path).unwrap_or((0, 4096));
                        push("notebook.stats", CheckLevel::Pass, format!("notebook: {total_entries} entries (WAL: {wal_entries}/{wal_limit})"));
                    }
                    Err(e) => {
                        push("notebook.integrity", CheckLevel::Fail, format!("notebook: {}", e.message()));
                        if e.kind() == FailureKind::TwoRecords {
                            push(
                                "notebook.repair_hint",
                                CheckLevel::Hint,
                                "notebook: run `git bolt doctor --repair --set-aside-conflicts` to preserve the conflicting file in evidence/ and resume with all other records"
                                    .to_owned(),
                            );
                        } else if e.kind() == FailureKind::OwnFiles {
                            push(
                                "notebook.repair_hint",
                                CheckLevel::Hint,
                                "notebook: run `git bolt doctor --repair` to back up damaged file(s) and keep all readable records".to_owned(),
                            );
                        }
                    }
                }
                match crate::notebook::scan_orphan_tmp_files(&nb_path) {
                    Ok(orphans) if orphans.count > 0 => {
                        push(
                            "notebook.orphans",
                            CheckLevel::Warn,
                            format!(
                                "notebook: {} orphaned .bolt.tmp.* file(s) ({} bytes); run `git bolt doctor --repair` to remove them",
                                orphans.count, orphans.bytes
                            ),
                        );
                    }
                    Ok(_) => {}
                    Err(e) => push("notebook.orphans", CheckLevel::Warn, format!("notebook: {e}")),
                }
                let (legacy_tsv_count, legacy_tsv_bytes) = crate::notebook::count_legacy_tsv_shards(&nb_path);
                if legacy_tsv_count > 0 {
                    push(
                        "notebook.legacy_tsv",
                        CheckLevel::Info,
                        format!(
                            "notebook: {legacy_tsv_count} legacy .tsv shard(s) ({legacy_tsv_bytes} bytes) can be folded into .nb with `git bolt notebook compact`"
                        ),
                    );
                }
                let legacy_locks = crate::notebook::count_stale_legacy_tsv_locks(&nb_path);
                if legacy_locks > 0 {
                    push(
                        "notebook.legacy_locks",
                        CheckLevel::Info,
                        format!(
                            "notebook: {legacy_locks} leftover legacy .<xx>.tsv.lock file(s); run `git bolt notebook compact` or `git bolt doctor --repair` to remove them"
                        ),
                    );
                }
                if std::env::var_os("GIT_BOLT_NOTEBOOK").is_none_or(|v| v.is_empty())
                    && let Ok(old_nb) = crate::notebook::Notebook::legacy_default_path()
                    && old_nb.is_dir()
                    && std::fs::read_dir(&old_nb).is_ok_and(|it| {
                        it.flatten().any(|e| {
                            let name = e.file_name();
                            let s = name.to_string_lossy();
                            s.ends_with(".nb") || s.ends_with(".tsv")
                        })
                    })
                {
                    push(
                        "notebook.pre_b31",
                        CheckLevel::Warn,
                        format!(
                            "notebook: pre-b31 Notebook found at {}; run `git bolt migrate <repo>...` before upgrading to git-bolt 7.0.0+",
                            old_nb.display()
                        ),
                    );
                }
            }
        },
    }

    // Repository-specific checks (only when run inside a Git repository).
    if let Some(ref mut repo) = opened_repo {
        let fmt = repo.object_format.as_str();
        let shallow = repo.has_shallow_grafts();
        push("repository.format", CheckLevel::Pass, format!("repo: objectFormat={fmt}, shallow={shallow}"));
        match super::matched_ignore_path_for_repo(repo) {
            Ok(Some(prefix)) => push(
                "repository.hooks_ignored",
                CheckLevel::Warn,
                format!("repo: git-bolt hooks are skipped via bolt.ignorePaths ({})", sanitize_for_tty(&prefix)),
            ),
            Ok(None) => {}
            Err(e) => push("repository.hooks_ignored", CheckLevel::Fail, format!("repo: could not check bolt.ignorePaths: {}", sanitize_for_tty(&e))),
        }
        if shallow {
            push("repository.shallow", CheckLevel::Warn, "repo: shallow clone cannot verify plain ancestry past `.git/shallow`".to_owned());
        }
        if let Ok(po) = repo.run_output(["config", "--get-regexp", r"^remote\..*\.partialclonefilter$"]) {
            if po.status.success() && !po.stdout.is_empty() {
                push("repository.partial", CheckLevel::Warn, "repo: partial clone (`partialclonefilter`) is incompatible with git-bolt".to_owned());
            }
        }
        match inspect_head_state(repo) {
            HeadState::Commit { oid, carrying: true } => {
                push("head.carrying", CheckLevel::Pass, format!("head: {} carries BLAKE3 headers", &oid.to_hex()[..7]));
            }
            HeadState::Commit { oid, carrying: false } => {
                push("head.plain", CheckLevel::Info, format!("head: {} is plain (no BLAKE3 headers yet)", &oid.to_hex()[..7]));
            }
            HeadState::Invalid(reason) => {
                push("head.invalid", CheckLevel::Fail, format!("head: invalid ({})", sanitize_for_tty(&reason)));
            }
            HeadState::Unborn | HeadState::Unavailable => {}
        }
    } else {
        push("repository.unavailable", CheckLevel::Info, "repo: not inside a Git repository (skipped repo checks)".to_owned());
    }

    rep
}

enum HeadState {
    Unborn,
    Unavailable,
    Commit { oid: GitOid, carrying: bool },
    Invalid(String),
}

fn inspect_head_state(repo: &mut GitRepo) -> HeadState {
    let head_oid = match repo.rev_parse_oid("HEAD") {
        Ok(o) => o,
        Err(_) => {
            return if repo.head_symref().ok().flatten().is_some() { HeadState::Unborn } else { HeadState::Unavailable };
        }
    };
    let commit_oid = match peel_to_commit_oid(repo, &head_oid) {
        Ok(c) => c,
        Err(e) => return HeadState::Invalid(e.message),
    };
    match repo.read_object_oid(&commit_oid) {
        Ok((ObjKind::Commit, raw)) => match crate::chain::parse_commit_links_oid(raw, repo.object_format) {
            Ok((p, records)) => HeadState::Commit { oid: commit_oid, carrying: is_carrying_commit(&p, &records) },
            Err(e) => HeadState::Invalid(format!("{} (unreadable: {})", &commit_oid.to_hex()[..7], e.message)),
        },
        Ok((kind, _)) => HeadState::Invalid(format!("{} (expected commit, got {})", &commit_oid.to_hex()[..7], kind.as_str())),
        Err(e) => HeadState::Invalid(format!("{} (unreadable: {})", &commit_oid.to_hex()[..7], e.message)),
    }
}

fn format_optional_file<T>(path: &Path, parse: impl FnOnce(&Path) -> Result<T, String>, fmt_ok: impl FnOnce(T) -> String) -> String {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => "none".to_owned(),
        Err(e) => format!("{} (invalid: {})", path.display(), sanitize_for_tty(&e.to_string())),
        Ok(_) => match parse(path) {
            Ok(v) => format!("{} ({})", path.display(), fmt_ok(v)),
            Err(e) => format!("{} (invalid: {})", path.display(), sanitize_for_tty(&e)),
        },
    }
}

/// Typed onboarding state derived in a single pass over `git config --null --show-scope`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum OnboardingState {
    Off,
    Verify { scope: &'static str },
    Stamp { scope: &'static str },
    Partial { missing: Vec<&'static str> },
    UnsupportedGit,
    Review,
}

impl OnboardingState {
    const fn json_mode(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Verify { .. } => "verify",
            Self::Stamp { .. } => "stamp",
            Self::Partial { .. } | Self::UnsupportedGit | Self::Review => "review",
        }
    }

    const fn scope(&self) -> Option<&'static str> {
        match self {
            Self::Verify { scope } | Self::Stamp { scope } => Some(scope),
            Self::Off | Self::Partial { .. } | Self::UnsupportedGit | Self::Review => None,
        }
    }
}

/// Single parsed snapshot of `hook.bolt-*` config shared by `status`, `status --json`,
/// `doctor`, and `doctor --json` so text and machine reports can never disagree.
struct HookInventory {
    commands: BTreeMap<&'static str, Vec<(String, String)>>,
    onboarding: OnboardingState,
}

impl HookInventory {
    fn read(git: &Path, native: bool) -> Result<Self, String> {
        let output = scrubbed_git_cmd(git, None)
            .args(["config", "--null", "--show-scope", "--get-regexp", r"^hook\.bolt-"])
            .output()
            .map_err(|e| format!("read hook configuration: {e}"))?;
        if output.status.code() == Some(1) && output.stdout.is_empty() {
            return Ok(Self { commands: BTreeMap::new(), onboarding: OnboardingState::Off });
        }
        if !output.status.success() {
            return Err("could not read Git hook configuration".into());
        }
        let Ok(raw) = std::str::from_utf8(&output.stdout) else {
            return Ok(Self { commands: BTreeMap::new(), onboarding: OnboardingState::Review });
        };
        let exe = if native { Some(current_exe_str()?) } else { None };
        Ok(parse_hook_inventory(raw, exe.as_deref()))
    }
}

/// Parse `git config --null --show-scope --get-regexp '^hook\.bolt-'` in one pass into
/// diagnostic command bindings and a typed [`OnboardingState`].
fn parse_hook_inventory(raw: &str, native_exe: Option<&str>) -> HookInventory {
    let mut commands: BTreeMap<&'static str, Vec<(String, String)>> = BTreeMap::new();
    if !raw.ends_with('\0') {
        return HookInventory { commands, onboarding: OnboardingState::Review };
    }
    let mut fields = raw.split_terminator('\0');
    let mut single_scope: Option<&'static str> = None;
    let mut scope_ok = true;
    let mut framing_ok = true;
    let mut dup_key = false;
    let mut config: BTreeMap<&str, &str> = BTreeMap::new();
    while let Some(scope) = fields.next() {
        let Some(pair) = fields.next() else {
            framing_ok = false;
            break;
        };
        let Some((key, value)) = pair.split_once('\n') else {
            framing_ok = false;
            continue;
        };
        if let Some(&event) = HOOK_EVENTS.iter().find(|&&e| key == format!("hook.bolt-{e}.command")) {
            commands.entry(event).or_default().push((scope.to_owned(), value.to_owned()));
        }
        let canonical_scope = match scope {
            "global" => Some("global"),
            "local" => Some("local"),
            _ => None,
        };
        match (canonical_scope, single_scope) {
            (Some(s), None) => single_scope = Some(s),
            (Some(s), Some(prev)) if prev == s => {}
            _ => scope_ok = false,
        }
        if config.insert(key, value).is_some() {
            dup_key = true;
        }
    }

    let configured: Vec<&'static str> = HOOK_EVENTS.iter().copied().filter(|e| commands.contains_key(e)).collect();
    let missing: Vec<&'static str> = HOOK_EVENTS.iter().copied().filter(|e| !commands.contains_key(e)).collect();

    let onboarding = if let Some(exe) = native_exe {
        if framing_ok && scope_ok && !dup_key {
            let mut valid_events = Vec::new();
            let mut exact = true;
            for event in HOOK_EVENTS {
                let command = config.remove(format!("hook.bolt-{event}.command").as_str());
                let binding = config.remove(format!("hook.bolt-{event}.event").as_str());
                if command.is_none() && binding.is_none() {
                    continue;
                }
                let is_global = single_scope == Some("global");
                let expected_multi = hook_command(exe, event, is_global);
                let expected_ro = (event == "reference-transaction").then(|| hook_command_for(exe, event, is_global, &[event]));
                let cmd_matches = command == Some(expected_multi.as_str()) || expected_ro.as_deref().is_some_and(|ro| command == Some(ro));
                if binding != Some(event) || !cmd_matches {
                    exact = false;
                    break;
                }
                valid_events.push(event);
            }
            if exact && config.is_empty() {
                match (HookMode::classify(&valid_events), single_scope) {
                    (Some(HookMode::ReadOnly), Some(scope)) => OnboardingState::Verify { scope },
                    (Some(HookMode::StampCommits), Some(scope)) => OnboardingState::Stamp { scope },
                    _ if HookMode::classify(&configured).is_none() => OnboardingState::Partial { missing },
                    _ => OnboardingState::Review,
                }
            } else if HookMode::classify(&configured).is_none() {
                OnboardingState::Partial { missing }
            } else {
                OnboardingState::Review
            }
        } else if HookMode::classify(&configured).is_none() {
            OnboardingState::Partial { missing }
        } else {
            OnboardingState::Review
        }
    } else {
        OnboardingState::UnsupportedGit
    };

    HookInventory { commands, onboarding }
}

/// Machine-readable onboarding status. No hook commands, paths, OIDs or URLs.
/// A carrying HEAD describes header presence only, never an integrity verdict.
pub fn status_report_json() -> Result<String, String> {
    let git = resolve_real_git()?;
    let native = supports_native_config_hooks(&git);
    let inv = HookInventory::read(&git, native)?;
    let mode = inv.onboarding.json_mode();
    let scope = inv.onboarding.scope().map_or_else(|| "null".to_owned(), json_escape);
    let repository = if let Ok(mut repo) = GitRepo::open(None) {
        let head = match inspect_head_state(&mut repo) {
            HeadState::Unborn => "unborn",
            HeadState::Unavailable => "unavailable",
            HeadState::Invalid(_) => "invalid",
            HeadState::Commit { carrying: true, .. } => "carrying",
            HeadState::Commit { carrying: false, .. } => "plain",
        };
        let notebook = bolt_notebook_enabled(&repo)?;
        let hooks_ignored = super::matched_ignore_path_for_repo(&repo)?.is_some();
        let shallow = repo.has_shallow_grafts();
        let format = json_escape(repo.object_format.as_str());
        format!(r#"{{"head":"{head}","object_format":{format},"shallow":{shallow},"notebook":{notebook},"hooks_ignored":{hooks_ignored}}}"#)
    } else {
        "null".into()
    };
    let version = json_escape(env!("CARGO_PKG_VERSION"));
    Ok(format!(
        r#"{{"schema_version":1,"command":"status","version":{version},"native_hooks":{native},"hook_mode":"{mode}","scope":{scope},"repository":{repository}}}"#
    ))
}

/// Concise 5-line status summary for `git bolt status`.
pub fn status_report() -> Result<String, String> {
    let real_git = resolve_real_git()?;
    let native = supports_native_config_hooks(&real_git);
    let inv = HookInventory::read(&real_git, native)?;
    let configured: Vec<&str> = HOOK_EVENTS.iter().copied().filter(|e| inv.commands.contains_key(e)).collect();
    let mut opened_repo = GitRepo::open(None).ok();
    let disabled_reason = notebook_disabled_reason(&real_git)?;
    let nb_hook_active = hook_notebook_recording_enabled(&real_git)?;
    let hooks_line = match &inv.onboarding {
        OnboardingState::Off => "none (zero-hook mode; run `git bolt enable` for automatic fetch verification)".to_owned(),
        OnboardingState::Verify { .. } => {
            if nb_hook_active {
                "read-only (reference-transaction + local notebook; commits untouched)".to_owned()
            } else {
                "read-only (reference-transaction; local notebook disabled; commits untouched)".to_owned()
            }
        }
        OnboardingState::Stamp { .. } => "stamp-commits (all 4 hooks active)".to_owned(),
        OnboardingState::Partial { .. } => format!("partial ({}; run `git bolt doctor`)", configured.join(", ")),
        OnboardingState::UnsupportedGit => "review (Git does not support 2.54+ native config hooks; run `git bolt doctor`)".to_owned(),
        OnboardingState::Review => "review (incomplete bindings, mixed scope, or edited hook commands; run `git bolt doctor`)".to_owned(),
    };

    let nb_line = if let Some(reason) = disabled_reason {
        format!("disabled ({reason})")
    } else {
        let nb_path = Notebook::default_path()?;
        match Notebook::count_entries_header_fast(&nb_path) {
            Ok(n) => match crate::notebook::wal_stats_at(&nb_path) {
                Ok((wal_n, wal_max)) if wal_n > 0 => format!("{} ({n} entries, WAL {wal_n}/{wal_max})", nb_path.display()),
                _ => format!("{} ({n} entries)", nb_path.display()),
            },
            Err(e) => format!("{} (invalid: {})", nb_path.display(), sanitize_for_tty(&e.to_string())),
        }
    };

    let root = opened_repo.as_ref().and_then(|r| r.work_tree()).unwrap_or_else(|| Path::new(".").to_path_buf());
    let policy_line = format_optional_file(
        &root.join(crate::pins::DEFAULT_POLICY_REL),
        |p| crate::pins::parse_policy_file(p, "repo"),
        |p| {
            format!(
                "{} signed-tag, {} pin; unlisted={}",
                p.signed_tags.len(),
                p.required_pins.len(),
                match p.unlisted {
                    crate::pins::UnlistedPolicy::Error => "error",
                    crate::pins::UnlistedPolicy::Ignore => "ignore",
                }
            )
        },
    );
    let lock_line = format_optional_file(&root.join(crate::pins::DEFAULT_LOCKFILE_REL), crate::pins::parse_lockfile, |m| format!("{} entries", m.len()));

    let repo_line = if let Some(ref mut repo) = opened_repo {
        let fmt = repo.object_format.as_str();
        let head_desc = match inspect_head_state(repo) {
            HeadState::Unborn => "unborn HEAD".to_owned(),
            HeadState::Unavailable => "HEAD unavailable".to_owned(),
            HeadState::Commit { oid, carrying } => {
                format!("HEAD {} ({})", &oid.to_hex()[..7], if carrying { "carrying" } else { "plain" })
            }
            HeadState::Invalid(e) => format!("HEAD invalid ({})", sanitize_for_tty(&e)),
        };
        let ignored_suffix = match super::matched_ignore_path_for_repo(repo) {
            Ok(Some(prefix)) => format!(" [hooks ignored via bolt.ignorePaths: {}]", sanitize_for_tty(&prefix)),
            _ => String::new(),
        };
        format!("{fmt}, {head_desc}{ignored_suffix}")
    } else {
        "not inside a Git repository".to_owned()
    };

    Ok(format!("hooks:    {hooks_line}\nnotebook: {nb_line}\npolicy:   {policy_line}\npins:     {lock_line}\nrepo:     {repo_line}"))
}

#[cfg(test)]
mod onboarding_tests {
    use super::*;

    #[test]
    fn classify_hook_records_requires_complete_pairs_in_one_scope() {
        let exe = "/opt/Example Tools/git-bolt";
        let event = "reference-transaction";
        let binding = format!("local\0hook.bolt-{event}.event\n{event}\0");
        let command = format!("local\0hook.bolt-{event}.command\n{}\0", hook_command(exe, event, false));
        let valid = format!("{binding}{command}");
        let classify = |raw: &str, exe_opt: Option<&str>| {
            let inv = parse_hook_inventory(raw, exe_opt);
            (inv.onboarding.json_mode(), inv.onboarding.scope(), inv.onboarding)
        };
        assert_eq!(classify(&valid, Some(exe)), ("verify", Some("local"), OnboardingState::Verify { scope: "local" }));
        assert_eq!(classify(valid.trim_end_matches('\0'), Some(exe)).0, "review");
        assert_eq!(classify(&binding, Some(exe)).0, "review");
        assert_eq!(classify(&command, Some(exe)).0, "review");
        assert_eq!(classify(&format!("{valid}{binding}"), Some(exe)).0, "review");
        let mixed = format!("{}{command}", binding.replacen("local", "global", 1));
        assert_eq!(classify(&mixed, Some(exe)).0, "review");
        assert_eq!(classify(&valid, Some("/another/git-bolt")).0, "review");
        assert_eq!(classify(&valid, None), ("review", None, OnboardingState::UnsupportedGit));

        // Valueless key (no `\n` separator) must NOT drop subsequent hook command entries.
        let with_valueless = format!("local\0hook.bolt-extra.flag\0{valid}");
        let inv = parse_hook_inventory(&with_valueless, Some(exe));
        assert_eq!(inv.onboarding, OnboardingState::Review);
        assert!(inv.commands.contains_key("reference-transaction"), "subsequent hook commands must still be audited");
    }
}

#[cfg(test)]
mod audit_harden_tests {
    use super::*;

    #[test]
    fn extract_hook_exe_path_parses_quoted_and_legacy_commands() {
        let cmd = hook_command("/opt/my 'dir'/git-bolt", "post-commit", true);
        assert_eq!(extract_hook_exe_path(&cmd).as_deref(), Some("/opt/my 'dir'/git-bolt"));
        assert_eq!(extract_hook_exe_path("'/usr/local/bin/git-bolt' __hook-post-commit").as_deref(), Some("/usr/local/bin/git-bolt"));
        assert_eq!(extract_hook_exe_path("exec /usr/local/bin/git-bolt __hook-post-commit").as_deref(), Some("/usr/local/bin/git-bolt"));
    }
}
