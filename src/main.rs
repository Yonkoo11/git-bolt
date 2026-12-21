use git_bolt::anchor::{
    AnchorTagOptions, TagFilter, VerifyTagMode, VerifyTagOpts, create_anchor_tag, create_lightweight_digest_tag_with_strict, format_digest_bound_tag,
    verify_all_anchor_tags_in_session, verify_anchor_tag,
};
use git_bolt::canonical::{B31Digest, ContextKeys, H3Digest};
use git_bolt::chain::{CommitmentStatus, LinkStatus, VerifySession, compute_commit_tree_b31_oid, peel_to_commit_oid, verify_commit_v3_frozen};
use git_bolt::error::BoltError;
use git_bolt::evidence::{self, EvidenceSink};
use git_bolt::git::{GitOid, GitRepo, resolve_real_git, scrubbed_git_cmd};
use git_bolt::hooks::{
    MissingPolicy, add_ignore_path, coverage_report, disable_bolt, doctor_repair, doctor_report, doctor_report_json, enable_bolt, enable_bolt_read_only,
    format_inspection_human, format_inspection_json, format_links_human, fsck_repo, inspect_revision_links, json_escape as index_json_str, remove_ignore_path,
    run_post_commit_hook, run_post_merge_hook, run_post_rewrite_hook, run_reference_transaction_hook, set_missing_policy, status_report, status_report_json,
};
use git_bolt::index::{FetchOptions, INDEX_REF, IndexQuery, LookupOptions, UpdateOptions, fetch_index, lookup_index, update_index};
use git_bolt::notebook::{Notebook, RepairMode, parse_fetch_head_oids, scan_repo_to_path, scan_repo_to_path_in_session};
use git_bolt::pins::{
    DEFAULT_LOCKFILE_REL, DEFAULT_POLICY_REL, LockEntry, PinOptions, PinVerifyReport, PolicyLayer, UnlistedPolicy, collect_workflow_files,
    default_user_policy_path, lock_pins, parse_lockfile, parse_policy_file, verify_pins,
};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
git-bolt — zero-mutation BLAKE3 integrity for Git

Commands:
  git bolt enable [options]             install read-only fetch verification + local notebook
  git bolt disable [--global|--local]   remove git-bolt hooks (default: --global)
  git bolt verify [pins|tag|history]    verify notebook, tags, workflow pins, or commit history
  git bolt tag <name> [<rev>] [opts]    create a signed BLAKE3 anchor tag (`Bolt-Tree` + `Bolt-Commit`)
  git bolt lock [options]               update `.bolt/pins.lock` for workflow SHA pins (Dependabot-safe)
  git bolt scan [options]               read-only scan & verify against your local BLAKE3 notebook
  git bolt fetch [options] [-- ...]     zero-hook `git fetch` + immediate notebook & tag verification
  git bolt id [<rev>] [--tree]          print the 52-char Crockford Base32 BLAKE3 commit (or tree) ID
  git bolt check [<rev>] [--strict]     inspect named tree and parent observations
  git bolt status [--json]              show active hooks, notebook, policy, and lockfile summary
  git bolt doctor [--json | --repair [--set-aside-conflicts]]
                                        diagnose Git version, hooks, policy, and repo compatibility
  git bolt notebook compact [options]   fold WAL & legacy .tsv shards into .nb and sweep orphan temp files
  git bolt migrate [options] [<repo>…]  verify & migrate pre-b31 Notebook data into notebook/b31/
  git bolt evidence [list|find <repo>…] list saved evidence or search repositories for a watched ID
  git bolt index <update|lookup|fetch>  unobtrusive BLAKE3 -> Git commit lookup index (`refs/bolt/index`)

Exit codes: 0 = verified, 1 = missing pin / policy / usage error, 2 = a record or a stated digest disagrees with the bytes,
            3 = one of git-bolt's own files is damaged or cannot be read,
";

const USAGE_TAIL: &str = "Run `git bolt help <command>` (or `git bolt <command> --help`) for options.\n";

fn print_usage() {
    print!("{USAGE}{}{USAGE_TAIL}", evidence::EXIT_4_USAGE_LINE);
}

type CliResult = Result<(), BoltError>;

fn subcommand_help(cmd: &str) -> Option<&'static str> {
    Some(match cmd {
        "enable" => {
            "usage: git bolt enable [--global | --local] [--missing ignore|warn|error] [--stamp-commits]\n\nInstall Git 2.54+ read-only `reference-transaction` verification + sharded local notebook (commits are never rewritten). Pass `--stamp-commits` for optional per-commit `bolt-*` headers.\n\nTip: exclude ephemeral scratch directories (e.g. `/tmp`, `/dev/shm`) globally with:\n  git bolt policy --ignore-path /tmp\n"
        }
        "disable" => "usage: git bolt disable [--global | --local]\n\nRemove `hook.bolt-*` and `bolt.notebook` config entries (default: --global).\n",
        "verify" => {
            "usage:\n  git bolt verify [--personal] [--full-history] [--notebook <path>] [--read-only] [--no-shallow] [--skip-pins] [--verify-sig]\n  git bolt verify pins [<path>...] [--policy <path>] [--lockfile <path>] [--personal] [--full-history] [--unlisted error|ignore] [--github-base <url>] [--map <slug>=<url>] [--allow-custom-remotes]\n  git bolt verify tag <name> [--allow-unsigned] [--tree-only|--strict] [--no-shallow]\n  git bolt verify history [<rev>] [--expect <b3:52|blake3:64>] [--strict|--strict-b31] [--no-shallow] [--verify-submodules] [--json]\n  git bolt verify history --all-refs [--no-shallow]\n"
        }
        "tag" => {
            "usage:\n  git bolt tag <name> [<rev>] [-m <msg>] [--unsigned] [--digest-name]\n  git bolt tag <prefix> [<rev>] --lightweight [--digest-name] [--strict]\n  git bolt tag <prefix> [<rev>] --format [--strict]\n  git bolt tag --verify <tag> [--allow-unsigned] [--strict]\n  git bolt tag --verify-all [--only-digest-bound] [--allow-unsigned] [--strict]\n\nCreate a signed (`-s`, default) or annotated (`--unsigned`) BLAKE3 anchor tag embedding both `Bolt-Tree: b3:<52-crockford>` and `Bolt-Commit: b3:<52-crockford>` (pass `--digest-name` to append `+b3-<52-crockford>`), or a lightweight digest-bound tag (`--lightweight`, which always appends `+b3-<52-crockford>`). Char #52 encodes the 4-bit format version (`1`/`h` = canonical b31; `0`/`g` = read-only frozen Dec 20 v3). `--verify` and `--verify-all` check cryptographic signatures by default unless `--allow-unsigned` is passed. Frozen Dec 20 `+b3-<52>` (v0) and legacy `+blake3-<64-hex>` tags remain verifiable read-only in 6.x.\n"
        }
        "lock" => {
            "usage: git bolt lock [<path>...] [--policy <path>] [--lockfile <path>] [--check] [--full-history] [--github-base <url>] [--map <slug>=<url>] [--allow-custom-remotes]\n\nCompute and atomically update `.bolt/pins.lock` for workflow SHA pins without modifying workflow YAML files.\n"
        }
        "scan" => {
            "usage: git bolt scan [--notebook <path>] [--no-shallow] [--read-only]\n\nRead-only scan of reachable commits, trees, and blobs against your local BLAKE3 notebook.\n"
        }
        "fetch" => {
            "usage: git bolt fetch [--notebook <path>] [--read-only] [--verify-sig] [--] [<git-fetch-args>...]\n\nRun stock `git fetch` (works on any Git version) and immediately verify fetched refs against your notebook and anchored tags.\n"
        }
        "id" => {
            "usage: git bolt id [<rev>] [--commit | --tree] [--profile b31|v3|h1]\n\nPrint the canonical 52-char lowercase Crockford Base32 b31 commit ID (default) or tree ID (--tree). Pass `--profile v3` for frozen 5.0/5.1 `b3:` or `--profile h1` for legacy 64-hex `blake3:` read-only.\n"
        }
        "status" => "usage: git bolt status [--json]\n\nPrint a concise summary of active hooks, local notebook, policy, lockfile, and current repository.\n",
        "doctor" => {
            "usage: git bolt doctor [--json | --repair [--set-aside-conflicts]]\n\nRead-only check of Git 2.54+ availability, hook setup, policy, and repository compatibility.\n\n--repair               Repair each Notebook file that does not load (including `wal.nb`): copy it\n                       unchanged to `<file>.damaged-N` beside it, then rewrite it with every record\n                       that still parses, and sweep orphaned `.bolt.tmp.*` files. A file that cannot\n                       be read, or that holds a Git ID under two records, is reported and left as it is.\n--set-aside-conflicts  Requires --repair. For each Notebook file holding a Git ID under two records, copy\n                       the file unchanged into evidence/ and record watch notes for every conflicting Git ID,\n                       then rewrite the active file with all non-conflicting records so work can resume.\n                       Unreadable files are still refused unchanged.\n"
        }
        "notebook" | "notebook compact" => {
            "usage: git bolt notebook compact [--notebook <path>] [--json]\n\nFold pending `wal.nb` observations into pure-binary GBNB v3 `<00..ff>.nb` shards (preserving un-upgraded\nlegacy commit rows for on-sight promotion), remove `wal.nb` only after all updated `.nb` shards are durable\non disk, and sweep orphaned `.bolt.tmp.*` files.\n"
        }
        "migrate" => {
            "usage: git bolt migrate [--from <legacy-dir>] [--notebook <b31-dir>] [--no-repo] [<repo>...]\n\nRead a pre-b31 (5.x) local Notebook strictly read-only, verify its blob/tree digests against your active\n`notebook/b31/` directory (never modifying or deleting the old Notebook), scan any listed repositories\n(or the current repository unless `--no-repo`) into `notebook/b31/`, and report any `.bolt/pins.lock`\n(v2/v3), `refs/bolt/index` (v2), or pre-b31 tags to upgrade before moving to git-bolt 7.0.0+.\n"
        }
        "evidence" => evidence::EVIDENCE_HELP,
        "index" | "index update" | "index lookup" | "index fetch" => {
            "usage:\n  git bolt index update [--rebuild] [--json]\n  git bolt index lookup <8..=52-crockford> [--hint-only] [--allow-shallow] [--strict] [--json]\n  git bolt index fetch <remote-or-url> <52-crockford> [--into <ref>] [--strict] [--json]\n\nBuild, query, and fetch via an unobtrusive, deterministic 256-way sharded b31 BLAKE3 -> Git commit lookup index (`refs/bolt/index`, GBIX v3).\nThe index is strictly an untrusted lookup hint; `lookup` and `fetch` verify candidates against the requested 256-bit BLAKE3 digest.\n"
        }
        "check" => "usage: git bolt check [<rev>] [--expect <b3:52|blake3:64>] [--no-shallow] [--strict|--strict-b31] [--verify-submodules] [--json]\n",
        "verify history" => {
            "usage:\n  git bolt verify history [<rev>] [--expect <b3:52|blake3:64>] [--no-shallow] [--strict|--strict-b31] [--verify-submodules] [--json]\n  git bolt verify history --all-refs [--no-shallow]\n"
        }
        "verify pins" => {
            "usage:\n  git bolt verify pins [<path>...] [--policy <path>] [--lockfile <path>] [--personal] [--full-history] [--unlisted error|ignore] [--github-base <url>] [--map <slug>=<url>] [--allow-custom-remotes]\n"
        }
        "verify tag" => "usage:\n  git bolt verify tag <name> [--allow-unsigned] [--tree-only|--strict] [--no-shallow]\n",
        "fsck" => "usage: git bolt fsck [--no-shallow]\n",
        "policy" => {
            "usage:\n  git bolt policy --missing ignore|warn|error [--global | --local]\n  git bolt policy --ignore-path <dir> [--global]\n  git bolt policy --unignore-path <dir> [--global]\n\nConfigure `bolt.missing` (default: --local) or global `bolt.ignorePaths` hook exclusions (strictly --global for security; non-global ignore entries are ignored).\n"
        }
        "coverage" => "usage: git bolt coverage [-v | --verbose]\n",
        "version" => "usage: git bolt version\n",
        _ => return None,
    })
}

fn write_stderr_best_effort(msg: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr().lock(), "{msg}");
}

fn main() -> ExitCode {
    let mut args: Vec<String> = Vec::new();
    for raw in env::args_os().skip(1) {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                write_stderr_best_effort("git-bolt: error: non-UTF-8 command-line argument");
                return ExitCode::from(1);
            }
        }
    }
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if args[0] == "help" {
        if args.len() == 1 {
            print_usage();
            return ExitCode::SUCCESS;
        }
        let target = args[1..].join(" ");
        if let Some(help) = subcommand_help(&target) {
            print!("{help}");
            return ExitCode::SUCCESS;
        }
        write_stderr_best_effort(&format!("git-bolt: error: unknown subcommand {target:?}\n\n{USAGE}{}{USAGE_TAIL}", evidence::EXIT_4_USAGE_LINE));
        return ExitCode::from(1);
    }

    let res: CliResult = match args[0].as_str() {
        "__hook-post-commit" => run_post_commit_hook(),
        "__hook-post-merge" => run_post_merge_hook(),
        "__hook-post-rewrite" => run_post_rewrite_hook(),
        "__hook-reference-transaction" => run_reference_transaction_hook(args.get(1).map_or("", String::as_str)),
        "enable" => cmd_enable_disable(&args[1..], true),
        "disable" => cmd_enable_disable(&args[1..], false),
        "verify" => cmd_verify(&args[1..]),
        "tag" => cmd_tag(&args[1..]),
        "lock" => cmd_lock(&args[1..]),
        "scan" => cmd_scan(&args[1..]),
        "fetch" => cmd_fetch(&args[1..]),
        "id" => cmd_id(&args[1..]),
        "status" => cmd_status(&args[1..]),
        "doctor" => cmd_doctor(&args[1..]),
        "notebook" => cmd_notebook(&args[1..]),
        "migrate" => cmd_migrate(&args[1..]),
        "evidence" => cmd_evidence(&args[1..]),
        "index" => cmd_index(&args[1..]),
        "check" => cmd_verify_history(&args[1..], "check"),
        "fsck" => cmd_fsck(&args[1..]),
        "policy" => cmd_policy(&args[1..]),
        "coverage" => cmd_coverage(&args[1..]),
        "-V" | "--version" | "version" => no_args(&args[1..], "version", || {
            println!("git-bolt {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }),
        other => Err(BoltError::policy(format!("unknown subcommand {other:?}\n\n{USAGE}{}{USAGE_TAIL}", evidence::EXIT_4_USAGE_LINE))),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let code = err.exit_code();
            write_stderr_best_effort(&format!("git-bolt: error: {}", err.report()));
            ExitCode::from(code)
        }
    }
}

#[derive(Default)]
struct ScopeFlags {
    global: bool,
    local: bool,
}

impl ScopeFlags {
    fn take(&mut self, arg: &str) -> bool {
        match arg {
            "--global" => {
                self.global = true;
                true
            }
            "--local" => {
                self.local = true;
                true
            }
            _ => false,
        }
    }

    fn resolve(self, default_global: bool) -> Result<bool, String> {
        if self.global && self.local {
            return Err("cannot pass both --global and --local".into());
        }
        Ok(if default_global { !self.local } else { self.global })
    }
}

fn print_help(cmd: &str) -> CliResult {
    print!("{}", subcommand_help(cmd).expect("known subcommand help key"));
    Ok(())
}

fn set_exclusive<T: Copy + Eq>(slot: &mut Option<T>, val: T, err: &str) -> CliResult {
    if slot.is_some_and(|prev| prev != val) {
        return Err(BoltError::policy(err));
    }
    *slot = Some(val);
    Ok(())
}

fn verify_tags_then_scan(
    repo: &mut GitRepo,
    notebook_path: &Path,
    verify_sig: bool,
    allow_shallow: bool,
    read_only: bool,
) -> Result<(git_bolt::notebook::ScanReport, usize), BoltError> {
    // Always verify anchor tags BEFORE recording new observations in the notebook so objects
    // rejected by a signed anchor tag never poison the local notebook, sharing one VerifySession
    // so multi-tag repos run in O(tags + commits) instead of O(tags * commits).
    let mut session = VerifySession::new(allow_shallow);
    let sink = EvidenceSink::from_notebook(notebook_path, read_only);
    let opts = VerifyTagOpts { verify_sig, mode: VerifyTagMode::Commit { require_carrying: false }, allow_shallow };
    let tags = verify_all_anchor_tags_in_session(repo, TagFilter::Anchored, opts, &mut session, Some(&sink))?;
    let scan = scan_repo_to_path_in_session(repo, notebook_path, allow_shallow, read_only, session)?;
    Ok((scan, tags))
}

fn format_scan_tag_summary(scan: &git_bolt::notebook::ScanReport, tags: usize) -> String {
    format!(
        "{} commit(s), {} tree(s), {} blob(s) [+{} new, {} matched]; {tags} anchored tag(s)",
        scan.commits_checked, scan.trees_checked, scan.blobs_checked, scan.added, scan.matched
    )
}

/// Consume the value following a `--<flag>` option, refusing option-looking values
/// starting with `-` so missing values fail closed instead of silently consuming flags
/// like `--read-only`, `--check`, or `--verify-sig`.
fn next_value_arg<'a>(it: &mut std::slice::Iter<'a, String>, flag: &str, what: &str) -> Result<&'a str, String> {
    let val = it.next().ok_or_else(|| format!("{flag} requires {what}"))?;
    if val.starts_with('-') {
        return Err(format!("{flag} requires {what}, got option `{val}` (pass `./{val}` for a literal path)"));
    }
    Ok(val.as_str())
}

fn next_path_arg<'a>(it: &mut std::slice::Iter<'a, String>, flag: &str) -> Result<PathBuf, BoltError> {
    next_value_arg(it, flag, "a path").map(PathBuf::from).map_err(BoltError::policy)
}

fn resolve_notebook_path(explicit: Option<PathBuf>) -> Result<PathBuf, BoltError> {
    explicit.map_or_else(|| Notebook::default_path().map_err(BoltError::policy), Ok)
}

fn capture_with_default_sink(err: BoltError, f: impl FnOnce(&EvidenceSink, BoltError) -> BoltError) -> BoltError {
    match EvidenceSink::default_for_cli(false) {
        Some(sink) => f(&sink, err),
        None => err,
    }
}

fn parse_remote_map_arg(raw: &str) -> Result<(String, String), String> {
    let Some((k, v)) = raw.split_once('=') else {
        return Err(format!("--map requires `<slug>=<url>`, got {raw:?}"));
    };
    if k.is_empty() || v.is_empty() {
        return Err(format!("--map requires non-empty `<slug>=<url>`, got {raw:?}"));
    }
    Ok((k.to_owned(), v.to_owned()))
}

fn no_args(args: &[String], cmd: &str, run: impl FnOnce() -> CliResult) -> CliResult {
    match args {
        [] => run(),
        [a] if matches!(a.as_str(), "-h" | "--help") => print_help(cmd),
        [other, ..] => Err(BoltError::policy(format!("unknown option for {cmd}: {other}"))),
    }
}

fn check_commitment_status(status: &CommitmentStatus) -> CliResult {
    match status {
        CommitmentStatus::DigestMismatch { message } => Err(BoltError::stated_digest(message.clone())),
        other => match other.failure_message() {
            Some(msg) => Err(BoltError::policy(msg.to_owned())),
            None => Ok(()),
        },
    }
}

#[derive(Default)]
struct PinCliArgs {
    policy: Option<PathBuf>,
    lockfile: Option<PathBuf>,
    personal: bool,
    opts: PinOptions,
}

impl PinCliArgs {
    fn take(&mut self, arg: &str, it: &mut std::slice::Iter<'_, String>, allow_personal: bool) -> Result<bool, String> {
        match arg {
            "--policy" => self.policy = Some(PathBuf::from(next_value_arg(it, "--policy", "a path")?)),
            "--lockfile" => self.lockfile = Some(PathBuf::from(next_value_arg(it, "--lockfile", "a path")?)),
            "--personal" if allow_personal => self.personal = true,
            "--full-history" => self.opts.full_history = true,
            "--allow-custom-remotes" => self.opts.allow_custom_remotes = true,
            "--github-base" => self.opts.github_base = next_value_arg(it, "--github-base", "a URL")?.to_owned(),
            "--map" => {
                let (k, v) = parse_remote_map_arg(next_value_arg(it, "--map", "`<slug>=<url>`")?)?;
                self.opts.remote_map.insert(k, v);
            }
            "--unlisted" => {
                let raw = next_value_arg(it, "--unlisted", "`error` or `ignore`")?;
                self.opts.unlisted_override = Some(UnlistedPolicy::parse(raw)?);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn load_policy(&self, root: &Path) -> Result<Vec<PolicyLayer>, String> {
        let mut layers = Vec::new();
        if let Some(p) = self.policy.as_deref() {
            layers.push(parse_policy_file(p, "policy")?);
        }
        let mut push_if_present = |p: &Path, label: &str| -> Result<(), String> {
            if default_path_present(p)? {
                layers.push(parse_policy_file(p, label)?);
            }
            Ok(())
        };
        if self.policy.is_none() {
            push_if_present(&root.join(DEFAULT_POLICY_REL), "repo")?;
        }
        if self.personal {
            if let Ok(repo) = GitRepo::open(None) {
                push_if_present(&repo.git_dir.join("bolt").join("policy"), "local-personal")?;
            }
            if let Some(user_pol) = default_user_policy_path() {
                push_if_present(&user_pol, "user-personal")?;
            }
        }
        Ok(layers)
    }

    /// Return `Ok(None)` when no lockfile exists (and none was explicitly passed), or
    /// `Ok(Some(entries))` when a lockfile was present (even if empty).
    fn load_lockfile(&self, root: &Path) -> Result<Option<BTreeMap<(String, GitOid), LockEntry>>, String> {
        match &self.lockfile {
            Some(p) => parse_lockfile(p).map(Some),
            None => {
                let def = root.join(DEFAULT_LOCKFILE_REL);
                if default_path_present(&def)? { parse_lockfile(&def).map(Some) } else { Ok(None) }
            }
        }
    }

    fn verify_and_print(
        &self,
        wf: &[PathBuf],
        layers: &[PolicyLayer],
        locks: &BTreeMap<(String, GitOid), LockEntry>,
        sink: Option<&EvidenceSink>,
    ) -> Result<PinVerifyReport, BoltError> {
        let report = verify_pins(wf, layers, locks, &self.opts, sink)?;
        for line in &report.verified_lines {
            println!("{line}");
        }
        Ok(report)
    }
}

/// Resolve the repository worktree root (when inside a non-bare Git repo), else `.`.
fn repo_worktree_root() -> PathBuf {
    GitRepo::open(None).ok().and_then(|r| r.work_tree()).unwrap_or_else(|| PathBuf::from("."))
}

/// Distinguish genuinely absent (`NotFound` -> `Ok(false)`) from symlinks, directories,
/// permission errors, or regular files (`Ok(true)` so strict parsers fail closed on bad types).
fn default_path_present(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("stat {}: {e}", path.display())),
    }
}

fn repo_rel_path(root: &Path, rel: &Path) -> PathBuf {
    let at_root = fs::canonicalize(".").ok().zip(fs::canonicalize(root).ok()).is_some_and(|(a, b)| a == b);
    if at_root { rel.to_path_buf() } else { root.join(rel) }
}

fn discover_workflows(root: &Path, explicit_paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut paths = explicit_paths.to_vec();
    if paths.is_empty() {
        let def_wf = repo_rel_path(root, &Path::new(".github").join("workflows"));
        if default_path_present(&def_wf)? {
            paths.push(def_wf);
        }
    }
    collect_workflow_files(&paths)
}

fn cmd_enable_disable(args: &[String], enable: bool) -> CliResult {
    let cmd = if enable { "enable" } else { "disable" };
    let mut scope = ScopeFlags::default();
    let mut stamp_commits = false;
    let mut missing: Option<MissingPolicy> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if matches!(a.as_str(), "-h" | "--help") {
            return print_help(cmd);
        }
        if enable && a == "--stamp-commits" {
            stamp_commits = true;
            continue;
        }
        if enable && a == "--missing" {
            let raw = it.next().ok_or_else(|| BoltError::policy("--missing requires ignore, warn, or error"))?;
            missing = Some(MissingPolicy::parse(raw).map_err(BoltError::policy)?);
            continue;
        }
        if !scope.take(a) {
            return Err(BoltError::policy(format!("unknown option: {a}")));
        }
    }
    let global = scope.resolve(true).map_err(BoltError::policy)?;
    let label = if global { "global" } else { "local" };
    if enable {
        if stamp_commits {
            enable_bolt(global).map_err(BoltError::policy)?;
            println!("Enabled git-bolt ({label} per-commit stamping `hook.bolt-*` + local notebook; `core.hooksPath` untouched).");
        } else {
            enable_bolt_read_only(global).map_err(BoltError::policy)?;
            println!("Enabled git-bolt ({label} read-only verification + local notebook; commits are never rewritten).");
        }
        if let Some(pol) = missing {
            set_missing_policy(global, pol.as_str()).map_err(BoltError::policy)?;
            println!("Set bolt.missing = {} ({label}).", pol.as_str());
        }
    } else {
        disable_bolt(global).map_err(BoltError::policy)?;
        println!("Disabled git-bolt ({label}).");
    }
    Ok(())
}

fn cmd_policy(args: &[String]) -> CliResult {
    let mut missing: Option<&str> = None;
    let mut ignore_ops: Vec<(bool, String)> = Vec::new();
    let mut scope = ScopeFlags::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if matches!(arg.as_str(), "-h" | "--help") {
            return print_help("policy");
        }
        if scope.take(arg) {
            continue;
        }
        match arg.as_str() {
            "--missing" => {
                let raw = next_value_arg(&mut it, "--missing", "ignore, warn, or error").map_err(BoltError::policy)?;
                missing = Some(MissingPolicy::parse(raw).map_err(BoltError::policy)?.as_str());
            }
            "--ignore-path" => {
                let raw = next_value_arg(&mut it, "--ignore-path", "absolute directory path or ~/...").map_err(BoltError::policy)?;
                ignore_ops.push((true, raw.to_owned()));
            }
            "--unignore-path" => {
                let raw = next_value_arg(&mut it, "--unignore-path", "configured directory path").map_err(BoltError::policy)?;
                ignore_ops.push((false, raw.to_owned()));
            }
            other => return Err(BoltError::policy(format!("unknown option for policy: {other}"))),
        }
    }
    if missing.is_none() && ignore_ops.is_empty() {
        return Err(BoltError::policy("usage: git bolt policy --missing ignore|warn|error [--global | --local] | --ignore-path <dir> | --unignore-path <dir>"));
    }
    let has_ignore_ops = !ignore_ops.is_empty();
    if has_ignore_ops && scope.local {
        return Err(BoltError::policy("bolt.ignorePaths is global-only for security (omit --local or pass --global)"));
    }
    if let Some(pol) = missing {
        let global = scope.resolve(false).map_err(BoltError::policy)?;
        set_missing_policy(global, pol).map_err(BoltError::policy)?;
        println!("Set bolt.missing = {pol} ({}).", if global { "global" } else { "local" });
    } else if has_ignore_ops {
        let _ = scope.resolve(true).map_err(BoltError::policy)?;
    }
    for (is_add, raw) in &ignore_ops {
        if *is_add {
            let (entry, added) = add_ignore_path(raw).map_err(BoltError::policy)?;
            if added {
                println!("Added global bolt.ignorePaths = {entry}");
            } else {
                println!("Global bolt.ignorePaths already contains {entry}");
            }
        } else if remove_ignore_path(raw).map_err(BoltError::policy)? {
            println!("Removed global bolt.ignorePaths = {}", raw.trim());
        } else {
            println!("Global bolt.ignorePaths did not contain {}", raw.trim());
        }
    }
    Ok(())
}

fn cmd_coverage(args: &[String]) -> CliResult {
    let mut verbose = false;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => return print_help("coverage"),
            "-v" | "--verbose" => verbose = true,
            other => return Err(BoltError::policy(format!("unknown option for coverage: {other}"))),
        }
    }
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let sink = EvidenceSink::default_for_cli(false);
    println!("{}", coverage_report(&mut repo, verbose, sink.as_ref())?);
    Ok(())
}

fn cmd_id(args: &[String]) -> CliResult {
    let mut rev: Option<&str> = None;
    let mut tree_mode: Option<bool> = None;
    let mut profile = "b31";
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => return print_help("id"),
            "--tree" => set_exclusive(&mut tree_mode, true, "cannot pass both --tree and --commit")?,
            "--commit" => set_exclusive(&mut tree_mode, false, "cannot pass both --tree and --commit")?,
            "--profile" => {
                let p = it.next().ok_or_else(|| BoltError::policy("--profile requires one of: b31, v3, h1"))?;
                if !matches!(p.as_str(), "b31" | "v3" | "h1") {
                    return Err(BoltError::policy(format!("unsupported --profile `{p}` (expected b31, v3, or h1)")));
                }
                profile = p.as_str();
            }
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for id: {other}"))),
            other => {
                if rev.is_some() {
                    return Err(BoltError::policy("usage: git bolt id [<rev>] [--commit | --tree] [--profile b31|v3|h1]"));
                }
                rev = Some(other);
            }
        }
    }
    let target = rev.unwrap_or("HEAD");
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let ctx = ContextKeys::new();
    if profile == "v3" {
        let oid = repo.rev_parse_oid(target).map_err(BoltError::policy)?;
        let commit_oid = peel_to_commit_oid(&mut repo, &oid)?;
        if tree_mode == Some(true) {
            let dig = git_bolt::chain::compute_commit_tree_v3_frozen(&mut repo, &ctx, &commit_oid)
                .map_err(|e| capture_with_default_sink(BoltError::from(e), |s, err| s.capture_stated_oid(&mut repo, commit_oid, err)))?;
            println!("{}", dig.to_crockford());
        } else {
            let res = verify_commit_v3_frozen(&mut repo, &ctx, &commit_oid, true)
                .map_err(|e| capture_with_default_sink(BoltError::from(e), |s, err| s.capture_stated_oid(&mut repo, commit_oid, err)))?;
            println!("{}", res.digest.to_crockford());
        }
        return Ok(());
    }
    if profile == "h1" {
        let oid = repo.rev_parse_oid(target).map_err(BoltError::policy)?;
        let commit_oid = peel_to_commit_oid(&mut repo, &oid)?;
        if tree_mode == Some(true) {
            let dig = git_bolt::chain::compute_commit_tree_digest_oid(&mut repo, &ctx, &commit_oid).map_err(BoltError::from)?;
            println!("{}", git_bolt::hex::to_hex(&dig));
        } else {
            let mut session = VerifySession::new(true);
            let rep = git_bolt::chain::inspect_commit_chain_in_session_oid(&mut repo, &ctx, &commit_oid, None, true, &mut session)?;
            check_commitment_status(&rep.status)?;
            let dig = rep.digest.ok_or_else(|| BoltError::policy("legacy h1 commit ID unavailable: incomplete or shallow history"))?;
            println!("{}", git_bolt::hex::to_hex(&dig));
        }
        return Ok(());
    }
    if tree_mode == Some(true) {
        let oid = repo.rev_parse_oid(target).map_err(BoltError::policy)?;
        let commit_oid = peel_to_commit_oid(&mut repo, &oid)?;
        let dig = compute_commit_tree_b31_oid(&mut repo, &ctx, &commit_oid)
            .map_err(|e| capture_with_default_sink(BoltError::from(e), |s, err| s.capture_stated_oid(&mut repo, commit_oid, err)))?;
        println!("{}", dig.to_crockford());
        return Ok(());
    }
    let (report, links) = inspect_revision_links(&mut repo, target, None, None, false, false)
        .map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_rev(&mut repo, target, err)))?;
    check_commitment_status(&report.status).map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_oid(&mut repo, report.commit_oid, err)))?;
    let links = links.ok_or_else(|| BoltError::policy("missing commit BLAKE3 measurement"))?;
    println!("{}", links.digest.ok_or_else(|| BoltError::policy("BLAKE3 b31 commit ID unavailable: incomplete or ambiguous history"))?.to_crockford());
    Ok(())
}

fn cmd_verify(args: &[String]) -> CliResult {
    if let Some(first) = args.first().map(String::as_str) {
        match first {
            "-h" | "--help" => return print_help("verify"),
            "pins" => return cmd_verify_pins(&args[1..]),
            "tag" => return cmd_verify_tag(&args[1..]),
            "history" => return cmd_verify_history(&args[1..], "verify history"),
            _ => {}
        }
    }
    cmd_verify_all(args)
}

fn cmd_verify_all(args: &[String]) -> CliResult {
    let mut nb_path: Option<PathBuf> = None;
    let mut no_shallow = false;
    let mut read_only = false;
    let mut verify_sig = false;
    let mut skip_pins = false;
    let mut seen_all_only_flag = false;
    let mut pin_args = PinCliArgs::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("verify"),
            "--json" => {
                return Err(BoltError::policy(
                    "`git bolt verify` does not support `--json` directly (use `git bolt verify history --json` or `git bolt check --json`)",
                ));
            }
            "--expect" | "--strict" | "--strict-b31" | "--strict-v3" | "--verify-submodules" | "--all-refs" => {
                if seen_all_only_flag {
                    return Err(BoltError::policy(format!(
                        "cannot combine `verify` option with history option `{arg}` (use `git bolt verify history ...` or `git bolt verify ...`)"
                    )));
                }
                return cmd_verify_history(args, "verify history");
            }
            "--notebook" => {
                seen_all_only_flag = true;
                nb_path = Some(next_path_arg(&mut it, "--notebook")?);
            }
            "--no-shallow" => no_shallow = true,
            "--read-only" => {
                seen_all_only_flag = true;
                read_only = true;
            }
            "--verify-sig" => {
                seen_all_only_flag = true;
                verify_sig = true;
            }
            "--skip-pins" => {
                seen_all_only_flag = true;
                skip_pins = true;
            }
            other if pin_args.take(other, &mut it, true).map_err(BoltError::policy)? => seen_all_only_flag = true,
            other if !other.starts_with('-') => {
                if seen_all_only_flag {
                    return Err(BoltError::policy(format!("cannot combine `verify` options with revision `{other}` (use `git bolt verify history {other}`)")));
                }
                return cmd_verify_history(args, "verify history");
            }
            other => return Err(BoltError::policy(format!("unknown option for verify: {other}"))),
        }
    }

    let path = resolve_notebook_path(nb_path)?;
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let root = repo.work_tree().unwrap_or_else(|| PathBuf::from("."));
    // Validate policy/lockfile/workflow arguments BEFORE running the Notebook scan so bad
    // CLI inputs fail closed before any Notebook writes occur.
    let preloaded_pins = if skip_pins {
        None
    } else {
        let wf_files = discover_workflows(&root, &[]).map_err(BoltError::policy)?;
        let layers = pin_args.load_policy(&root).map_err(BoltError::policy)?;
        let locks = pin_args.load_lockfile(&root).map_err(BoltError::policy)?;
        Some((wf_files, layers, locks))
    };
    let (scan, tags) = verify_tags_then_scan(&mut repo, &path, verify_sig, !no_shallow, read_only)?;

    let mut pins_configured = false;
    let pin_summary = if let Some((wf_files, layers, locks)) = preloaded_pins {
        let configured = !layers.is_empty()
            || locks.is_some()
            || pin_args.opts.unlisted_override.is_some()
            || pin_args.opts.full_history
            || !pin_args.opts.remote_map.is_empty()
            || pin_args.opts.allow_custom_remotes
            || pin_args.opts.github_base != git_bolt::pins::DEFAULT_GITHUB_BASE
            || pin_args.personal;
        if !configured {
            if wf_files.is_empty() { "0 pin files".to_owned() } else { "pins not configured (no .bolt/policy or .bolt/pins.lock)".to_owned() }
        } else {
            pins_configured = true;
            let sink = EvidenceSink::from_notebook(&path, read_only);
            let pr = pin_args.verify_and_print(&wf_files, &layers, &locks.unwrap_or_default(), Some(&sink))?;
            format!("{} pin(s) verified", pr.pins_verified)
        }
    } else {
        "pins skipped".to_owned()
    };

    println!("git-bolt verify: OK ({}; {pin_summary})", format_scan_tag_summary(&scan, tags));
    if tags == 0 && !pins_configured && !skip_pins {
        println!(
            "note: no anchored tags or workflow pins configured — verified locally against your Notebook; add signed digest-bound tags (`git bolt tag`) for cross-clone provenance"
        );
    }
    Ok(())
}

fn cmd_verify_pins(args: &[String]) -> CliResult {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut pin_args = PinCliArgs::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("verify pins"),
            other if pin_args.take(other, &mut it, true).map_err(BoltError::policy)? => {}
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for verify pins: {other}"))),
            other => paths.push(PathBuf::from(other)),
        }
    }
    let sink = EvidenceSink::default_for_cli(false);
    let root = repo_worktree_root();
    let wf_files = discover_workflows(&root, &paths).map_err(BoltError::policy)?;
    let layers = pin_args.load_policy(&root).map_err(BoltError::policy)?;
    let locks = pin_args.load_lockfile(&root).map_err(BoltError::policy)?.unwrap_or_default();
    if wf_files.is_empty() && locks.is_empty() {
        return Err(BoltError::policy("no workflow files or `.bolt/pins.lock` found"));
    }
    let report = pin_args.verify_and_print(&wf_files, &layers, &locks, sink.as_ref())?;
    println!(
        "git-bolt verify pins: {} file(s) scanned, {} pin(s) verified ({} skipped unlisted, {} unique remote commit(s) checked)",
        report.files_scanned, report.pins_verified, report.pins_skipped_unlisted, report.unique_commits_checked
    );
    Ok(())
}

fn cmd_verify_tag(args: &[String]) -> CliResult {
    let mut tag: Option<String> = None;
    let mut allow_unsigned = false;
    let mut tree_only = false;
    let mut strict = false;
    let mut no_shallow = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return print_help("verify tag"),
            "--allow-unsigned" => allow_unsigned = true,
            "--tree-only" => tree_only = true,
            "--strict" => strict = true,
            "--no-shallow" => no_shallow = true,
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for verify tag: {other}"))),
            other => {
                if tag.is_some() {
                    return Err(BoltError::policy("usage: git bolt verify tag <name> [--allow-unsigned] [--tree-only|--strict] [--no-shallow]"));
                }
                tag = Some(other.to_owned());
            }
        }
    }
    if tree_only && strict {
        return Err(BoltError::policy("cannot combine `--tree-only` with `--strict` (strict carrying verification requires full history)"));
    }
    let name = tag.ok_or_else(|| BoltError::policy("usage: git bolt verify tag <name> [--allow-unsigned] [--tree-only|--strict] [--no-shallow]"))?;
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let opts = VerifyTagOpts {
        verify_sig: !allow_unsigned,
        mode: if tree_only { VerifyTagMode::TreeOnly } else { VerifyTagMode::Commit { require_carrying: strict } },
        allow_shallow: !no_shallow,
    };
    let v = verify_anchor_tag(&mut repo, &name, opts).map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_tag(&mut repo, &name, err)))?;
    println!("{}", v.format_ok_line(allow_unsigned));
    Ok(())
}

fn cmd_verify_history(args: &[String], help_key: &str) -> CliResult {
    let mut rev: Option<&str> = None;
    let mut expected_h1: Option<git_bolt::canonical::B3Digest> = None;
    let mut expected_v3: Option<H3Digest> = None;
    let mut expected_b31: Option<B31Digest> = None;
    let mut strict_b31 = false;
    let (mut no_shallow, mut strict, mut verify_submodules, mut all_refs, mut json) = (false, false, false, false, false);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help(help_key),
            "--expect" => {
                let raw = it.next().ok_or_else(|| BoltError::policy("--expect requires b3:<52-crockford> (v1 or read-only v0) or legacy blake3:<64-hex>"))?;
                if let Some(hex_part) = raw.strip_prefix("blake3:") {
                    let dig = git_bolt::hex::decode_lower_hex::<32>(hex_part).map_err(BoltError::policy)?;
                    expected_h1 = git_bolt::hex::agree(expected_h1, Some(dig), |a, b| {
                        format!("conflicting legacy --expect digests: blake3:{} vs blake3:{}", git_bolt::hex::to_hex(a), git_bolt::hex::to_hex(b))
                    })
                    .map_err(BoltError::policy)?;
                } else if raw.len() == 64 && !raw.starts_with("b3:") {
                    let dig = git_bolt::hex::decode_lower_hex::<32>(raw).map_err(BoltError::policy)?;
                    expected_h1 = git_bolt::hex::agree(expected_h1, Some(dig), |a, b| {
                        format!("conflicting legacy --expect digests: blake3:{} vs blake3:{}", git_bolt::hex::to_hex(a), git_bolt::hex::to_hex(b))
                    })
                    .map_err(BoltError::policy)?;
                } else {
                    let payload = raw.strip_prefix("b3:").unwrap_or(raw);
                    match git_bolt::hex::decode_b3_commit_pin(payload).map_err(BoltError::policy)? {
                        git_bolt::hex::CommitDigestPin::B31(dig) => {
                            expected_b31 = git_bolt::hex::agree(expected_b31, Some(dig), |a, b| {
                                format!("conflicting --expect digests: b3:{} vs b3:{}", a.to_crockford(), b.to_crockford())
                            })
                            .map_err(BoltError::policy)?;
                        }
                        git_bolt::hex::CommitDigestPin::H3(dig) => {
                            expected_v3 = git_bolt::hex::agree(expected_v3, Some(dig), |a, b| {
                                format!("conflicting frozen v3 --expect digests: b3:{} vs b3:{}", a.to_crockford(), b.to_crockford())
                            })
                            .map_err(BoltError::policy)?;
                        }
                        git_bolt::hex::CommitDigestPin::LegacyH1(_) => {
                            return Err(BoltError::policy("unexpected legacy hex digest in b3: --expect value"));
                        }
                    }
                }
            }
            "--no-shallow" => no_shallow = true,
            "--strict" => strict = true,
            "--strict-b31" => {
                strict_b31 = true;
                strict = true;
            }
            "--strict-v3" => {
                return Err(BoltError::policy(
                    "--strict-v3 was replaced by --strict-b31 in git-bolt 6.0.0 (frozen b3: commits remain verifiable read-only via --expect b3:<52>)",
                ));
            }
            "--verify-submodules" => verify_submodules = true,
            "--all-refs" => all_refs = true,
            "--json" => json = true,
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for {help_key}: {other}"))),
            other => {
                if rev.is_some() {
                    return Err(BoltError::policy(
                        "usage: git bolt verify history [<rev>] [--expect <b3:52|blake3:64>] [--no-shallow] [--strict|--strict-b31] [--verify-submodules] [--all-refs] [--json]",
                    ));
                }
                rev = Some(other);
            }
        }
    }
    if all_refs {
        if rev.is_some() || expected_h1.is_some() || expected_v3.is_some() || expected_b31.is_some() || strict || verify_submodules || json {
            return Err(BoltError::policy("--all-refs cannot be combined with <rev>, --expect, --strict, --strict-b31, --verify-submodules, or --json"));
        }
        let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
        let sink = EvidenceSink::default_for_cli(false);
        println!("{}", fsck_repo(&mut repo, !no_shallow, sink.as_ref())?);
        return Ok(());
    }
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let target = rev.unwrap_or("HEAD");
    let (mut report, links) = inspect_revision_links(&mut repo, target, expected_h1.as_ref(), expected_b31.as_ref(), no_shallow, verify_submodules)
        .map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_rev(&mut repo, target, err)))?;
    if let Some(exp_v3) = expected_v3
        && !report.status.is_failure()
    {
        let ctx = ContextKeys::new();
        match verify_commit_v3_frozen(&mut repo, &ctx, &report.commit_oid, !no_shallow) {
            Ok(frozen) if frozen.digest != exp_v3 => {
                report.status = CommitmentStatus::DigestMismatch {
                    message: format!(
                        "frozen v3 digest mismatch at {}: expected b3:{}, computed b3:{}",
                        report.commit_oid.to_hex(),
                        exp_v3.to_crockford(),
                        frozen.digest.to_crockford()
                    ),
                };
            }
            Ok(_) => {}
            Err(e) => {
                report.status = if e.kind == git_bolt::chain::ChainErrorKind::Mismatch {
                    CommitmentStatus::DigestMismatch { message: e.message }
                } else {
                    CommitmentStatus::Malformed { message: e.message }
                };
            }
        }
    }
    let status_res =
        check_commitment_status(&report.status).map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_oid(&mut repo, report.commit_oid, err)));
    let json_write_res = if json {
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "{}", format_inspection_json(&report, links.as_ref()))
            .and_then(|()| stdout.flush())
            .map_err(|e| BoltError::policy(format!("write JSON report: {e}")))
    } else {
        Ok(())
    };
    status_res?;
    if strict && links.as_ref().is_some_and(|l| l.status() == LinkStatus::Partial) {
        return Err(BoltError::policy("current b31 record has incomplete coverage (shallow ancestry or ambiguous context)"));
    }
    if strict_b31 && !links.as_ref().is_some_and(|l| l.verified()) {
        return Err(BoltError::policy("target lacks one complete, verified b31 stamp"));
    }
    if strict {
        let _ = report.require_verified().map_err(BoltError::policy)?;
        if verify_submodules {
            for (profile, coverage) in [("blake3", Some(report.submodules)), ("b31", links.as_ref().and_then(|l| l.submodules()))] {
                if let Some(c) = coverage
                    && c.asserted_blake3_gitlinks > 0
                {
                    return Err(BoltError::policy(format!(
                        "{profile}: {} asserted BLAKE3 submodule gitlink(s) could not be independently verified (check out submodules locally)",
                        c.asserted_blake3_gitlinks
                    )));
                }
            }
        }
    }
    json_write_res?;
    if !json {
        println!("{}", format_inspection_human(target, &report, links.as_ref()));
        if let Some(links) = links {
            println!("{}", format_links_human(&links));
        }
    }
    Ok(())
}

fn cmd_fsck(args: &[String]) -> CliResult {
    let mut no_shallow = false;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => return print_help("fsck"),
            "--no-shallow" => no_shallow = true,
            other => return Err(BoltError::policy(format!("unknown option for fsck: {other}"))),
        }
    }
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let sink = EvidenceSink::default_for_cli(false);
    println!("{}", fsck_repo(&mut repo, !no_shallow, sink.as_ref())?);
    Ok(())
}

fn cmd_lock(args: &[String]) -> CliResult {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut check_only = false;
    let mut pin_args = PinCliArgs::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("lock"),
            "--check" => check_only = true,
            other if pin_args.take(other, &mut it, false).map_err(BoltError::policy)? => {}
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for lock: {other}"))),
            other => paths.push(PathBuf::from(other)),
        }
    }
    let root = repo_worktree_root();
    let wf_files = discover_workflows(&root, &paths).map_err(BoltError::policy)?;
    if wf_files.is_empty() {
        return Err(BoltError::policy("no workflow files found (pass path(s) or run inside a repo with `.github/workflows`)"));
    }
    let layers = pin_args.load_policy(&root).map_err(BoltError::policy)?;
    let lf = pin_args.lockfile.unwrap_or_else(|| repo_rel_path(&root, Path::new(DEFAULT_LOCKFILE_REL)));
    let sink = EvidenceSink::default_for_cli(false);
    let (checked, added, pruned) = lock_pins(&wf_files, &layers, &lf, check_only, &pin_args.opts, sink.as_ref())?;
    if check_only {
        if added > 0 || pruned > 0 {
            return Err(BoltError::policy(format!("{} is out of date (+{added} new, -{pruned} stale; run `git bolt lock`)", lf.display())));
        }
        println!("git-bolt lock --check: {} is up to date ({checked} pin(s) checked)", lf.display());
    } else {
        println!("git-bolt lock: updated {} ({checked} pin(s) checked, +{added} added/updated, -{pruned} pruned)", lf.display());
    }
    Ok(())
}

fn cmd_scan(args: &[String]) -> CliResult {
    let mut notebook_path: Option<PathBuf> = None;
    let mut no_shallow = false;
    let mut read_only = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("scan"),
            "--notebook" => notebook_path = Some(next_path_arg(&mut it, "--notebook")?),
            "--no-shallow" => no_shallow = true,
            "--read-only" => read_only = true,
            other => return Err(BoltError::policy(format!("unknown option for scan: {other}"))),
        }
    }
    let path = resolve_notebook_path(notebook_path)?;
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let report = scan_repo_to_path(&mut repo, &path, !no_shallow, read_only)?;
    let mode = if read_only { " (read-only)" } else { "" };
    println!(
        "git-bolt scan{mode}: {} ref(s), {} commit(s), {} tree(s), {} blob(s) checked (+{} new, {} matched; {} total in {})",
        report.refs_checked,
        report.commits_checked,
        report.trees_checked,
        report.blobs_checked,
        report.added,
        report.matched,
        report.total_entries,
        path.display()
    );
    Ok(())
}

fn is_forbidden_fetch_arg(arg: &str) -> bool {
    if arg.starts_with("-C") || arg.starts_with("-c") {
        return true;
    }
    let flag = arg.split_once('=').map_or(arg, |(f, _)| f);
    if !flag.starts_with("--") || flag.len() <= 2 {
        return false;
    }
    // Reject exact flags AND any unambiguous Git parse-options abbreviation (e.g. `--upload=<cmd>`).
    const FORBIDDEN_LONG: [&str; 12] = [
        "--git-dir",
        "--work-tree",
        "--config-env",
        "--upload-pack",
        "--exec-path",
        "--filter",
        "--recurse-submodules",
        "--recurse-submodules-default",
        "--no-write-fetch-head",
        "--write-fetch-head",
        "--dry-run",
        "--set-upstream",
    ];
    FORBIDDEN_LONG.iter().any(|&full| full.starts_with(flag))
}

fn is_local_work_ref(name: &str) -> bool {
    name.starts_with("refs/heads/") || name == "refs/stash" || name.starts_with("refs/bisect/")
}

fn checked_git_file(path: &Path, label: &str) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("stat {label}: {e}")),
        Ok(meta) if meta.file_type().is_symlink() => Err(format!("refusing symlinked {label} {}", path.display())),
        Ok(_) => Ok(true),
    }
}

fn read_optional_git_file(path: &Path, label: &str) -> Result<Option<Vec<u8>>, String> {
    if checked_git_file(path, label)? { fs::read(path).map(Some).map_err(|e| format!("read {label}: {e}")) } else { Ok(None) }
}

fn restore_optional_git_file(path: &Path, label: &str, saved: Option<&[u8]>) -> Result<(), String> {
    let exists = checked_git_file(path, label)?;
    match saved {
        Some(bytes) => {
            use std::io::Write;
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
            let stem = path.file_name().and_then(|n| n.to_str()).unwrap_or(label);
            let tmp = parent.join(format!(".{stem}.bolt.restore.{}", std::process::id()));
            let _ = fs::remove_file(&tmp);
            let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| format!("create temp {label}: {e}"))?;
            if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
                drop(f);
                let _ = fs::remove_file(&tmp);
                return Err(format!("write temp {label}: {e}"));
            }
            drop(f);
            fs::rename(&tmp, path).map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("restore {label}: {e}")
            })
        }
        None if exists => fs::remove_file(path).map_err(|e| format!("remove {label}: {e}")),
        None => Ok(()),
    }
}

struct FetchSnapshot {
    refs: BTreeMap<String, GitOid>,
    fetch_head: Option<Vec<u8>>,
    shallow: Option<Vec<u8>>,
}

impl FetchSnapshot {
    fn capture(repo: &GitRepo) -> Result<Self, String> {
        let refs = repo.for_each_direct_ref_oid(None)?.into_iter().collect();
        let fetch_head = read_optional_git_file(&repo.git_dir.join("FETCH_HEAD"), "FETCH_HEAD")?;
        let shallow = read_optional_git_file(&repo.common_dir.join("shallow"), "shallow")?;
        Ok(Self { refs, fetch_head, shallow })
    }

    fn restore(&self, repo: &GitRepo) -> Result<(), String> {
        let after: BTreeMap<String, GitOid> = repo.for_each_direct_ref_oid(None)?.into_iter().collect();
        let post_fetch_oids: BTreeSet<GitOid> = read_optional_git_file(&repo.git_dir.join("FETCH_HEAD"), "FETCH_HEAD")?
            .map(|raw| parse_fetch_head_oids(&raw, repo.object_format).into_iter().collect())
            .unwrap_or_default();
        // Run deletions before creates/updates so D/F ref transitions (e.g. pruned `rel` +
        // created `rel/x` under `fetch.prune=true`) never conflict inside one transaction.
        let mut delete_script: Vec<u8> = Vec::new();
        let mut upsert_script: Vec<u8> = Vec::new();
        let mut unrestored_work_refs: Vec<String> = Vec::new();
        for name in self.refs.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
            let old = self.refs.get(name);
            let cur = after.get(name);
            if old == cur {
                continue;
            }
            // In bare/mirror clones restore all refs. In non-bare worktrees restore local work
            // refs whose post-fetch target came from this fetch (`FETCH_HEAD`); if a local work
            // ref changed for another reason, never claim all refs were restored.
            if is_local_work_ref(name) && !repo.is_bare && !cur.is_some_and(|oid| post_fetch_oids.contains(oid)) {
                unrestored_work_refs.push(name.clone());
                continue;
            }
            match (old, cur) {
                (Some(old_oid), Some(cur_oid)) => {
                    upsert_script.extend_from_slice(format!("update {name}\0{}\0{}\0", old_oid.to_hex(), cur_oid.to_hex()).as_bytes());
                }
                (Some(old_oid), None) => {
                    upsert_script.extend_from_slice(format!("create {name}\0{}\0", old_oid.to_hex()).as_bytes());
                }
                (None, Some(cur_oid)) => {
                    delete_script.extend_from_slice(format!("delete {name}\0{}\0", cur_oid.to_hex()).as_bytes());
                }
                (None, None) => {}
            }
        }
        let run_update_ref = |script: &[u8]| -> Result<(), String> {
            if script.is_empty() {
                return Ok(());
            }
            let mut child = repo
                .cmd()
                .env("GIT_BOLT_SKIP_HOOK", "1")
                .args(["update-ref", "--stdin", "-z", "--no-deref"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| format!("spawn git update-ref: {e}"))?;
            let write_res = if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write;
                stdin.write_all(script)
            } else {
                Ok(())
            };
            let out = child.wait_with_output().map_err(|e| format!("wait git update-ref: {e}"))?;
            if !out.status.success() {
                return Err(format!("restore pre-fetch refs failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
            write_res.map_err(|e| format!("write git update-ref stdin: {e}"))?;
            Ok(())
        };
        let refs_res = run_update_ref(&delete_script).and_then(|()| run_update_ref(&upsert_script));
        let fh_res = restore_optional_git_file(&repo.git_dir.join("FETCH_HEAD"), "FETCH_HEAD", self.fetch_head.as_deref());
        // Only restore `shallow` when every ref rolled back cleanly so remaining refs never
        // dangle past removed shallow grafts.
        let sh_res = if refs_res.is_ok() && unrestored_work_refs.is_empty() {
            restore_optional_git_file(&repo.common_dir.join("shallow"), "shallow", self.shallow.as_deref())
        } else {
            Ok(())
        };
        refs_res.and(fh_res).and(sh_res)?;
        if !unrestored_work_refs.is_empty() {
            return Err(format!("local work ref(s) changed and were not overwritten: {}", unrestored_work_refs.join(", ")));
        }
        Ok(())
    }
}

fn cmd_fetch(args: &[String]) -> CliResult {
    let mut nb_path: Option<PathBuf> = None;
    let mut read_only = false;
    let mut verify_sig = false;
    let mut git_args: Vec<String> = Vec::new();
    let mut passthrough = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if !passthrough {
            match arg.as_str() {
                "-h" | "--help" => return print_help("fetch"),
                "--notebook" => {
                    nb_path = Some(next_path_arg(&mut it, "--notebook")?);
                    continue;
                }
                "--read-only" => {
                    read_only = true;
                    continue;
                }
                "--verify-sig" => {
                    verify_sig = true;
                    continue;
                }
                "--" => {
                    passthrough = true;
                    continue;
                }
                _ => {}
            }
        }
        if is_forbidden_fetch_arg(arg) {
            return Err(BoltError::policy(format!("refusing repo-redirecting or unsafe fetch flag {arg:?}; cd into the target repository first")));
        }
        git_args.push(arg.clone());
    }
    let cwd = env::current_dir().map_err(|e| BoltError::policy(format!("current_dir: {e}")))?;
    let mut repo = GitRepo::open(Some(&cwd)).map_err(BoltError::policy)?;
    // Resolve notebook path and snapshot direct refs + FETCH_HEAD BEFORE fetching so no
    // post-fetch error can bypass verification or rollback.
    let path = resolve_notebook_path(nb_path)?;
    let snapshot = FetchSnapshot::capture(&repo).map_err(BoltError::policy)?;
    let real_git = resolve_real_git().map_err(BoltError::policy)?;
    // Suppress git-bolt's own reference-transaction hook during stock `git fetch` so
    // `verify_tags_then_scan` below is the single authority enforcing `--verify-sig`,
    // `--read-only`, and `--notebook` (preventing notebook poisoning before tag verification).
    let status = scrubbed_git_cmd(&real_git, None)
        .current_dir(&cwd)
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .args(["fetch", "--no-recurse-submodules"])
        .args(&git_args)
        .status()
        .map_err(|e| BoltError::policy(format!("run git fetch: {e}")))?;

    // Refresh `.git/shallow`, batch reader, and partial-clone state after `git fetch`
    // (e.g. `--unshallow` / `--depth`) before verifying fetched objects/refs. If refreshing
    // fails, roll back pre-fetch refs so unverified refs are never left in place.
    if let Err(e) = repo.refresh_state() {
        let rollback_note = match snapshot.restore(&repo) {
            Ok(()) => "Pre-fetch refs were restored; fetched objects remain unreachable until normal Git maintenance reclaims them.".to_owned(),
            Err(rb) => format!("WARNING: failed to restore pre-fetch refs ({rb}); inspect refs before running Git maintenance."),
        };
        return Err(BoltError::policy(e).with_note(rollback_note));
    }
    // Always verify fetched objects/refs even when `git fetch` exited non-zero (partial update).
    match verify_tags_then_scan(&mut repo, &path, verify_sig, true, read_only) {
        Err(err) => {
            let rollback_note = match snapshot.restore(&repo) {
                Ok(()) => "Pre-fetch refs were restored; fetched objects remain unreachable until normal Git maintenance reclaims them.".to_owned(),
                Err(rb) => format!("WARNING: failed to restore pre-fetch refs ({rb}); inspect refs before running Git maintenance."),
            };
            Err(err.with_note(rollback_note))
        }
        Ok((scan, tags)) => {
            if !status.success() {
                return Err(BoltError::policy(format!("git fetch failed with exit status {:?}", status.code())));
            }
            println!("git-bolt fetch: OK ({})", format_scan_tag_summary(&scan, tags));
            Ok(())
        }
    }
}

fn cmd_status(args: &[String]) -> CliResult {
    if args == ["--json"] {
        println!("{}", status_report_json().map_err(BoltError::policy)?);
        return Ok(());
    }
    no_args(args, "status", || {
        println!("{}", status_report().map_err(BoltError::policy)?);
        Ok(())
    })
}

fn cmd_doctor(args: &[String]) -> CliResult {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return print_help("doctor");
    }
    let (mut json, mut repair, mut set_aside) = (false, false, false);
    for arg in args {
        match arg.as_str() {
            "--json" if !json => json = true,
            "--repair" if !repair => repair = true,
            "--set-aside-conflicts" if !set_aside => set_aside = true,
            other => return Err(BoltError::policy(format!("unexpected argument `{other}` for `doctor`; see `git bolt doctor --help`"))),
        }
    }
    if set_aside && !repair {
        return Err(BoltError::policy("`--set-aside-conflicts` requires `--repair`; see `git bolt doctor --help`"));
    }
    if json && repair {
        return Err(BoltError::policy("`--json` cannot be combined with `--repair`; see `git bolt doctor --help`"));
    }
    if json {
        let (ok, out) = doctor_report_json();
        println!("{out}");
        return if ok { Ok(()) } else { Err(BoltError::policy("doctor found one or more problems")) };
    }
    if repair {
        let mode = if set_aside { RepairMode::SetAsideConflicts } else { RepairMode::Strict };
        let report = doctor_repair(mode);
        for line in &report.lines {
            println!("{line}");
        }
        return if report.ok { Ok(()) } else { Err(BoltError::policy("doctor --repair left one or more Notebook files as they were (see above)")) };
    }
    let report = doctor_report();
    for line in &report.lines {
        println!("{line}");
    }
    if report.ok { Ok(()) } else { Err(BoltError::policy("doctor found one or more problems above")) }
}

fn cmd_migrate(args: &[String]) -> CliResult {
    let mut from_dir: Option<PathBuf> = None;
    let mut to_dir: Option<PathBuf> = None;
    let mut no_repo = false;
    let mut repos: Vec<PathBuf> = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("migrate"),
            "--from" => from_dir = Some(next_path_arg(&mut it, "--from")?),
            "--notebook" => to_dir = Some(next_path_arg(&mut it, "--notebook")?),
            "--no-repo" => no_repo = true,
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for migrate: {other}"))),
            other => repos.push(PathBuf::from(other)),
        }
    }
    if no_repo && !repos.is_empty() {
        return Err(BoltError::policy("cannot combine --no-repo with explicit repository paths"));
    }
    let explicit_from = from_dir.is_some();
    let legacy_path = match from_dir {
        Some(p) => p,
        None => Notebook::legacy_default_path().map_err(BoltError::policy)?,
    };
    let target_path = resolve_notebook_path(to_dir)?;
    if let (Ok(l_can), Ok(t_can)) = (fs::canonicalize(&legacy_path), fs::canonicalize(&target_path))
        && (l_can == t_can || t_can.starts_with(&l_can) && t_can == l_can || l_can.starts_with(&t_can))
    {
        return Err(BoltError::policy(format!(
            "refusing to migrate {} into itself or an ancestor directory ({}); keep source and destination separate",
            legacy_path.display(),
            target_path.display()
        )));
    }
    let legacy_meta = match fs::symlink_metadata(&legacy_path) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !explicit_from => None,
        Err(e) => return Err(BoltError::own_files(format!("legacy Notebook path {}: {e}", legacy_path.display()))),
    };
    let (legacy_nb, legacy_v2_files) = if legacy_meta.is_some() { Notebook::load_pre_b31_dir(&legacy_path)? } else { (Notebook::default(), 0) };
    let blob_tree_obs: Vec<(git_bolt::git::ObjKind, GitOid, git_bolt::canonical::B3Digest)> =
        legacy_nb.iter().filter(|(k, _, _)| matches!(k, git_bolt::git::ObjKind::Blob | git_bolt::git::ObjKind::Tree)).collect();
    let legacy_commits = legacy_nb.iter().filter(|(k, _, _)| *k == git_bolt::git::ObjKind::Commit).count();
    if !legacy_nb.is_empty() {
        let (added, matched, total) = Notebook::merge_and_save_locked(&target_path, &blob_tree_obs, false)?;
        println!(
            "git-bolt migrate: read {} ({legacy_v2_files} pre-b31 shard/WAL file(s), {} blob/tree, {legacy_commits} commit record(s)); merged into {} (+{added} new, {matched} matched, {total} total; old Notebook left untouched)",
            legacy_path.display(),
            blob_tree_obs.len(),
            target_path.display(),
        );
    } else {
        println!("git-bolt migrate: no pre-b31 Notebook records found at {}", legacy_path.display());
    }

    let mut targets: Vec<Option<PathBuf>> = repos.into_iter().map(Some).collect();
    if targets.is_empty() && !no_repo && GitRepo::open(None).is_ok() {
        targets.push(None);
    }
    for repo_opt in targets {
        let mut repo = GitRepo::open(repo_opt.as_deref()).map_err(BoltError::policy)?;
        let label = repo_opt.as_deref().map_or_else(|| ".".to_owned(), |p| p.display().to_string());
        let scan = scan_repo_to_path(&mut repo, &target_path, true, false)?;
        println!(
            "  repo {label}: scanned into b31 Notebook ({} commit(s), {} tree(s), {} blob(s), +{} new)",
            scan.commits_checked, scan.trees_checked, scan.blobs_checked, scan.added
        );
        if let Some(root) = repo.work_tree() {
            let lock_path = root.join(DEFAULT_LOCKFILE_REL);
            if lock_path.is_file()
                && let Ok(text) = fs::read_to_string(&lock_path)
            {
                let first = text.lines().next().unwrap_or("");
                if matches!(first, "# git-bolt-pins-v3" | "# git-bolt-pins-v2") {
                    println!("    action: run `git bolt lock` in {label} to upgrade {} to # git-bolt-pins-v4 (b31)", lock_path.display());
                }
            }
        }
        match git_bolt::index::inspect_index_version(&repo) {
            Ok(Some(git_bolt::index::IndexVersion::RetiredV2)) => {
                println!("    action: run `git bolt index update --rebuild` in {label} to upgrade {INDEX_REF} from GBIX v2 to GBIX v3 (b31)");
            }
            Ok(Some(git_bolt::index::IndexVersion::V3)) => {
                println!("    index: {INDEX_REF} is GBIX v3 (b31), current");
            }
            Ok(Some(git_bolt::index::IndexVersion::Unknown)) => {
                println!("    note: {INDEX_REF} has an unrecognized format; run `git bolt index update --rebuild`");
            }
            Ok(None) | Err(_) => {}
        }
        if let Ok(tags) = repo.for_each_ref_oid(Some("refs/tags")) {
            let (mut n_b31, mut n_v0, mut n_h1) = (0usize, 0usize, 0usize);
            for (refname, _) in tags {
                match git_bolt::hex::extract_digest_pin_from_refname(&refname) {
                    Ok(Some(git_bolt::hex::CommitDigestPin::B31(_))) => n_b31 += 1,
                    Ok(Some(git_bolt::hex::CommitDigestPin::H3(_))) => n_v0 += 1,
                    Ok(Some(git_bolt::hex::CommitDigestPin::LegacyH1(_))) => n_h1 += 1,
                    Ok(None) | Err(_) => {}
                }
            }
            if n_b31 + n_v0 + n_h1 > 0 {
                println!("    tags: {n_b31} canonical b3 (v1), {n_v0} frozen Dec 20 b3 (v0), {n_h1} legacy blake3 (h1)");
            }
        }
    }
    if legacy_commits > 0 {
        println!(
            "git-bolt migrate: note: {legacy_commits} pre-b31 commit record(s) stay read-only in {} for 6.x reference; re-run `git bolt migrate <repo>` on each repository to record fresh b31 commit digests before upgrading to git-bolt 7.0.0+.",
            legacy_path.display()
        );
    }
    Ok(())
}

fn cmd_notebook(args: &[String]) -> CliResult {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return print_help("notebook");
    }
    if args[0] != "compact" {
        return Err(BoltError::policy(format!("unknown notebook subcommand {:?}; see `git bolt notebook --help`", args[0])));
    }
    if args[1..].iter().any(|a| a == "-h" || a == "--help") {
        return print_help("notebook compact");
    }
    let mut nb_path: Option<PathBuf> = None;
    let mut json = false;
    let mut it = args[1..].iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--notebook" => {
                if nb_path.is_some() {
                    return Err(BoltError::policy("`--notebook` specified more than once for `notebook compact`"));
                }
                let v = it.next().ok_or_else(|| BoltError::policy("--notebook requires a value"))?;
                if matches!(v.as_str(), "--notebook" | "--json" | "-h" | "--help") {
                    return Err(BoltError::policy(format!("`--notebook` requires a path, not option `{v}`")));
                }
                nb_path = Some(PathBuf::from(v));
            }
            "--json" if !json => json = true,
            other => return Err(BoltError::policy(format!("unexpected argument `{other}` for `notebook compact`; see `git bolt notebook --help`"))),
        }
    }
    let path = match nb_path {
        Some(p) => p,
        None => Notebook::default_path().map_err(BoltError::policy)?,
    };
    let rep = Notebook::compact_at(&path)?;
    if json {
        let ver = index_json_str(env!("CARGO_PKG_VERSION"));
        println!(
            r#"{{"schema_version":1,"command":"notebook compact","version":{ver},"shards_written":{},"tsv_migrated":{},"wal_flushed":{},"orphans_removed":{},"legacy_locks_removed":{},"bytes_reclaimed":{},"total_entries":{}}}"#,
            rep.shards_written, rep.tsv_migrated, rep.wal_flushed, rep.orphans_removed, rep.legacy_locks_removed, rep.bytes_reclaimed, rep.total_entries
        );
    } else {
        let lock_note = if rep.legacy_locks_removed > 0 { format!(", {} legacy lock file(s) removed", rep.legacy_locks_removed) } else { String::new() };
        println!(
            "git-bolt notebook compact: {} shard(s) written, {} legacy .tsv shard(s) migrated, {} WAL record(s) flushed, {} orphan temp file(s) removed{lock_note} ({} bytes reclaimed; {} total entries)",
            rep.shards_written, rep.tsv_migrated, rep.wal_flushed, rep.orphans_removed, rep.bytes_reclaimed, rep.total_entries
        );
    }
    Ok(())
}

fn cmd_evidence(args: &[String]) -> CliResult {
    let mut sub = "list";
    let mut rest = args;
    if let Some(first) = args.first().map(String::as_str) {
        match first {
            "-h" | "--help" => return print_help("evidence"),
            "list" | "find" => {
                sub = first;
                rest = &args[1..];
            }
            _ => {}
        }
    }

    let mut nb_path: Option<PathBuf> = None;
    let mut repos: Vec<PathBuf> = Vec::new();
    let mut it = rest.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("evidence"),
            "--notebook" => nb_path = Some(next_path_arg(&mut it, "--notebook")?),
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for evidence {sub}: {other}"))),
            other if sub == "find" => repos.push(PathBuf::from(other)),
            other => return Err(BoltError::policy(format!("unknown argument for evidence {sub}: {other} (try `git bolt evidence find <repo>...`)"))),
        }
    }

    let path = resolve_notebook_path(nb_path)?;
    match sub {
        "list" => {
            println!("{}", evidence::format_evidence_list(&path)?);
            Ok(())
        }
        "find" => {
            if repos.is_empty() {
                return Err(BoltError::policy("usage: git bolt evidence find [--notebook <path>] <repo>..."));
            }
            let report = evidence::find_in_repos(&path, &repos)?;
            println!("{}", evidence::format_find_summary(&report));
            Ok(())
        }
        _ => unreachable!(),
    }
}

fn cmd_tag(args: &[String]) -> CliResult {
    enum TagMode {
        Create,
        Format,
        VerifyOne(String),
        VerifyAll,
    }
    #[derive(Default, PartialEq, Eq)]
    struct TagCreateOpts {
        sign: Option<bool>,
        digest_name: bool,
        lightweight: bool,
        message: Option<String>,
    }
    let mut mode = TagMode::Create;
    let set_mode = |slot: &mut TagMode, next: TagMode| -> CliResult {
        if !matches!(slot, TagMode::Create) {
            return Err(BoltError::policy("cannot combine --verify, --verify-all, and --format"));
        }
        *slot = next;
        Ok(())
    };
    let mut create = TagCreateOpts::default();
    let mut only_digest_bound = false;
    let mut verify_sig_flag = false;
    let mut allow_unsigned = false;
    let mut strict = false;
    let mut positionals: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("tag"),
            "-s" | "--sign" | "--anchor" => set_exclusive(&mut create.sign, true, "cannot combine -s/--sign/--anchor with --unsigned")?,
            "--unsigned" => set_exclusive(&mut create.sign, false, "cannot combine -s/--sign/--anchor with --unsigned")?,
            "--digest-name" => create.digest_name = true,
            "--format" => set_mode(&mut mode, TagMode::Format)?,
            "--lightweight" => create.lightweight = true,
            "--verify" => {
                let tag_name = next_value_arg(&mut it, "--verify", "a tag name").map_err(BoltError::policy)?.to_owned();
                set_mode(&mut mode, TagMode::VerifyOne(tag_name))?;
            }
            "--verify-all" => set_mode(&mut mode, TagMode::VerifyAll)?,
            "--only-digest-bound" => only_digest_bound = true,
            "--verify-sig" => verify_sig_flag = true,
            "--allow-unsigned" => allow_unsigned = true,
            "--strict" => strict = true,
            "-m" | "--message" => {
                if create.message.is_some() {
                    return Err(BoltError::policy("-m/--message specified more than once"));
                }
                create.message = Some(it.next().ok_or_else(|| BoltError::policy("-m/--message requires a tag message"))?.clone());
            }
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for tag: {other}"))),
            other => positionals.push(other.to_owned()),
        }
    }

    let has_create_flags = create != TagCreateOpts::default();
    if only_digest_bound && !matches!(mode, TagMode::VerifyAll) {
        return Err(BoltError::policy("--only-digest-bound is only valid with --verify-all"));
    }
    if (verify_sig_flag || allow_unsigned) && !matches!(mode, TagMode::VerifyOne(_) | TagMode::VerifyAll) {
        return Err(BoltError::policy("--verify-sig / --allow-unsigned are only valid with --verify or --verify-all"));
    }
    if verify_sig_flag && allow_unsigned {
        return Err(BoltError::policy("cannot combine --verify-sig with --allow-unsigned"));
    }
    if strict && !matches!(mode, TagMode::VerifyOne(_) | TagMode::VerifyAll | TagMode::Format) && !create.lightweight {
        return Err(BoltError::policy("--strict is only valid with --verify, --verify-all, --format, or --lightweight"));
    }
    if matches!(mode, TagMode::VerifyOne(_) | TagMode::VerifyAll) && (!positionals.is_empty() || has_create_flags) {
        return Err(BoltError::policy("unexpected extra arguments or creation flags with --verify / --verify-all"));
    }
    let verify_sig = !allow_unsigned;

    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    match mode {
        TagMode::VerifyOne(t) => {
            let opts = VerifyTagOpts { verify_sig, mode: VerifyTagMode::Commit { require_carrying: strict }, allow_shallow: false };
            let v = verify_anchor_tag(&mut repo, &t, opts).map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_tag(&mut repo, &t, err)))?;
            println!("{}", v.format_ok_line(allow_unsigned));
        }
        TagMode::VerifyAll => {
            let filter = if only_digest_bound { TagFilter::DigestBoundOnly } else { TagFilter::All };
            let opts = VerifyTagOpts { verify_sig, mode: VerifyTagMode::Commit { require_carrying: strict }, allow_shallow: false };
            let mut session = VerifySession::new(false);
            let sink = EvidenceSink::default_for_cli(false);
            let count = verify_all_anchor_tags_in_session(&mut repo, filter, opts, &mut session, sink.as_ref())?;
            let sig_note = if allow_unsigned { " (unsigned allowed, signatures not checked)" } else { "" };
            println!("OK: verified {count} anchored tag(s){sig_note}.");
        }
        TagMode::Format => {
            if has_create_flags {
                return Err(BoltError::policy("cannot combine --format with -m/--message, --lightweight, --unsigned, or --digest-name"));
            }
            if positionals.is_empty() || positionals.len() > 2 {
                return Err(BoltError::policy("usage: git bolt tag <prefix> [<rev>] --format [--strict]"));
            }
            let prefix = &positionals[0];
            let rev = positionals.get(1).map_or("HEAD", String::as_str);
            let (tag, _, _) = format_digest_bound_tag(&mut repo, prefix, rev, strict)
                .map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_rev(&mut repo, rev, err)))?;
            println!("{tag}");
        }
        TagMode::Create => {
            if create.lightweight && (create.message.is_some() || create.sign.is_some()) {
                return Err(BoltError::policy("cannot combine --lightweight with -m/--message, -s/--sign, or --unsigned"));
            }
            if positionals.is_empty() || positionals.len() > 2 {
                return Err(BoltError::policy(
                    "usage: git bolt tag <name> [<rev>] [-m <msg>] [--unsigned] [--digest-name]\n  git bolt tag <prefix> [<rev>] --lightweight [--digest-name] [--strict]",
                ));
            }
            let name = &positionals[0];
            let rev = positionals.get(1).map_or("HEAD", String::as_str);
            let tag = if create.lightweight {
                create_lightweight_digest_tag_with_strict(&mut repo, name, rev, strict)
            } else {
                let opts =
                    AnchorTagOptions { sign: create.sign.unwrap_or(true), digest_name: create.digest_name, message: create.message, allow_shallow: false };
                create_anchor_tag(&mut repo, name, rev, &opts)
            }
            .map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_rev(&mut repo, rev, err)))?;
            println!("{tag}");
        }
    }
    Ok(())
}

fn cmd_index(args: &[String]) -> CliResult {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print!("{}", subcommand_help("index").unwrap());
        return Ok(());
    }
    let rest = &args[1..];
    match args[0].as_str() {
        "update" => cmd_index_update(rest),
        "lookup" => cmd_index_lookup(rest),
        "fetch" => cmd_index_fetch(rest),
        other => Err(BoltError::policy(format!("unknown index subcommand {other:?} (expected update, lookup, or fetch)"))),
    }
}

fn cmd_index_update(args: &[String]) -> CliResult {
    let mut opts = UpdateOptions::default();
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("index").unwrap());
                return Ok(());
            }
            "--rebuild" => opts.rebuild = true,
            "--json" => json = true,
            other => return Err(BoltError::policy(format!("unknown option for `index update`: {other}"))),
        }
    }
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let sum = update_index(&mut repo, &opts)?;
    if json {
        println!(
            "{{\"index_ref\":{},\"index_commit\":{},\"updated\":{},\"incremental\":{},\"new_commits\":{},\"shards_written\":{},\"total_shards\":{}}}",
            index_json_str(INDEX_REF),
            index_json_str(&sum.index_commit.to_hex()),
            sum.updated,
            sum.incremental,
            sum.new_commits,
            sum.shards_written,
            sum.total_shards,
        );
    } else if !sum.updated {
        println!("OK {INDEX_REF} up to date ({}, {} shard(s))", sum.index_commit.to_hex(), sum.total_shards);
    } else {
        let mode = if sum.incremental { "incremental" } else { "full" };
        println!(
            "OK {INDEX_REF} ({mode}): {} (+{} commit(s), {} shard(s) written / {} total)",
            sum.index_commit.to_hex(),
            sum.new_commits,
            sum.shards_written,
            sum.total_shards
        );
    }
    Ok(())
}

fn cmd_index_lookup(args: &[String]) -> CliResult {
    let mut opts = LookupOptions::default();
    let mut json = false;
    let mut query_raw: Option<&str> = None;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("index").unwrap());
                return Ok(());
            }
            "--hint-only" => opts.hint_only = true,
            "--allow-shallow" => opts.allow_shallow = true,
            "--strict" => opts.strict = true,
            "--json" => json = true,
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for `index lookup`: {other}"))),
            other => {
                if query_raw.is_some() {
                    return Err(BoltError::policy(format!("unexpected extra argument for `index lookup`: {other}")));
                }
                query_raw = Some(other);
            }
        }
    }
    let raw =
        query_raw.ok_or_else(|| BoltError::policy("usage: git bolt index lookup <8..=52-crockford> [--hint-only] [--allow-shallow] [--strict] [--json]"))?;
    let query = IndexQuery::parse(raw)?;
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let res = lookup_index(&mut repo, &query, &opts)?;
    if json {
        println!(
            "{{\"git_oid\":{},\"b3\":{},\"source\":{},\"verified\":{},\"exact\":{}}}",
            index_json_str(&res.git_oid.to_hex()),
            index_json_str(&git_bolt::base32::to_crockford_32(&res.digest)),
            index_json_str(res.source.label()),
            res.verified,
            res.exact,
        );
    } else if res.verified {
        println!("{}", res.git_oid.to_hex());
    } else {
        println!("{} (unverified hint)", res.git_oid.to_hex());
    }
    Ok(())
}

fn cmd_index_fetch(args: &[String]) -> CliResult {
    let mut opts = FetchOptions::default();
    let mut json = false;
    let mut positionals: Vec<&str> = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("index").unwrap());
                return Ok(());
            }
            "--into" => {
                if opts.into_ref.is_some() {
                    return Err(BoltError::policy("--into specified more than once"));
                }
                opts.into_ref = Some(next_value_arg(&mut it, "--into", "target refname").map_err(BoltError::policy)?.to_owned());
            }
            "--strict" => opts.strict = true,
            "--json" => json = true,
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for `index fetch`: {other}"))),
            other => positionals.push(other),
        }
    }
    if positionals.len() != 2 {
        return Err(BoltError::policy("usage: git bolt index fetch <remote-or-url> <52-crockford> [--into <ref>] [--strict] [--json]"));
    }
    let query = IndexQuery::parse(positionals[1])?;
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let res = fetch_index(&mut repo, positionals[0], &query, &opts)?;
    if json {
        let into_json = res.into_ref.as_deref().map_or_else(|| "null".to_owned(), index_json_str);
        println!(
            "{{\"git_oid\":{},\"b3\":{},\"into_ref\":{},\"shard_bytes\":{},\"partial_clone\":{}}}",
            index_json_str(&res.git_oid.to_hex()),
            index_json_str(&git_bolt::base32::to_crockford_32(&res.digest)),
            into_json,
            res.shard_bytes,
            res.partial_clone,
        );
    } else {
        let b3_str = format!("b3:{}", git_bolt::base32::to_crockford_32(&res.digest));
        let note = if res.shard_bytes == 0 { "offline".to_owned() } else { format!("shard {} bytes", res.shard_bytes) };
        if let Some(into) = &res.into_ref {
            println!("OK {into} -> {} ({b3_str}, {note})", res.git_oid.to_hex());
        } else {
            println!("OK {} ({b3_str}, {note})", res.git_oid.to_hex());
        }
    }
    Ok(())
}
