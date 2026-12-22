//! `git bolt fetch`: `git fetch` with a hook of its own, so that nothing is written to a ref before it is
//! verified. That needs no setup, and works with every Git that git-bolt works with.

use super::events::{parse_ref_transaction, verify_fetched};
use super::setup::this_program_for_sh;
use super::{RefTarget, RefUpdate, open_repo_for_hook};
use crate::error::BoltError;
use crate::fsutil::TempDir;
use crate::git::{GitOid, GitRepo, scrubbed_git_cmd};
use crate::refs::fetched;
use crate::text::{first_few, sanitize_for_tty, shell_quote};
use std::collections::BTreeMap;
use std::{fs, io};

/// Where the hook writes the exit code of each check.
const RESULTS: &str = "GIT_BOLT_FETCH_RESULTS";

/// What came of a `git bolt fetch` that did not fail otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fetched {
    /// Everything that was fetched is right.
    Verified { before_writing: bool },
    /// The hook refused something and has said why. This is the exit code for it.
    Refused(u8),
}

/// The hook of `git bolt fetch`, for a transaction that is prepared. Unlike the one that `git bolt enable`
/// configures, it does not ask whether hooks are wanted here: the user typed the command.
pub fn run_fetch_hook(verify_sig: bool) -> Result<(), BoltError> {
    let updates = parse_ref_transaction(io::stdin().lock()).map_err(BoltError::policy)?;
    verify_fetched(&mut open_repo_for_hook()?, &updates, verify_sig)
}

fn hook_script(verify_sig: bool) -> Result<String, BoltError> {
    let exe = shell_quote(&this_program_for_sh().map_err(BoltError::policy)?);
    let option = if verify_sig { " --verify-sig" } else { "" };
    Ok(format!("#!/bin/sh\n[ \"$1\" = prepared ] || exit 0\n{exe} __hook-fetch{option}\ncode=$?\necho \"$code\" >> \"${RESULTS}\"\nexit \"$code\"\n"))
}

/// A directory with the hook in it.
fn hook_dir(verify_sig: bool) -> Result<TempDir, BoltError> {
    let dir = TempDir::create("fetch").map_err(BoltError::policy)?;
    let hook = dir.path().join("reference-transaction");
    let failed = |e: io::Error| BoltError::policy(format!("the hook {} cannot be used: {e}; set TMPDIR to a directory where programs can run", hook.display()));
    fs::write(&hook, hook_script(verify_sig)?).map_err(failed)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o700)).map_err(failed)?;
        // Git says nothing about a hook that it cannot run, for example because of a mount option.
        let status = std::process::Command::new(&hook).arg("preparing").status().map_err(failed)?;
        if !status.success() {
            return Err(failed(io::Error::other(format!("{status}"))));
        }
    }
    Ok(dir)
}

fn all_refs(repo: &GitRepo) -> Result<BTreeMap<String, GitOid>, BoltError> {
    Ok(repo.refs(None).map_err(BoltError::policy)?.into_iter().collect())
}

/// Runs `git fetch` with these arguments in the current directory.
pub fn fetch(args: &[String], verify_sig: bool) -> Result<Fetched, BoltError> {
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let dir = hook_dir(verify_sig)?;
    let results = dir.path().join("results");
    let mut hooks_path = std::ffi::OsString::from("core.hooksPath=");
    hooks_path.push(dir.path());
    let before = all_refs(&repo)?;
    // What a submodule fetches would not be verified.
    let options = args.iter().position(|arg| arg == "--").unwrap_or(args.len());
    let status = scrubbed_git_cmd(&repo.real_git, None)
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .env(RESULTS, &results)
        .arg("-c")
        .arg(hooks_path)
        // Since Git 2.98, false in the user's configuration would turn off this hook too.
        .args(["-c", "hook.reference-transaction.enabled=true"])
        .arg("fetch")
        .args(&args[..options])
        .arg("--no-recurse-submodules")
        .args(&args[options..])
        .status()
        .map_err(|e| BoltError::policy(format!("run git fetch: {e}")))?;
    repo.refresh_state().map_err(BoltError::policy)?;

    // Git takes any beginning of an option that is not one of another too. The last one counts.
    let is_about_it = |arg: &String| [("--no-write-f", false), ("--write-f", true)].iter().find(|(start, _)| arg.starts_with(start)).map(|(_, writes)| *writes);
    let is_dry_run = args[..options].iter().any(|arg| arg == "-n" || arg == "--dry-run");
    let writes_fetch_head = !is_dry_run && args[..options].iter().rev().find_map(is_about_it).unwrap_or(true);
    // Otherwise it is from an earlier fetch.
    let forget = |repo: &GitRepo| if writes_fetch_head { fs::remove_file(repo.git_dir.join("FETCH_HEAD")) } else { Ok(()) };
    let codes = fs::read_to_string(&results).unwrap_or_default();
    let codes: Vec<u8> = codes.lines().map(|code| code.parse().unwrap_or(1)).collect();
    // The gravest first, as in one report.
    if let Some(code) = [4, 2, 3].into_iter().find(|code| codes.contains(code)).or_else(|| codes.iter().any(|&code| code != 0).then_some(1)) {
        let _ = forget(&repo);
        return Ok(Fetched::Refused(code));
    }
    let changed: Vec<(String, GitOid)> = all_refs(&repo)?.into_iter().filter(|(name, oid)| before.get(name) != Some(oid)).collect();
    let in_fetch_head = if writes_fetch_head { fetched(&mut repo)? } else { Vec::new() };
    let update = |(refname, oid)| RefUpdate { refname, old_target: RefTarget::Delete, target: RefTarget::Object(oid) };
    let updates: Vec<RefUpdate> = changed.iter().cloned().chain(in_fetch_head).map(update).collect();
    // The hook has just seen most of this, so it takes no time. What it did not see is only in FETCH_HEAD,
    // unless Git did not run the hook, for whatever reason.
    let before_writing = changed.is_empty() || !codes.is_empty();
    if let Err(e) = verify_fetched(&mut repo, &updates, verify_sig) {
        let _ = forget(&repo);
        return Err(if before_writing { e } else { e.with_note(already_written(&changed)) });
    }
    if !status.success() {
        return Err(BoltError::policy(format!("git fetch failed ({status}); what it did fetch was verified")));
    }
    Ok(Fetched::Verified { before_writing })
}

fn already_written(changed: &[(String, GitOid)]) -> String {
    let names: Vec<String> = changed.iter().map(|(name, _)| sanitize_for_tty(name)).collect();
    format!("Git did not run the check before it wrote. These refs have changed: {}", first_few(&names, 20))
}
