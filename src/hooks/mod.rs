//! Runs `git-bolt` before Git writes a ref, and says how that is set up.
//!
//! - `setup`: the hooks in the configuration of Git
//! - `ignore`: where they do nothing
//! - `events`: what they do
//! - `fetch`: `git bolt fetch`, which brings its own hook
//! - `doctor`: `git bolt doctor` and `git bolt status`
//! - `check`: `git bolt check` and `git bolt id`

mod check;
mod doctor;
mod events;
mod fetch;
mod ignore;
mod setup;

pub use check::{check_revision, describe, digest_of_revision, to_json};
pub use doctor::{DoctorReport, doctor_report, status_report, status_report_json};
pub use events::{
    RefTarget, RefUpdate, parse_ref_transaction, run_post_commit_hook, run_post_merge_hook, run_post_rewrite_hook, run_reference_transaction_hook,
};
pub use fetch::{Fetched, fetch, run_fetch_hook};
pub use setup::{HookState, disable, enable};

use crate::error::BoltError;
use crate::git::GitRepo;
use std::env;

pub(crate) fn env_flag(name: &str) -> bool {
    env::var_os(name).is_some_and(|value| value == "1" || value == "true")
}

/// The repository that a hook is about. Git names it when it runs the hook from somewhere else.
fn open_repo_for_hook() -> Result<GitRepo, BoltError> {
    match env::var_os("GIT_DIR").filter(|dir| !dir.is_empty()) {
        Some(dir) => GitRepo::open_with_git_dir(dir.as_ref()),
        None => GitRepo::open(None),
    }
    .map_err(BoltError::policy)
}
