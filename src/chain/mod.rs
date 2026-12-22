//! The digests of files, directories and commits, and what commits state about them.
//!
//! - `verify`: the [`Verifier`], which verifies commits with all of their history
//! - `hash`: the digests of files and directories
//! - `stamp`: the line in the header of a commit with the digests of its directory and parents
//! - `write`: puts such a line into a commit
//! - `legacy`: the digests that versions 1 to 5 gave
//! - `cache`: what is known already, in this run or from an earlier hook
//! - `held`, `parallel`: how to walk through a long history with little memory and in little time

mod cache;
mod error;
mod hash;
mod held;
mod legacy;
mod parallel;
mod stamp;
mod verify;
mod write;

pub(crate) use cache::Tree;
pub use error::{ChainError, ChainErrorKind};
pub(crate) use hash::{follow_tags, hash_content};
pub(crate) use stamp::Stamps;
pub use stamp::{Record, Stamp};
pub use verify::{CommitReport, Verified, Verifier};
pub(crate) use write::Stamped;
pub use write::{add_record, stamp_commit};
