//! Commit-chain BLAKE3 computation, header parsing, stamping, and verification.
//!
//! The legacy `blake3` digest API always returns H1, never an unlabelled v3 measurement.
//! - `links`: v3 named observations, gitlink contexts, and current coverage
//! - `cache`: per-operation facts and optional hook checkpoints (`DigestCache`)
//! - `parse`: `bolt-*` header parsing, commit classification, and `ChainError`
//! - `hash`: canonical blob, tree, gitlink, and commit digest computation
//! - `verify`: chain inspection, `VerifySession`, and submodule verification
//! - `stamp`: writing `bolt-*` headers onto commits

mod cache;
mod hash;
pub mod legacy_v3;
mod links;
mod parallel;
mod parse;
mod stamp;
mod verify;

use crate::canonical::B3Digest;
use crate::git::GitOid;
pub(crate) use hash::peel_target_oid;
use std::collections::BTreeMap;

pub use cache::DigestCache;
pub use hash::{
    compute_commit_digest_oid, compute_commit_tree_b31_oid, compute_commit_tree_digest_oid, compute_tree_digest_oid, hash_blob_streaming_oid,
    peel_to_commit_oid, resolve_b31_gitlinks_oid,
};
pub use legacy_v3::{FrozenV3Result, compute_commit_tree_v3_frozen, has_v3_links_header, verify_commit_v3_frozen};
pub(crate) use links::is_carrying_commit;
pub use links::{B31GitlinkMap, LinkRecord, LinkReport, LinkStatus, ParentCoverage, TreeCoverage};
pub use parse::{ChainError, ChainErrorKind, CommitClassOid, ParsedCommitOid, parse_commit_links_oid, parse_commit_oid, parse_link_records};
pub(crate) use stamp::{StampOutcome, stamp_commit_in_cache};
pub use stamp::{add_blake3_headers_to_commit, insert_link_record};
pub(crate) use verify::verify_ref_commit_in_session;
pub use verify::{
    AncestryCoverageOid, CommitmentStatus, SubmoduleCoverage, VerifyReportOid, VerifySession, inspect_commit_chain_in_session_oid, inspect_commit_chain_oid,
    verify_checked_out_submodules_oid_with_options, verify_commit_b31_oid, verify_commit_chain_in_session_oid, verify_commit_chain_oid,
    verify_link_submodules_oid,
};

pub use crate::canonical::{HEADER_GITLINK_PREFIX, HEADER_PARENT_PREFIX, HEADER_TREE_PREFIX};

/// Format-aware map from submodule commit OID (`Sha1` or `Sha256`) -> verified canonical BLAKE3 digest.
pub type GitlinkOidMap = BTreeMap<GitOid, B3Digest>;
