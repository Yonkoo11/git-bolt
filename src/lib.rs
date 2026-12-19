//! `git-bolt` — transparent BLAKE3 integrity overlay for stock Git.
//!
//! Architecture (small, single-responsibility modules + `main.rs` CLI):
//! - [`base32`]: strict lowercase 52-char Crockford Base32 codec (`0-9a-hjkmnp-tv-z`).
//! - [`hex`]: strict lowercase hex codecs and typed `+b3-` / legacy `+blake3-` pin parsing.
//! - [`canonical`]: Git-hash-free, signature-free canonical byte encodings (`B3Digest` H1, `H3Digest` H3).
//! - [`git`]: hardened `git` subprocess, `cat-file --batch-command` framing, and private temp dirs.
//! - `cache` (internal): unified link-closed local Frontier cache (`bolt-frontier/`).
//! - `sign` (internal): re-signing support (`bolt.resign`) for locally created signed commits.
//! - [`chain`]: v3 `bolt-links` observations, legacy header readers, parallel cold walk, and BLAKE3 verifier.
//! - [`anchor`]: signed `Bolt-Tree` / `Bolt-Commit` anchor tags and tag-prefix validation.
//! - [`notebook`]: pure-binary 256-way sharded local observation Notebook (with read-only legacy TSV import).
//! - [`evidence`]: append-only raw-object evidence store and Git-backed collision proof.
//! - [`pins`]: read-only workflow pin policy (`.bolt/policy`) and lockfile (`.bolt/pins.lock`).
//! - [`index`]: unobtrusive 256-way sharded BLAKE3 -> Git commit lookup index (`refs/bolt/index`).
//! - [`hooks`]: Git 2.54+ native `[hook]` configuration, hook handlers, `check`, `fsck`, and `coverage`.

#![forbid(unsafe_code)]

pub mod anchor;
pub mod base32;
pub(crate) mod cache;
pub mod canonical;
pub mod chain;
pub mod error;
pub mod evidence;
pub(crate) mod fsutil;
pub mod git;
pub mod hex;
pub mod hooks;
pub mod index;
pub mod notebook;
pub mod pins;
pub(crate) mod sign;
