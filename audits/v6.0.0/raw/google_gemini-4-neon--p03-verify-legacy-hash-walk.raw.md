### Audit Summary — Partition `p03-verify-legacy-hash-walk`

Reviewed all four source files in full:
- `src/chain/legacy_v3.rs`
- `src/chain/hash.rs`
- `src/chain/verify/walk.rs`
- `src/chain/verify.rs`

#### Verification Highlights
- **Profile isolation (`b31` vs frozen `v3` vs legacy `H1`):** `VerifySession::anchored_tree_for` and `verify_ref_commit_in_session` dispatch strictly by pin profile without cross-profile fallback; `compute_commit_tree_b31_cached` never falls back to legacy `bolt-gitlink` headers; `verify_commit_v3_frozen` is memory-only and never pollutes the `b31` Frontier cache.
- **Graph walk, cycles, shallow boundaries, & memory bounds:** Both `walk.rs` and `legacy_v3.rs` use iterative post-order DFS with active-set cycle detection and bounded memory (`Body::Reload` with BLAKE3 integrity check in `walk.rs`, metadata-only map in `legacy_v3.rs`). Shallow grafts block `b31` and frozen `v3` digest computation while allowing only historical `H1` carrying commits to cross grafts, and `Fact` persistence rejects shallow-reachable commits.
- **Tree hashing & submodule containment:** `walk_tree` enforces `MAX_TREE_DEPTH`, cycle detection, sorted/unique tree entries, unmatched `bolt-gitlink`/`g=` assertion rejection, and safe plain-tree cache reuse (only for zero-gitlink subtrees under overlays). `open_contained_submodule` validates non-symlink directories, `.git` `gitdir:` pointers, `commondir` pointers, and resolved `git_dir`/`common_dir` containment before opening submodules.
- **Claim reconciliation & error classification:** `WalkScratch` commits memos and reconciled observations to `DigestCache` only on non-failure outcomes; `verify_ref_commit_in_session` maps digest/chain mismatches to `BoltError::stated_digest` (exit `2`) and shallow/incomplete/malformed errors to `BoltError::policy` (exit `1`).

### Verdict
**PASS — no concrete defects found.**