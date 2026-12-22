### Partition Audit: `p07-frontier-cache`

**Files reviewed:**
- `src/cache.rs`
- `src/cache/copies.rs`
- `src/cache/catalog.rs`
- `src/cache/frontier.rs`
- `src/chain/cache.rs`

### Summary of Verification
- **`GBFR` v7 / `b31` domain isolation:** Manifest magic (`b"GBFR\0\0\0\x07"`), manifest BLAKE3 context (`"git-bolt verified frontier v7 b31"`), page BLAKE3 context (`"git-bolt frontier page v7 b31"`), and `Fact` / `SealedClaim` payloads (`B31Digest`) cleanly isolate `v6.0.0` caches from pre-`b31` (`5.x`) artifacts and bind manifests to canonical `common_dir` + `ObjectFormat`.
- **Object-store sealing & duplicate/shadowing defenses:** `StoreFiles::scan` fails closed on redirect environment variables, active `alternates` / `info/grafts`, symlinked object/pack directories, unpaired or malformed `.idx` files, and non-canonical mixed/uppercase hex loose paths. `PackInfo::parse_v2` validates header, fanout monotonicity, strict ascending OID uniqueness, bucket homogeneity, and pack checksum before allocating. `ObjectIndex` + `Copies::verify` reject loose/pack duplicates and verify multi-pack duplicate OIDs in isolated single-pack bare repositories (rejecting synthesized empty trees).
- **Racy-file cutoff & witnesses:** `Cutoff` enforces strict prior-tick comparisons on same-device Unix filesystems and always requires byte witnesses on Windows/non-Unix; `witness()` re-verifies regular-file identity (`symlink_metadata` + open-FD `metadata`) before and after streaming under a bounded byte budget.
- **Shallow-clone & replay soundness:** Commit cuts and commit persistence are disabled when `allow_commit_cuts` is `false` (and `store()` independently rejects `common/shallow` when `allow_commit_cuts` is `true`). `DigestCache::needs_replay()` matches the Lean L3 frontier vectors, `persist_stamp()` refuses publication when replay is required, and `Frontier::publish()` refuses to strip an existing Notebook `Mark` or publish uncovered sources.
- **Crash & concurrency safety:** B-tree `pages-<slot>` runs and `manifest` are written atomically with parent-to-child BLAKE3 page checksums; concurrent run replacement or corruption degrades cleanly to cache misses.

### Verdict
`PASS — no concrete defects found.`