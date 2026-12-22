**Scope:** this is the Rust-source partition (`p02`/`p03`). `verify.rs`, `parse.rs`, `cache.rs`, `sign.rs`, `git.rs` and the `migrate` command were not provided, so findings that depend on them are marked "confirm at call site". Line numbers are approximate (counted from the paste). Nothing was compiled or run; all findings come from reading the code.

## Verdict: FIX_FIRST

The codec itself (`base32.rs`) is correct. The problems are at profile boundaries (v0/v1/H1) and in what the stamper does to frozen-profile digests.

## Findings, by severity

### 1. HIGH — `DigestProfile::byte_id()` maps `B31` and `H1` to the same byte
- **Where:** `src/canonical.rs` ~66–72 and `B31_PROFILE_BYTE` (~145).
- **Defect:** `B31 => B31_PROFILE_BYTE` (= 1), `V3 => 3`, `H1 => 1`. The doc says this is the "Binary container profile ID byte (`GBIX` v3 / `GBNB` v3)" for all three.
- **Trigger:** `assert_ne!(DigestProfile::H1.byte_id(), DigestProfile::B31.byte_id())` fails.
- **Impact:** any container that can hold both an H1 and a b31 entry cannot tell them apart on read. A cached legacy `blake3:` digest could be served as `b3:…1` or the reverse. Depending on the reader, that is a false mismatch alarm or a cross-profile cache hit.
- **Confirm:** the inverse (`from_byte`) in `cache.rs`.
- **Fix:** give `b31` a fresh byte (e.g. 4), reject byte 1 in v3 containers unless the container version says H1, and add a round-trip test over all profiles.

### 2. HIGH (confirm in `migrate`) — a `bolt-links b31` stamp changes the commit's H1 and H3 digests
- **Where:** `src/canonical.rs` ~520–535 and ~575–580 (`canonical_commit_bytes`); `src/chain/stamp.rs` 13–17 (`owned_header`).
- **Defect:** H1 strips only `STRIPPED_HEADER_PREFIXES`; V3 additionally strips only `bolt-links blake3-v3`. Neither strips `bolt-links b31 …`. So the new stamp line, which embeds native SHA-1/SHA-256 hex, is hashed into H1/H3 of every stamped commit and, via parent digests, every descendant.
- **Also:** `owned_header` deletes the prior `bolt-links blake3-v3` record and the H1 `bolt-tree`/`bolt-parent`/`bolt-gitlink` headers, so the frozen link evidence is gone from the rewritten commit.
- **Trigger:** tag `v5.1.0+b3-<…0>` on commit C; stamp or migrate C to C′. `H3(C′) ≠ H3(C)`. If `migrate` retargets the tag, or old objects are pruned, the v0 pin fails or becomes unverifiable. Same for `+blake3-<64hex>`.
- **Impact:** this contradicts "Historical pins remain verifiable read-only in 6.x" for any rewritten commit.
- **Related:** `StampOutcome::Stamped.b3_commit` (stamp.rs ~205) reports an H1 digest for the new commit that includes the b31 line and corresponds to no historical value.
- **Fix:** the frozen profiles cannot change, so `migrate` must never move v0/H1-pinned refs onto rewritten commits and must keep the pre-migration objects reachable (e.g. under `refs/bolt/pre-6/*`). Document that H1/H3 are only defined on pre-6.0 objects, and stop surfacing `b3_commit` for b31-stamped commits.

### 3. MEDIUM (confirm at call site) — `Evidence::retain_unresolved` discharges claims without checking them
- **Where:** `src/chain/links.rs` ~497–501.
- **Defect:** commit claims are dropped whenever a measured digest exists, with no `claim.check(id, measured)`. Tree claims are dropped whenever `cache.saw_tree(id)`, regardless of the claim's gitlink map and without recomputing `Tree(T, G)`.
- **Contrast:** `reconcile` (~505–540) does the same join with checks and kind-mismatch errors.
- **Impact:** if any path calls `retain_unresolved` without a preceding `reconcile` over the same `done`/`cache`, a wrong `p=`, `g=` or `t=` claim is silently accepted.
- **Fix:** delete it and use `reconcile`, or make it return `Result` and perform the same checks.

### 4. MEDIUM — b31 identity depends on local worktree state and on the native object format when gitlinks exist
- **Where:** `src/chain/hash.rs` ~212–234 (`resolve_b31_gitlinks_cached`), ~150–205 (`walk_checked_out_gitlinks`), ~375–380 (`legacy_gitlink_target`); `src/chain/stamp.rs` ~160.
- **Worktree dependence:** `g=` assertions are resolved by mapping the commit's tree paths onto the current checkout. A gitlink becomes a `0x04` entry only if a contained submodule repo happens to sit at that path, has the same object format, and holds that commit. Otherwise it silently stays `0x01`/`0x03` plus the native OID.
- **Trigger:** two machines migrating or stamping the same commit, one with submodules checked out, get different tree digests, different b31 commit IDs, and different rewritten OIDs. For historical commits the result depends on today's checkout layout.
- **Format dependence:** an unasserted gitlink hashes the SHA-1 (`0x01`) or SHA-256 (`0x03`) OID. The same logical commit therefore has different b31 IDs in its two `compatObjectFormat` forms. The "Git-hash-free" / "100% parity" claim (canonical.rs ~543–546) holds only for gitlink-free trees or fully asserted maps.
- **Fix:** make migration deterministic with an explicit `--submodules=none|require` policy that fails rather than silently mixing. Document the gitlink exception to format parity.

### 5. MEDIUM — submodule problems hard-fail stamping of the superproject
- **Where:** `src/chain/hash.rs` ~222–231; `src/chain/stamp.rs` ~164–178 and ~138–140.
- **Submodule errors:** only `Incomplete` and `ShallowBoundary` are tolerated. Any `Malformed`/`Mismatch` in a third-party submodule's history aborts stamping of every superproject commit that references it. A missing gitlink commit (not fetched; common for historical commits during migrate) does the same if `ChainError::store` classifies it as anything else — confirm.
- **Prior `g=` records:** a commit carrying a record that names its tree with `g=` entries cannot be restamped unless that submodule is checked out and re-verifiable ("cannot reverify submodule"). Failing closed is right, but migrate needs a skip-and-report path.
- **Ambiguous records:** `prior.is_ambiguous()` returns `Incomplete` permanently, even though the stamper is about to replace all `bolt-links b31` records with a fresh measurement.
- **Fix:** have migrate collect these per commit and continue. Allow restamp of ambiguous commits when every named `g=` is re-measured.

### 6. MEDIUM — refname pin heuristics reject ordinary ref names
- **Where:** `src/hex.rs` ~180–191 (`looks_like_b3_pin`), ~156–178, ~245–285.
- **Triggers, all `Err`:**
  - `refs/heads/b3-20260401` — the test only covers `b31-20260401`.
  - `refs/heads/feat/b3-crockford52` and `refs/heads/b3-migration2` — 8+ alphanumerics with one digit.
  - `refs/heads/release-b3-migration2` — reported as "misplaced pin".
  - `refs/heads/blake3-deadbeef`.
- **Impact:** if this runs over all refs in push/verify hooks, legitimate branches are blocked.
- **Fix:** hard-fail only when the token follows `+`, or when the payload is plausibly digest-length (e.g. ≥ 40 characters, or exactly 52/64). Add those names to the "must NOT be rejected" test.

### 7. MEDIUM — the version nibble is not bound to anything for tree digests
- **Where:** `src/chain/hash.rs` ~329, `src/chain/links.rs` ~533, `src/chain/stamp.rs` ~180 (`B31Digest::from_bytes(tree_bytes)`); `src/hex.rs` `TreeDigestPin`.
- **Defect:** trees and blobs are hashed under the same `CTX_DIR`/`CTX_FILE` in all profiles. For any tree without asserted gitlinks, `blake3:<hex>`, `b3:…0|g` and `b3:…1|h` are three spellings of the same 32 bytes.
- **Impact:** flipping char #52 of a `Bolt-Tree:` value produces a valid pin of the other profile with no recomputation. The "profiles can never silently cross slots" doc is false for trees, and string-level allowlists or dedup across profiles will misbehave.
- **Related:** H1 and H3 gitlink assertions share tag `0x02` (`GitlinkLookup::H3` → `GitlinkTargetOid::Blake3`). That is frozen, but it is the same class of cross-slot aliasing.
- **Fix:** in tag verification, require the `Bolt-Tree` nibble/profile to equal the commit pin's profile. Document that tree/blob digests are profile-independent.

### 8. LOW — unhashed channels in b31; canonicalizer relies on the parser for misplaced `tree`/`parent`
- **Where:** `src/canonical.rs` ~150–175, ~533–535.
- **Unhashed data:** b31 drops whole header blocks, including continuation lines, for `bolt-links <any-token>`, `gpgsig-<anything> `, and `mergetag`. Arbitrary data can ride in a commit without changing its `b3:` ID. A pin does not protect merge-tag signatures: a twin commit with a swapped or stripped `mergetag` has the same b31.
- **Fake signature header:** `gpgsig-foo x` makes `has_gpgsig_header` true, so the stamper returns `SkippedSigned`.
- **Misplaced headers:** `tree `/`parent ` are stripped anywhere in the header, e.g. `parent X` after `author`, or `tree T\n junk`. Safe only if `parse_commit_tree_and_parents_oid` matches Git exactly (leading parents only) or rejects such commits — confirm.
- **Fix:** document in the SPEC security section. Reject non-leading `tree`/`parent` in the parser.

### 9. LOW — canonical collision for body-less root commits
- **Where:** `src/canonical.rs` ~590–594.
- **Defect:** with no `\n\n`, no kept headers and no parents, the trailing LF is not popped. Raw `tree T` and `tree T\n` (and `tree T\ngpgsig x` with or without a trailing newline) all canonicalize to `tree <hex>\n`.
- **Impact:** degenerate commits only; frozen for H1/H3.
- **Fix:** for b31, reject commits lacking `author`/`committer` in the parser, or state the rule in the SPEC with a KAT.

### 10. LOW — prefix decoding is inconsistent across versions
- **Where:** `src/base32.rs` 157–165.
- **Defect:** a full 52-character v0 ID errors ("b3 format version 0 (pre-6.0…)"), while its 51-character prefix is accepted and searched as b31. Prefixes of 51 characters or fewer are version-blind.
- **Fix:** document that prefixes select b31 only. For a 52-character v0 input, return a distinct "frozen v0 ID, use …" error; never search the b31 index.

### 11. LOW — `decode_crockford_32_version` panics or misreports for `expected ≥ 16`
- **Where:** `src/base32.rs` 130–131.
- **Defect:** `CROCKFORD_ALPHABET[expected as usize]` is out of bounds for `expected ≥ 32`, and prints the wrong characters for 16–31. This is a public function.
- **Fix:** return `Err` at the top when `expected >= 16`.

### 12. LOW (confirm) — replay replaces the hook cache with `DigestCache::memory_only()`
- **Where:** `src/chain/stamp.rs` ~104–108.
- **Defect:** after a replay, `coverage_trial`, the frontier state and storage scope are gone. Later `cache.write_stamp` (in `stamp_commit_in_cache`) and `cache.persist_stamp()` (in `add_blake3_headers_to_commit`) run against a different kind of cache than the caller created.
- **Fix:** reset the cache in place, preserving mode flags, or return a "replayed" marker so the caller skips persist.

### 13. LOW — user-facing and documentation drift
- **Where:** `src/chain/stamp.rs` ~170.
- **Defect:** the error prints `b31:<52>`, a spelling no parser accepts. `Claim::check` correctly uses `b3:`.
- **Stale comments:** "legacy frozen v3 `b3-` prefix" (hex.rs ~262), "new v3 candidate" (stamp.rs ~82), "v3 link-coverage" (links.rs ~222).
- **Fix:** correct the strings.

## Checked and found correct
- **Encode/decode:** bit packing is MSB-first, with no `u16` overflow. Exactly 32 bytes come out, and the nibble sits in the low 4 bits of char #52. The mapping is a true bijection onto all 32^52 strings, and string order equals (digest, version) order.
- **Version dispatch:** versions 2–15 are rejected in `decode_b3_commit_pin`, `decode_b3_tree_pin` and `B31Digest::from_crockford`. A `bolt-links b31` record containing v0 digests is rejected.
- **Refname parsing:** a v0 and a v1 pin of the same bytes in one refname conflict. No string-slicing panics.
- **`parse_line`:** strict on field order, empty fields, trailing CR and `g=` ordering.
- **Tree walk:** the unmatched-`g=` check holds across `local_trees` reuse, and depth and cycle limits are enforced.
- **Submodule containment:** non-symlink directory, `.git` pointer and `commondir` are checked before open, and the resolved dirs re-checked after. Only a local-race TOCTOU remains.

## Summary list
1. HIGH — `byte_id()` collision between B31 and H1 (`canonical.rs` ~66).
2. HIGH — the b31 stamp alters H1/H3 of rewritten commits and deletes v3/H1 evidence (`canonical.rs` ~575, `stamp.rs` 13).
3. MEDIUM — `retain_unresolved` discharges claims unchecked (`links.rs` ~497).
4. MEDIUM — b31 IDs depend on worktree and object format when gitlinks exist (`hash.rs` ~212, ~375).
5. MEDIUM — submodule, prior-`g=` and ambiguity errors hard-fail stamp/migrate (`hash.rs` ~222, `stamp.rs` ~138, ~164).
6. MEDIUM — refname heuristics reject normal branches such as `b3-20260401` (`hex.rs` ~180).
7. MEDIUM — the tree-digest version nibble is unauthenticated across H1/v0/v1 (`hash.rs` ~329, `hex.rs`).
8. LOW — unhashed header channels; parser reliance for stray `tree`/`parent` (`canonical.rs` ~150, ~533).
9. LOW — body-less root canonical collision (`canonical.rs` ~590).
10. LOW — prefix decode inconsistent between v0 and v1 (`base32.rs` 162).
11. LOW — panic or wrong message for `expected ≥ 16` (`base32.rs` 130).
12. LOW — replay swaps the hook cache for a memory-only one (`stamp.rs` ~104).
13. LOW — `b31:` in an error string and stale v3 comments.