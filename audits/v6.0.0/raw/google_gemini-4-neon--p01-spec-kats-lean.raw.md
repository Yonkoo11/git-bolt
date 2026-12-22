### Partition Audit: `p01-spec-kats-lean`

Reviewed: `SPEC.md`, `LEGACY.md`, `vectors/b31-kats.json`, and `lean/GitBolt/Canonical.lean`.
All Base32 encodings, version nibbles, binary header layouts (`GBIX` v3, `GBNB` v3, `GBWF` v2), canonical tree/commit framing, and `pins.lock` v4 syntax in `vectors/b31-kats.json` are structurally consistent with `SPEC.md`. However, there are several concrete specification ambiguities, missing normative validation rules, and a Lean-to-spec mismatch that should be fixed before freezing `v6.0.0`.

---

#### `P01-01` — High: Ambiguous gitlink `g=` provenance and non-transitive Notebook caching note in `SPEC.md §3.2`
- **Location:** `SPEC.md`, §3.2 "Trees" (lines 68–73, 78)
  > - Gitlink (`160000`) with NO `b31` assertion for `oid` in the commit's `bolt-links b31` `g=` map:
  >   - SHA-1 OID: `<mode-ascii> <name-bytes>\0\x01<oid[20]>`
  >   - SHA-256 OID: `<mode-ascii> <name-bytes>\0\x03<oid[32]>`
  > - Gitlink (`160000`) WITH a `b31` assertion `d` in the commit's `bolt-links b31` `g=` map (or verified locally from the submodule commit):
  >   - `<mode-ascii> <name-bytes>\0\x04<d[32]>`
  > ...
  > Note on Local Notebook caching: the Notebook stores `H_tree(T, ∅)` (pure Git tree content without gitlink `g=` assertions). Whenever a tree contains a `160000` gitlink and a `b31` `g=` assertion applies, the digest is computed with that assertion map `G` and does not overwrite the `G = ∅` tree row.
- **Concrete Failure Mode:**
  1. **Non-deterministic `H_tree`/`H_commit` across clones:** The two gitlink bullets overlap whenever an existing commit contains a `160000` gitlink, has **no** `bolt-links b31` `g=` assertion for that OID, and the submodule happens to be checked out locally. A cold implementation following `"(or verified locally from the submodule commit)"` will hash `\x04<d[32]>` when the submodule is checked out locally and `\x01<oid[20]>` / `\x03<oid[32]>` on a bare clone, producing different `H_tree` and `H_commit` digests for the same commit (and contradicting §5.2 item 6, which states `G = ∅` when `bolt-links b31` `g=` assertions are absent).
  2. **Transitive Notebook poisoning:** If a root tree `T` has no *direct* `160000` entry, but contains a `40000` subtree that contains a `160000` gitlink with an active `g=` assertion, then `H_tree(T, G) ≠ H_tree(T, ∅)`. An implementer following `"Whenever a tree contains a 160000 gitlink"` literally (checking direct entries only) will overwrite `T`'s `H_tree(T, ∅)` row in the Notebook with `H_tree(T, G)`, causing false exit-`2` Notebook conflicts on subsequent `G = ∅` checks.
- **Minimal Defensive Fix:**
  1. State explicitly that during digest computation/verification of an existing commit, `G` is populated **exclusively** from the commit's `bolt-links b31` `g=` assertions (or `∅` when absent); local submodule computation is only used when *authoring* a new `bolt-links b31` header or when validating existing `g=` assertions under `--verify-submodules`.
  2. Change the Notebook note to `"Whenever a tree (directly or transitively through any subtree) contains a 160000 gitlink to which a b31 g= assertion applies..."`.

---

#### `P01-02` — Medium: `lean/GitBolt/Canonical.lean` over-strips `gpgsig-*` headers vs `SPEC.md §3.3` and overclaims `bolt-links` invariance on gitlink commits
- **Location:** `lean/GitBolt/Canonical.lean`, `isStrippedB31` (lines 134–137) and `canonical_b31_invariant_under_bolt_links` (lines 169–179)
  ```lean
  def isStrippedB31 (h : Header) : Bool :=
    h.name ∈ ["tree", "parent", "mergetag", "bolt-tree", "bolt-parent", "bolt-gitlink",
              "bolt-links", "signet-tree", "signet-parent", "gpgsig"]
      || h.name.startsWith "gpgsig-"
  ```
  ```lean
  /-- Corollary: any `bolt-links` header (including unknown future algorithm tokens)
  never changes a commit's `b31` digest. -/
  theorem canonical_b31_invariant_under_bolt_links
  ```
- **Concrete Failure Mode:**
  1. `SPEC.md §3.3` strips `gpgsig `, `gpgsig-sha256 `, or `gpgsig-<[a-z0-9-]+> ` (requiring a non-empty suffix restricted to lowercase ASCII `[a-z0-9-]`). `h.name.startsWith "gpgsig-"` in Lean returns `true` for `gpgsig-` (empty suffix), `gpgsig-SHA256` (uppercase), and `gpgsig-foo_bar` (underscore/punctuation), so the Lean model proves stripping invariance for headers that `SPEC.md §3.3` retains in canonical bytes.
  2. `canonical_b31_invariant_under_bolt_links` holds `treeB31` fixed as a parameter, whereas under `SPEC.md §3.2`, adding or changing `g=` entries inside `bolt-links b31` changes `H_tree(T, G)` (switching tag `0x01`/`0x03` to `0x04<d>`) and therefore *does* change a gitlink-bearing commit's `b31` digest.
  3. Section references in `Canonical.lean` (`SPEC §0.2`, `§2`, `§2.3`, `§2.3.5`, `§5.1`) are stale pre-6.0 numbers that no longer correspond to `SPEC.md`.
- **Minimal Defensive Fix:**
  1. Restrict the `"gpgsig-"` branch of `isStrippedB31` to check that the suffix after `"gpgsig-"` is non-empty and every character satisfies `('a' ≤ c ∧ c ≤ 'z') ∨ ('0' ≤ c ∧ c ≤ '9') ∨ c == '-'`.
  2. Qualify `canonical_b31_invariant_under_bolt_links`'s docstring as holding for fixed `treeB31` (all gitlink-free commits, and all `bolt-links` headers that do not alter the `g=` map), and update the stale section citations to `SPEC.md §3.3` / `LEGACY.md`.

---

#### `P01-03` — Medium: `SPEC.md §3.3` omits trailing-LF line-splitting semantics and `tree`/`parent` validation rules (digest divergence on bodyless commits)
- **Location:** `SPEC.md`, §3.3 "Commits (`git-bolt-b31`)" (lines 80–97)
  > Given raw commit bytes `raw`, split at the first `\n\n` into `(header_bytes, body_opt)` (where `body_opt` is `Some(body_bytes)` iff `\n\n` appears in `raw`). Partition `header_bytes` on `\n` into logical header blocks: each opening line not starting with ASCII space (`0x20`) plus all immediately following lines starting with `0x20`...
  > 4. If `body_opt = Some(body_bytes)`: emit `\n` followed by `body_bytes`.
  >    If `body_opt = None` and (at least one header block was kept OR there was at least one parent): remove the single final `\n` so the canonical output has no extra trailing LF.
- **Concrete Failure Mode:**
  1. Consider a bodyless commit whose `raw` ends with a single `\n` (e.g., `"tree <oid>\nauthor ...\n"`, no `\n\n`). Raw delimiter splitting (`split(b'\n')`) produces a trailing empty line `b""`, which becomes a retained block `[b""]` emitting an extra `\n` that Step 4 then removes — yielding `"tree <H>\nauthor ...\n"`. By contrast, an implementer using `lines()` / `splitlines()` drops the trailing empty line, causing Step 4 to strip the `\n` after `author ...` — yielding `"tree <H>\nauthor ..."` and a **different commit digest**. (`vectors/b31-kats.json` only tests `commit_no_body_kat` *without* a trailing `\n`, so this divergence is not caught by the KATs.)
  2. Step 3 says `"opening line matches"` rather than `"starts with"` (prefix match) for `tree `, `parent `, `mergetag `, `gpgsig-<[a-z0-9-]+> `, etc. (only `bolt-links` is exact-or-prefix).
  3. §3.3 does not state that raw `tree` must appear exactly once, that `tree`/`parent` native OIDs must be exact-length lowercase hex without continuation lines, or that `<H_tree_lower_hex>` / `<H_parent_lower_hex>` are 64 lowercase hex chars.
- **Minimal Defensive Fix:**
  Specify raw delimiter splitting on `0x0a` (explicitly preserving a trailing empty element when `header_bytes` ends with `\n`, NOT `lines()`/`splitlines()`), add a bodyless-with-trailing-LF KAT to `vectors/b31-kats.json`, change Step 3 `"matches"` to `"starts with"` (except exact `"bolt-links"`), and state the `tree`/`parent` parsing and 64-hex formatting rules explicitly.

---

#### `P01-04` — Medium: Multi-record, malformed-record, and commit-header mismatch rules for `bolt-links b31` are unspecified in `SPEC.md §4`
- **Location:** `SPEC.md`, §4 "Commit Header Wire Format (`bolt-links b31`)" (lines 99–111)
  > - A single record MUST NOT reuse `t`'s OID as a parent or gitlink, MUST NOT assign conflicting digests to duplicate parents, and MUST NOT disagree between a parent and gitlink sharing one OID.
  > - Verification checks `t` against `H_tree(commit_tree, g_map)`, every `p` against its parent's computed `b31` commit digest (disagreement exits `2`), and warns/fails if gitlink `g=` entries exist that are unverifiable without `--verify-submodules` or disagree with checked-out submodules.
- **Concrete Failure Mode:**
  Two independent implementations can diverge on crafted commits because §4 leaves the following unspecified:
  1. **Multiple `bolt-links b31` lines for the same object format:** Whether multiple native-format `bolt-links b31` lines are rejected, merged, or reconciled — and if two lines carry different `g=` maps, which `g_map` defines `H_tree(commit_tree, g_map)`.
  2. **Malformed `bolt-links b31` lines:** Whether a syntactically invalid `bolt-links b31` line (continuation line, trailing/double spaces, `v0`/`v2` digest, unsorted/duplicate `g=`) fails closed (and with exit `1` vs `2`) or is skipped.
  3. **Structural mismatches against the commit's `tree` and `parent` headers:** Whether `t=<oid>` must equal the commit's `tree` OID, whether `p=` must cover every native parent (and in what order), and how an unused `g=` OID (not present in the commit's tree) is handled.
- **Minimal Defensive Fix:**
  Document the exact normative rules in §4 for: (a) single vs multiple `bolt-links b31` records per object format (and cross-record reconciliation/rejection), (b) fail-closed exit code on malformed `bolt-links b31` headers, and (c) validation of `t=` against `tree`, `p=` completeness/ordering against `parent` headers, and `g=` membership.

---

#### `P01-05` — Medium: Missing normative validation invariants across `SPEC.md` §3.2 (trees), §6 (`GBIX` v3), §7 (`pins.lock` v4), and §8 (`GBNB` v3 / `GBWF` v2)
- **Location:** `SPEC.md`, §3.2 (lines 59–64), §6 (lines 132–141), §7 (lines 143–153), §8.1–§8.2 (lines 155–170)
- **Concrete Failure Mode:**
  1. **§3.2 Trees:** Omits rejection of invalid entry names (`""`, `.`, `..`, names containing `/`), trailing bytes, and duplicate raw names. Notably, a blob `"foo"` and subtree `"foo"` have distinct Git sort keys (`"foo" < "foo/"`), so sort-key validation alone fails to reject duplicate entry names.
  2. **§6 `GBIX` v3:** Requires `digest[0] == shard_byte`, but never requires `shard_byte` to equal the shard tree entry filename `<00..ff>`, nor `oid_len` to match the repo's native object format, nor `(blob_len - 8) % (32 + oid_len) == 0`.
  3. **§7 `pins.lock` v4:** Specifies lexicographic sorting by `(repo, oid)` without stating whether duplicate `(repo, oid)` rows (e.g., conflicting digests or both `tree` and `commit` scopes) must be rejected, or whether blank/comment lines and CRLF are rejected.
  4. **§8.1 `GBNB` v3 & §8.2 `GBWF` v2:** Does not specify the `GBNB` v3 row sort/uniqueness key (`(oid, kind)` vs `oid` — critical because `kind = 3` (`commit`) and `kind = 4` (`legacy_h1_commit`) can legitimately share one `oid`), does not require `oid[0] == shard_filename_byte`, does not require rejecting non-zero `flags`/`reserved` bytes on read, and does not state whether empty `GBNB` shards or empty `GBWF` frames (`n1 == 0 && n256 == 0`) are valid or rejected.
- **Minimal Defensive Fix:**
  Add these exact validation invariants to §3.2, §6, §7, and §8.1–§8.2 so two independent parsers accept and reject the exact same byte sequences.

---

#### `P01-06` — Medium: `SPEC.md §5.2` underspecifies `Bolt-Tree:` gitlink profile scoping and annotated tag header/trailer validation
- **Location:** `SPEC.md`, §5.1–§5.2 (lines 115–130)
  > 4. Signed tag header `tag <inner>` MUST match the bare refname under `refs/tags/`.
  > ...
  > 6. `Bolt-Tree:` on a commit with gitlinks evaluates `H_tree(commit_tree, g_map)` using the commit's `bolt-links b31` `g=` assertions (or `G = ∅` when absent).
- **Concrete Failure Mode:**
  1. Item 3 permits `v1` (`b31`), read-only `v0` (`blake3-v3`), and legacy `blake3:` (`H1`) in `Bolt-Tree:` trailers, yet item 6 unconditionally instructs evaluating `H_tree(commit_tree, g_map)` using `bolt-links b31` `g=` assertions (tag `0x04`). Applying item 6 to a frozen `v0` or legacy `H1` `Bolt-Tree:` trailer on a commit with gitlinks (whose tree digest used `blake3-v3`/`bolt-gitlink` tag `0x02`, per `LEGACY.md`) will compute the wrong tree digest and fail verification with exit `2`.
  2. Item 4 restricts the `tag <inner>` refname-binding check to `"Signed tag header"`, whereas unsigned annotated anchor tags are equally vulnerable to tag-rename spoofing if `tag <inner>` is not checked.
  3. §5.2 does not specify trailer key case-sensitivity, paragraph separator rules (empty line vs whitespace-only line), or fail-closed exit code when a malformed `Bolt-Tree:`/`Bolt-Commit:` line appears in the trailing paragraph; §5.1 does not clarify whether short malformed `+b3-<len < 40>` suffixes (e.g., `v1.0+b3-bad`) fail closed or are treated as non-pins.
- **Minimal Defensive Fix:**
  Scope item 6 to `b31` (`v1`) `Bolt-Tree:` trailers (noting `v0`/`H1` trailers use their respective `LEGACY.md` `0x02` gitlink rules), apply item 4 to all annotated anchor tags, and explicitly state trailer key matching, paragraph splitting, and malformed `+b3-`/trailer fail-closed rules.

---

#### `P01-07` — Low: Direct terminology contradiction in `SPEC.md §10` listing `v1` as a pre-`b31` tag format
- **Location:** `SPEC.md`, §10 "Migration Bridge (`6.0.0` → `7.0.0`)" (line 178)
  > `git bolt migrate [<repo>...]` ... lists pre-`b31` tags (`v1`/`v0`/`h1`), and prints upgrade commands for `# git-bolt-pins-v2`/`v3`.
- **Concrete Failure Mode:**
  Throughout `SPEC.md` (§2.1, §4, §5.1, §7, §10 line 177), `v1` refers to canonical `6.0.0+` `b31` (`b3` version nibble `1`), while pre-`b31` formats are `v0` (`blake3-v3`) and `h1` (`blake3:` / `git-bolt-blake3-v1`). Listing `v1` alongside `v0` and `h1` as `"pre-b31 tags (v1/v0/h1)"` directly contradicts §2.1 and risks misclassifying canonical `b31` tags as legacy tags.
- **Minimal Defensive Fix:**
  Change `lists pre-b31 tags (v1/v0/h1)` to `lists pre-b31 tags (v0/h1)` (or `(b3 v0 / blake3 H1)`).

---

### Partition Verdict
**`FIX_FIRST`** — `vectors/b31-kats.json` and `LEGACY.md` are solid, but the gitlink `g=` provenance ambiguity in `SPEC.md §3.2`, the `isStrippedB31` mismatch in `lean/GitBolt/Canonical.lean`, and the cold-implementability gaps in `SPEC.md §3.3`/`§4`/`§5.2`/`§6`/`§7`/`§8`/`§10` should be resolved before tagging `v6.0.0`.