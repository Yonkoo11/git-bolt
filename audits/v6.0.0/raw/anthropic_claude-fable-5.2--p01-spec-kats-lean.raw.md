# Audit of partition `p01-spec-kats-lean` (git-bolt v6.0.0)

**Verdict: FIX_FIRST.** I found 11 concrete defects (2 High, 6 Medium, 3 Low), all in the specification, KATs and Lean model.

**Scope limits.** No Rust source is in this partition, so wherever a finding depends on what the code does, I say so. Treat S-01 as BLOCK if the Rust exits `0` on unverified `g=` assertions.

**What I checked by hand.**
- Every `hex`↔`b3` pair in `vectors/b31-kats.json` re-encodes correctly: the ramp v0/v1/v15 strings and the blob, commit, tree and gitlink digests.
- The `GBIX`, `GBNB` and `GBWF` byte layouts match SPEC §6 and §8.
- The commit raw and canonical KATs decode consistently with §3.3, and the SHA-256 mergetag shape matches stock Git's tag conversion.
- I did not recompute any BLAKE3 output or checksum.

---

## S-01 — High — Asserted gitlinks (`0x04`) drop the native OID, and unverified `g=` is only "warns/fails"

**Location:** `SPEC.md` §3.2 and §4.
> `Gitlink (160000) WITH a b31 assertion d … <mode-ascii> <name-bytes>\0\x04<d[32]>`
> `…and warns/fails if gitlink g= entries exist that are unverifiable without --verify-submodules or disagree with checked-out submodules.`

**Failure mode:**
1. Honest commit A has a gitlink to X and the header `g=X:d`. Its ID is published as `v1+b3-<ID>`.
2. The attacker builds commit B, identical except the gitlink points to malicious Y, with header `g=Y:d` (same `d`, falsely asserted).
3. The tree entry is `…\0\x04 d` in both commits, and `bolt-links` is stripped from the canonical commit, so `H_tree` and `H_commit` are byte-identical for A and B.
4. B's own `t=` check passes because it is self-consistent. Without the submodule objects the only signal is "warns/fails".
5. If that is a warning with exit `0`, a digest pin verifies for a commit whose submodule pointer is attacker-chosen.

The spec leaves the security-deciding outcome ambiguous. Unasserted gitlinks at least bind the OID; asserted ones bind nothing checkable by default.

**Fix:** Replace "warns/fails" with a normative rule. Any `g=` entry not verified against the submodule commit's computed `b31` digest MUST yield exit `1` unless the user passes an explicit opt-out; a mismatch MUST yield exit `2`. Add a KAT pair (same `d`, different gitlink OID) documenting that the digest alone does not bind the OID.

---

## S-02 — High — Tree digest depends on local checkout state

**Location:** `SPEC.md` §3.2, against §5.2 item 6.
> `…WITH a b31 assertion d in the commit's bolt-links b31 g= map (or verified locally from the submodule commit)`
> `…using the commit's bolt-links b31 g= assertions (or G = ∅ when absent)`

**Failure mode:** A commit has a gitlink and no `g=` entry. Machine 1 has the submodule checked out, so the parenthetical applies and it emits `0x04‖d`. Machine 2 (CI, no submodules) emits `0x01‖oid`. The same Git object gets two different `b31` IDs, so a tag that verifies on one machine exits `2` on the other. The same gitlink also satisfies the "NO assertion" bullet, so §3.2 contradicts itself, and it contradicts §5.2 item 6.

**Fix:** Delete the parenthetical. `G` is exclusively the `g=` map of the commit's own `bolt-links b31` record, or `∅`. Local submodule state may only verify an assertion, or feed a writer producing a new header. Say explicitly that §3.3 step 1 uses this `G`.

---

## S-03 — Medium — No structural rules for `tree`/`parent` blocks

**Location:** `SPEC.md` §3.3 steps 2–3.
> `For each native parent in raw commit order` … `omitting any block whose opening line matches: tree , parent , …`

**Failure mode:** The raw commit is `tree T\nauthor A\ncommitter C\nparent P\n\nmsg`.
- An implementation that scans all blocks emits `parent H(P)` and walks to P.
- An implementation that follows Git (parents only directly after `tree`) emits no parent and silently drops the line.

The two produce different digests. In the second, the dropped line is not covered by the ID at all. The same applies to a duplicate `tree ` block, a missing `tree`, and continuation lines under `tree`/`parent` (`tree T\n junk` is omitted whole, so the junk is unhashed).

**Fix:** Require that block 1 is exactly `tree <oid>` with no continuation, followed by zero or more consecutive single-line `parent <oid>` blocks. Any other block starting with `tree ` or `parent `, or a malformed OID, is exit `1`. Add negative KATs.

---

## S-04 — Medium — No-body and empty-block rules are ambiguous and non-injective

**Location:** `SPEC.md` §3.3 steps 3–4.
> `Each remaining header block joined with \n, followed by \n` … `remove the single final \n`

**Failure mode:**
1. **Trailing empty segment.** The spec does not say whether the empty segment after a final `\n` is a block. A comment in the Lean file ("the split yields a final empty line that is copied as one blank line") says it is. For `tree T\nauthor A\ncommitter C\n` with no blank line, that reading gives `…committer C\n`. A `lines()`-style implementation gives `…committer C`, which also collides with the unterminated shape in `commit_no_body_kat`.
2. **Zero kept blocks.** Read literally, "followed by `\n`" emits a stray LF when no blocks are kept. For `tree T\n\nmsg` that gives `tree H\n\n\nmsg`.
3. **Collision.** Under either reading, `tree T` and `tree T\n` (no parents, no other headers, no body) both canonicalise to `tree H\n`. Two distinct objects share one `b31` ID.

No KAT covers any of these.

**Fix:** State that the split retains a final empty segment as a kept block and that nothing is emitted when no blocks are kept. Make the degenerate case injective, or reject commits without `author`/`committer` with exit `1`. Add KATs for LF-terminated no-body, parent-only no-body, and zero-kept-headers with a body.

---

## S-05 — Medium — `bolt-links b31` record is not bound to the commit it sits in

**Location:** `SPEC.md` §4.
> `Verification checks t against H_tree(commit_tree, g_map), every p against its parent's computed b31 commit digest…`
> `…git-bolt matches the commit's native format records when present…`

**Failure mode — the spec leaves these undefined:**
- Whether `t=`'s OID must equal the commit's tree OID.
- Whether every parent needs a `p=`, in order, and what happens to a `p=` naming a non-parent.
- Which `G` applies when a commit carries two `b31` records ("records" is plural).
- Whether a `g=` OID that is not a gitlink in the tree is an error.
- Whether a malformed `b31` record (for example a v0 digest) is skipped or exits `1`.
- What happens when the record's format token differs from the repository format. In a compat-mapped SHA-256 view the `sha1`-keyed `g=` map cannot match SHA-256 gitlink OIDs, so the entry falls back to `0x03‖oid`. That contradicts "preserves the exact same `b31` digest whenever gitlinks are … asserted via `g=`".

Each of these changes either `H_tree` or accept/reject between implementations.

**Fix:** Specify:
- at most one `b31` record per native format; duplicates exit `1`;
- `t` OID equals the commit tree OID;
- the `p=` list equals the parent list, one-to-one and in order;
- every `g=` OID must occur as a gitlink in the tree;
- a malformed `b31` record exits `1` and is never skipped;
- an exact procedure for foreign-format records, or drop the cross-format `g=` parity claim.

---

## S-06 — Medium — Lean `b31` model disagrees with SPEC and KAT, and its theorems overclaim

**Location:** `lean/GitBolt/Canonical.lean`, `isStrippedB31`, `canonicalCommitB31`, `canonical_b31_invariant_under_bolt_links`.
> `|| h.name.startsWith "gpgsig-"`
> `| none => base`

**Failure mode:**
1. **Wider strip set.** SPEC strips `gpgsig-<[a-z0-9-]+> ` only. Lean strips any name starting with `gpgsig-`, including `gpgsig-` with an empty suffix, `gpgsig-SHA256` and `gpgsig-x_y`. The invariance theorem is therefore proved for headers the spec hashes.
2. **Trailing space.** SPEC matches `mergetag `, `gpgsig ` and so on with a trailing space, and allows an exact match only for `bolt-links`. Lean matches by `name`, so a bare `mergetag` or `gpgsig` line is stripped in Lean and kept by SPEC.
3. **No-body case.** `none => base` always ends in `\n`. `commit_no_body_kat.canonical_hex` has no trailing `0a`. The b31 section dropped the v1 section's "outside this model" caveat, so the only no-body KAT contradicts the model as stated.
4. **`bolt-links` theorem.** "Never changes a commit's `b31` digest" holds only because `treeB31` is a free parameter. Per §3.2, inserting `bolt-links b31 … g=` changes `H_tree` and therefore the digest.
5. **Stale references.** The file header cites `SPEC §2.3/§5.1/§0.2/§2.3.5`, which no longer exist in `SPEC.md`. The doc also says "all `bolt-*` / `signet-*`" while the list is specific.

**Fix:**
- Define stripping as a predicate on the opening line that mirrors the SPEC patterns.
- Model step 4, or restate the scope caveat and exclude the KAT shape.
- Weaken the `bolt-links` theorem to "canonical bytes for fixed tree digest", plus a lemma limited to records with empty `g=`.
- Repoint the citations to `LEGACY.md` and `SPEC.md §3.3`.

---

## S-07 — Medium — `GBNB`/`GBWF`/`GBIX` validation gaps and a repair loophole

**Location:** `SPEC.md` §8.1, §8.2, §6.
> `doctor --repair refuses to silently re-MAC a full-length checksum-failed shard`

**Failure mode:**
1. **Repair loophole.** "Full-length" implies that a truncated or short shard may be salvaged and re-sealed. Its rows were never covered by a checked trailer, so flipped bits get a fresh valid checksum. That later surfaces as a false exit `2`, which is exactly what the checksum exists to prevent.
2. **No length equation.** Nothing requires `len == 32 + 53·n1 + 65·n256 + 32` with checked arithmetic on the `u64` counts, or forbids trailing bytes. WAL `u32` counts have no cap, unlike the 64 MiB `GBIX` cap.
3. **Shard not bound.** `GBNB` has no shard byte and no rule that every row's `oid[0]` equals the file name. A valid `11.nb` copied to `22.nb` passes the checksum and reads as "absent".
4. **Sort key undefined.** "Sorted unique" does not say whether the key is `oid`, `(oid, kind)` or the whole row. It is therefore undefined whether two rows with the same `(oid, kind)` and different digests are exit `3` (invalid file) or exit `2` (conflict).
5. **Kind 4 in a `b31` shard.** `kind = 4` (`legacy_h1_commit`) is allowed, while §10 says only blob and tree digests are merged and that 6.x writes `b31` exclusively.
6. **`GBIX` cross-checks missing.** Nothing requires the header `shard_byte` to equal the tree entry name, `oid_len` to equal the repository format, or `(len − 8) % row == 0`.

**Fix:**
- Any shard failing length or checksum validation is never re-sealed. It is quarantined and rebuilt from Git objects.
- Add the exact length equation and count caps.
- Require `oid[0] == file shard` for every row.
- Define the key as `(oid, kind)`, strictly ascending. Duplicates exit `3`.
- State whether kind 4 is legal in 6.x.
- Add the three `GBIX` cross-checks.

---

## S-08 — Medium — Pin-like tag-name heuristic has fail-open gaps

**Location:** `SPEC.md` §5.1.
> `malformed pin-like suffixes (exact 52-char b3-<52> or >= 40 non-hyphenated alnum after b3-) fail closed`

**Failure mode:** The rule does not say whether the marker is `+b3-` or bare `b3-`, or where it may occur. As written, these are ordinary unpinned names:
- `v1.0+b3-<39 chars>` (a truncated pin);
- `v1.0+b3-<26>-<26>` (a hyphenated pin);
- `v1.0+b3-<52>-rc1` (suffix handling is undefined).

They look pinned to a human and get no digest check. The rule can also catch unrelated refs such as `web3-<40 hex>`, depending on the reading.

**Fix:** In `refs/tags/*`, any name containing `+b3-` MUST be exactly `<prefix>+b3-<52 valid chars>` at end of name, otherwise exit `1`. Apply the ≥40 heuristic only to a bare `b3-` at the start of a path component, and say so. Add positive and negative name vectors.

---

## S-09 — Low — KATs cannot exercise tree parsing and include an impossible tree

**Location:** `vectors/b31-kats.json`, `multi_entry_tree_kat`, `gitlink_tree_b31`, `b3_invalid_samples`.

**Failure mode:**
- The tree KATs give only `canonical_hex`, with no raw Git tree and no `G`. Mode validation, sort validation, recursion and `g=` application are therefore untested; the KAT only tests BLAKE3 over supplied bytes.
- `multi_entry_tree_kat` mixes a 20-byte `0x01` gitlink and a 32-byte `0x03` gitlink in one tree. No Git tree can contain both.
- The invalid samples carry no expected error class or exit code, and omit hyphen, `=`, length 53 and non-ASCII.
- `gbnb_v3` and `gbwf_v2` have no SHA-256 row and no multi-row ordering case.

**Fix:** Add `raw_tree_hex`, `object_format` and `g_map` inputs. Split the mixed tree into one SHA-1 tree and one SHA-256 tree. Add `expected_exit` to each invalid sample. Add the edge KATs listed in S-03, S-04 and S-06.

---

## S-10 — Low — Trailer parsing is underspecified and differs from Git

**Location:** `SPEC.md` §5.2 items 1–5.
> `Truncate body bytes at the first line beginning with -----BEGIN PGP SIGNATURE-----…`

**Failure mode:**
- Git's `parse_signed_buffer` uses the *last* armor-start line. A signed message that quotes an armor line as prose before its real trailer block has its `Bolt-Commit:` silently ignored. The result is "nothing stated" rather than verified or failed.
- These are undefined: what counts as a blank line (a whitespace-only or `\r`-only line), key case, spacing after the colon, whether non-trailer lines may share the paragraph, whether item 4 applies to unsigned annotated tags, and the exit codes for duplicate trailers or a profile mismatch.

**Fix:** Either adopt Git's last-marker rule, or exit `1` if any `Bolt-*:` line appears after the truncation point. Define blank line, exact key bytes and exit codes.

---

## S-11 — Low — Terminology, exit-code and legacy-spec gaps

**Location and failure mode:**
- **`SPEC.md` §10:** `lists pre-b31 tags (v1/v0/h1)`. Everywhere else `v1` means the current `b31` nibble, so this is either wrong or conflates `b3` v1 with `blake3-v1`/H1.
- **§1:** "highest severity wins" never defines severity as numeric order. Most MUSTs in §4–§7 have no exit code. Exit `4` has no definition of what "verified" requires.
- **§2.1:** prefixes of 51 characters or fewer carry no version bits, so a pasted v0 prefix is looked up as `b31`.
- **§7:** it is undefined whether `(repo, oid)` is unique across `tree` and `commit` scopes. "Preserving userinfo" writes URL credentials into a committed lockfile.
- **`LEGACY.md`:** not implementable for the mandated read-only path. It gives no v3 strip list, does not say whether v3 strips `bolt-links`, and does not give v3's unasserted gitlink tags. H1 and v3 share the commit context `"git-bolt 2026-11-28 commit"`, so the two profiles are separated only by encoding.

**Fix:**
- Correct §10 to `(v0/h1)`.
- Add an exit-code table keyed by rule.
- State that prefixes are `b31`-only and that output always prints the full 52 characters.
- Strip or reject userinfo in the lockfile, and define row uniqueness.
- Either make `LEGACY.md` normative-complete for v0/H1 or cite the frozen 5.1.0 spec by digest.

---

**Overall: FIX_FIRST.** Resolve S-01 and S-02 normatively, and confirm the Rust behaviour for unverified `g=`, before tagging. S-03 to S-08 should land with matching KATs so the spec is cold-implementable.