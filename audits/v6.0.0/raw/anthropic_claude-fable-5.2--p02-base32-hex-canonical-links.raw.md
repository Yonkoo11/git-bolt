# Audit of partition p02-base32-hex-canonical-links (`git-bolt` v6.0.0)

**Verdict: `FIX_FIRST`.** I found no Critical or High defect in the supplied files, but two Medium fail-open issues should be fixed or confirmed closed before release.

**Scope.** I reviewed by reading only; nothing was compiled or run. The supplied text contained `src/lib.rs`, `src/base32.rs`, `src/hex.rs`, `src/canonical.rs` and `src/chain/{mod,parse,links,stamp}.rs`. `SPEC.md`, `LEGACY.md`, the KATs, the Lean model, `legacy_v3.rs`, `verify.rs`, `hash.rs` and `cache.rs` were not included, so spec/Lean/KAT parity is unchecked. Findings that depend on those files are marked "confirm".

**What held up:**
- **Base32 codec (`src/base32.rs`):** strict alphabet and length, correct MSB-first bit order, version nibble isolated in char 52, and exact prefix ranges.
- **Nibble dispatch (`src/hex.rs`):** `decode_b3_commit_pin` and `decode_b3_tree_pin` reject versions 2–15.
- **Record parsing (`src/chain/links.rs`):** `pair()` accepts only v1 digests inside `bolt-links b31` records.
- **Header handling (`src/canonical.rs`, `src/chain/stamp.rs`):** header-block iteration is correct, and `insert_link_record` computes its insertion point correctly and refuses signed input.

## Findings

### F1 — Medium — Revision-walk operators fail open on pins not preceded by `+`

**Location:** `src/hex.rs`, `looks_like_b3_pin` and the `b3-` branch of `extract_digest_pin_from_refname`.

```rust
payload.len() >= 40 && !payload.contains('-') && payload.bytes().all(|b| b.is_ascii_alphanumeric())
...
} else if after_plus || looks_like_b3_pin(payload) {
    return Err(format!("malformed b3 digest pin token ..."));
}
```

**Failure mode:**
1. The function accepts pins at `/` and `.` boundaries, so `refs/tags/b3-<52>` and `v6.0.0.b3-<52>` return `Some(pin)`.
2. For `refs/tags/b3-<52>~1`, `b3-<52>^{}`, `b3-<52>@{1}` or `b3-<52>:path`, the token keeps the operator, so the payload is longer than 52.
3. `after_plus` is false, and `looks_like_b3_pin` returns false because `~`, `^`, `@`, `:` are not alphanumeric.
4. The result is `Ok(None)`: the name is treated as an ordinary unpinned revision, with no digest binding and no error.
5. The final "ambiguous revision walk operator" check never runs, because it is gated on `found.is_some()`.

This contradicts the documented contract ("Fails closed on … revision walk operators"). The `+` path and the `blake3-` path are both closed; the `blake3-` helper already splits on `~ ^ @ :`. The same gap hides misplaced pins: `v5.0.0-b3-<52>` is an error, but `v5.0.0-b3-<52>~1` returns `Ok(None)`.

**Fix:** classify on the leading segment, as `looks_like_hex_pin` does, and add tests for the four operator forms at `/`, `.` and `-` boundaries.

```rust
fn looks_like_b3_pin(payload: &str) -> bool {
    let head = payload.split(['~', '^', '@', ':']).next().unwrap_or("");
    (head.len() == B3_CROCKFORD_LEN && !head.contains('-'))
        || (head.len() >= 40 && !head.contains('-') && head.bytes().all(|b| b.is_ascii_alphanumeric()))
}
```

### F2 — Medium (confirm in `verify.rs`) — `LinkReport::verified()` ignores unmeasured `g=` assertions

**Location:** `src/chain/links.rs`, `LinkReport::verified` and `Evidence::reconcile`; `src/chain/stamp.rs`, `stamp_commit_in_cache`.

```rust
pub fn verified(&self) -> bool {
    self.current && self.digest.is_some() && self.tree_checked() && self.parents.iter().all(|p| *p == ParentCoverage::Verified)
}
...
let (measured, _) = compute_tree_digest_with_lookup(repo, ctx, &id, GitlinkLookup::B31(&map), cache)?;
...
if prior.verified() { return Ok(StampOutcome::Unchanged); }
```

**Failure mode:**
1. The tree claim is checked against a digest computed with the record's own `g=` map. From the 0x04 tag design, an asserted gitlink appears to be hashed as `0x04` + asserted digest, with the native gitlink OID left out; `hash.rs` was not supplied, so confirm.
2. A `g=` claim for a submodule commit outside the checked graph is left pending by `reconcile`, not rejected.
3. Take commit C with gitlink S1 and a true `g=S1:X`. Build C′ identical except the gitlink points to S2, with a false `g=S2:X`.
4. Both trees encode `160000 name\0 0x04 X`, and all `bolt-links` headers are omitted from the canonical commit. C and C′ therefore have the same `b31` ID.
5. On a clone without the submodule, C′ reports `verified()` and `LinkStatus::Verified`. The stamper returns `Unchanged` before reaching its own `g=` re-check loop.

If no later gate turns the pending gitlink claim into a non-zero exit, a `+b3-` pin does not bind the submodule pointer.

**Fix:** make `verified()` also require that every `g=` in the selected map was measured, or add a distinct "asserted" status that the exit-0 and pin paths refuse. Move the `g=` re-check loop in `stamp_commit_in_cache` above the `prior.verified()` early return. State the rule in `SPEC.md` and add a KAT for the C/C′ pair.

### F3 — Low — `blake3-<date or hex word>` branch names are rejected

**Location:** `src/hex.rs`, `looks_like_hex_pin` via `is_hex_pin_shaped`.

```rust
let first_seg = payload.split(['~', '^', '@', ':', '-']).next().unwrap_or("");
if first_seg.len() >= 8 && first_seg.bytes().all(|b| b.is_ascii_hexdigit()) { return true; }
```

**Failure mode:** `refs/heads/blake3-20260401`, `blake3-deadbeef` and `blake3-cafebabe-fix` return `Err("malformed blake3 digest pin token")`. The equivalent `refs/heads/b3-20260401` is explicitly allowed and tested. Any hook that calls this on a branch name blocks legitimate work with exit 1.

**Fix:** for tokens not preceded by `+`, apply the same threshold as the `b3-` path: a first segment of at least 40 hex characters, or exactly 64.

### F4 — Low — Body-less canonical commit encoding is not injective

**Location:** `src/canonical.rs`, `canonical_commit_bytes`.

```rust
} else if kept_any || parent_count > 0 {
    out.pop();
}
```

**Failure mode:** for a body-less root commit where every header is stripped, the trailing LF is not popped. `tree X\ngpgsig S` and `tree X\ngpgsig S\n` both canonicalize to `tree <hex>\n`. With a parent or any kept header, the same pair stays distinct. These commits lack author and committer, so impact is small, but an implementer following "strip, preserve trailing-LF state" will compute a different digest.

**Fix:** `b31` has not shipped, so pop unconditionally for `DigestProfile::B31` when the body is absent; that makes the two cases `tree H` and `tree H\n`. Otherwise, spell out the exception in `SPEC.md` and the Lean model. Either way, add a KAT.

### F5 — Low (confirm consumers) — Commit with a valid `b31` record plus an unknown token is classed `Unsupported`

**Location:** `src/chain/parse.rs`, `parse_commit_detailed` and `classify_parsed_commit`.

```rust
match classify_parsed_commit(tree_parents, first_bolt_err, st, !unknown_algorithms.is_empty())
...
None if st.parent_claims.is_empty() && st.gitlinks.is_empty() => {
    if has_unknown_algos { CommitClassOid::Unsupported } else { CommitClassOid::Plain }
```

**Failure mode:** in the `Both` view, a commit carrying `bolt-links b31 …` and `bolt-links b32 …` gets `class = Unsupported`, even though `records` holds a valid current `b31` stamp. The enum documents `Unsupported` as "no supported headers". `LinkReport::plan` and `is_carrying_commit` ignore this, but any consumer that maps `Unsupported` to exit 1 breaks the forward-compatibility promise in `canonical.rs`.

**Fix:** pass `!unknown_algorithms.is_empty() && records.is_empty()` in the `Both` view.

### F6 — Low (confirm call site) — `retain_unresolved` discharges claims without comparing digests

**Location:** `src/chain/links.rs`, `Evidence::retain_unresolved`.

```rust
self.commits.retain(|id, _| done.get(id)...and_then(|v| v.links.digest).is_none());
self.trees.retain(|(id, _), _| !cache.saw_tree(id));
```

**Failure mode:** unlike `reconcile`, this drops a claim as soon as its subject has been measured, with no `claim.check` and no kind check. If any caller uses it on claims that did not just pass `reconcile`, a mismatching `p=`, `g=` or `t=` claim disappears instead of producing exit 2.

**Fix:** delete it and use the remainder returned by `reconcile`, or make it return `Result` and run the same checks.

### F7 — Low — Read-back mismatch of a freshly written stamp is reported as a digest mismatch

**Location:** `src/chain/stamp.rs`, `stamp_commit_in_cache`.

```rust
if kind != ObjKind::Commit || readback != final_bytes {
    return Err(ChainError::mismatch("stamped object readback mismatch"));
}
```

**Failure mode:** different bytes under the object ID just written means store corruption or a pre-existing colliding object. Assuming `ChainErrorKind::Mismatch` maps to exit 2 (mapping not in the supplied files), that is the wrong class.

**Fix:** return `ChainError::store_failure(..)`, or route to the evidence/collision path when both byte strings are available.

## Notes, not findings

- **Frozen IDs after re-stamping:** `owned_header` removes `bolt-links blake3-v3` records, and the frozen H1/v3 canonicalizations do not strip `bolt-links b31`. A re-stamped commit therefore has a new v0 ID; old `+b3-…0/g` tags verify only against pre-migration objects. `migrate` documentation should say so.
- **Bare `bolt-links b31`:** `owned_header` matches only `bolt-links b31 ` with a trailing space. It fails closed via the re-parse, but is inconsistent with `is_v3_links_header`.
- **Misleading message:** `decode_crockford_32_version` says "unsupported b3 format version 1" when a v1 string reaches a v0 slot.
- **Stale doc comments:** several still say "v3" for `b31` paths: the `lib.rs` module list, `LinkStatus`, `add_blake3_headers_to_commit`, and "legacy frozen v3 `b3-` prefix" in `hex.rs`.