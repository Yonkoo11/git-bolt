# Audit of `git-bolt` v5.0.0, partition p01-base32-hex-anchor

**Verdict: not a PASS.** I found no Critical or High defects, but 1 Medium and 8 Low findings, all in `src/hex.rs` refname-pin heuristics and `src/anchor.rs`. Nothing was compiled or run; this is a read of the four files supplied, and callees in other partitions (`chain`, `hooks`, `canonical`, `git`) were not visible.

**What passed:**
- **`src/base32.rs`:** encode/decode is a strict bijection, trailing-bit and alphabet checks hold, and the prefix `[lo, hi]` range arithmetic is correct with no overflow or out-of-bounds path.
- **`src/hex.rs` codecs:** `to_hex` and `decode_lower_hex` are correct and strict.
- **Signed-region handling in `src/anchor.rs`:** `signed_tag_body` cuts at the first `-----BEGIN ` line, which is always inside the payload `git verify-tag` treats as signed. I found no way to get an unsigned trailer accepted as signed.

---

### F1 — Medium: `git bolt tag` can sign a tag that every verifier then rejects (sometimes as exit 2)

**Location:** `src/anchor.rs`, `validate_tag_prefix` and the `check_written` read-back in `create_anchor_tag`.

```rust
if prefix.contains("+b3-") || prefix.contains("+blake3-") {
```
```rust
if parsed.inner_name != tag_name
    || parsed.tree_digest != Some(TreeDigestPin::H3(tree_h3))
    || parsed.commit_digest != Some(CommitDigestPin::H3(h3))
    || peel_to_commit_oid(repo, &ref_oid)? != commit_oid
```

**Failure mode:** `validate_tag_prefix` only rejects the literal lowercase `+b3-` / `+blake3-`. `extract_digest_pin_from_refname` also treats pins at `/`, `.` and start-of-name boundaries, case-insensitive prefixes, and "misplaced" pins as significant. The read-back never runs the name through that extractor.

- `git bolt tag nightly.b3-20250101` signs and passes read-back. Afterwards `verify tag`, `tag --verify-all` and the hooks fail with "malformed b3 digest pin token".
- `git bolt tag rel/b3-<any valid 52-char digest>` signs a tag whose refname pin differs from its own `Bolt-Commit:` body. Every later verification reports a stated-digest disagreement (exit 2) on a tag git-bolt itself produced.
- `git bolt tag --digest-name v1+B3-x` produces `v1+B3-x+b3-<52>`, which fails with "non-lowercase b3 digest pin prefix".

The lightweight path (`create_lightweight_digest_tag_with_strict`) does not have this problem, because it re-verifies with `verify_anchor_tag` and rolls back.

**Fix:**
- In `validate_tag_prefix`, also require `extract_digest_pin_from_refname(prefix) == Ok(None)`.
- In `check_written`, call `TagAnchors::resolve(&full_ref, Some(parsed))` and compare its `tree` / `commit` to the expected H3 values, so creation and verification share one rule set.

---

### F2 — Low: ordinary ref names containing `…b3-` are hard-rejected as "misplaced pins"

**Location:** `src/hex.rs`, `extract_digest_pin_from_refname` with `looks_like_b3_pin`.

```rust
for (pos, _) in token.match_indices(['b', 'B']) {
    ...
    if pos != 0 {
        misplaced_pin |= looks_like_b3_pin(payload);
        continue;
    }
```

**Failure mode:** any `b3-` substring counts, even mid-word. `refs/heads/web3-20240101`, `refs/tags/lib3-a1b2c3d4` and `refs/heads/db3-migration2` all return `Err("malformed digest pin not at a '+', '/', or '.' boundary")`, because the payload's first segment is at least 8 alphanumerics with a digit. The doc comment promises that descriptive names are allowed.

Callers propagate this as a hard error. In `verify_all_anchor_tags_in_session`, the `DigestBoundOnly` and `Anchored` filters use `.map_err(BoltError::policy)?`, so one such tag name aborts the whole `--verify-all` run. `peel_ref_with_anchors` fails the same way for hooks, `fsck` and `scan`.

**Fix:** treat a `pos != 0` match as misplaced only when the preceding byte is not ASCII alphanumeric (for example `-` or `_`). That still catches `v5.0.0-b3-<52>`. Apply the same word-boundary rule to the `blake3-` branch.

---

### F3 — Low: mixed-profile name and body pins produce a false exit-2 disagreement

**Location:** `src/anchor.rs`, `TagAnchors::combine`.

```rust
let commit = agree(name_commit, body_commit, |a, b| { ... "both cannot match the commit" ... })
    .map_err(BoltError::stated_digest)?;
```

**Failure mode:** `CommitDigestPin::H3(x)` never equals `CommitDigestPin::LegacyH1(y)`. A tag named `v5.0.0+b3-<correct H3>` whose signed body carries `Bolt-Commit: blake3:<correct H1>` makes two true statements, yet is reported as a stated-digest disagreement with the message "both cannot match the commit". In `verify_signed_anchor_tag_for_commit` this returns immediately (`Err(err) if err.is_disagreement() => return Err(err)`), even when another valid signed tag exists.

**Fix:** only call it a disagreement when both pins are the same variant. When the variants differ, either keep both and verify each against its own profile, or return a policy error ("mixed H3/H1 pins on one tag are unsupported").

---

### F4 — Low: `--verify-all` stops at the first error, so a policy failure can mask a later exit-2

**Location:** `src/anchor.rs`, `verify_all_anchor_tags_in_session`.

```rust
if let Err(err) = verify_anchor_tag_oid(repo, &refname, &tag_oid, preloaded, opts, Some(session)) {
    ...
    return Err(err);
```

**Failure mode:** tags are visited in ref order. An untrusted remote can plant an early-sorting tag that fails with a policy error (lightweight under signature-by-default, or a malformed pin name per F2). The run exits with the policy code, and a later tag that would yield a stated-digest failure is never examined and no evidence is captured for it. The run still fails closed, but the exit class is downgraded.

**Fix:** iterate all tags, capture evidence for each stated-digest failure, and return the most severe error (or the first stated-digest error if any exists).

---

### F5 — Low (conditional): `peel_ref_with_anchors` overwrites anchors on every callback

**Location:** `src/anchor.rs`, `peel_ref_with_anchors`.

```rust
let anchors = TagAnchors::for_update(bare, commit_pin, raw)?;
tree_pin = anchors.tree;
commit_pin = anchors.commit;
```

**Failure mode:** this depends on whether `chain::peel_target_oid` invokes the closure once per tag layer; I could not see that function. If it does:

- An outer tag with only `Bolt-Tree:` over an inner unanchored tag object: the second call returns the empty `TagAnchors` and sets `tree_pin = None`. The outer signed tree anchor is silently not enforced by hooks, `fsck` or `scan`.
- An outer anchored tag over an inner tag with a different name: the inner layer fails the rename check, which `verify_anchor_tag_oid` (outer layer only) would accept. The doc comment's "exact same anchor rules" then does not hold.

**Fix:** apply the callback only to the outermost tag object (guard with a `first` flag), or merge layers with `agree` instead of assigning.

---

### F6 — Low: the `OK` line prints the tag name unsanitised

**Location:** `src/anchor.rs`, `VerifiedAnchorTag::format_ok_line`.

```rust
format!("OK {} ({dig_str}{sig_note})", self.tag)
```

**Failure mode:** every other diagnostic in the file passes names through `sanitize_for_tty`; this success line does not. Git refnames forbid ASCII controls but allow bidi overrides (U+202E) and C1 controls (U+009B, which some terminals treat as CSI). A remote-supplied tag name can therefore visually rewrite the line that reports the verified digest and signer.

**Fix:** use `sanitize_for_tty(&self.tag)` in the format call.

---

### F7 — Low: trailer parsing accepts non-canonical lines and silently ignores near-misses

**Location:** `src/anchor.rs`, `parse_anchor_tag_object` and `tag_body_mentions_bolt_anchor`.

```rust
let line = raw_line.trim_end_matches('\r');
```

**Failure mode:**
- `str::lines()` already strips one `\r`, and `trim_end_matches` then strips any number more. `Bolt-Commit: b3:<52>\r\r\r` is accepted as canonical.
- Detection is exact-case `starts_with("Bolt-Tree:")`. A signed `bolt-commit: b3:…` or ` Bolt-Commit: …` is treated as no anchor at all, so `TagFilter::Anchored` and `for_update` skip the tag rather than failing closed on a typo.

**Fix:** drop the extra `trim_end_matches('\r')` (or reject CR outright). Detect trailers with a case-insensitive, leading-whitespace-tolerant test and return "malformed" for anything that is not the exact canonical form.

---

### F8 — Low: failed read-back deletes the tag without an old-value guard

**Location:** `src/anchor.rs`, `create_anchor_tag`.

```rust
let _ = repo.run_output(["tag", "-d", "--", &tag_name]);
```

**Failure mode:** if another process replaces the tag between `git tag` and the read-back, the read-back fails and this deletes the other process's tag. The lightweight path already guards its rollback with `update-ref --no-deref -d <ref> <oid>`.

**Fix:** carry the resolved `ref_oid` out of `check_written` and roll back with `update-ref --no-deref -d <full_ref> <ref_oid>`. Skip the rollback if the ref was never resolved.

---

### F9 — Low: H3 bytes exposed through an H1-typed field; stale docs

**Location:** `src/anchor.rs`, `VerifiedAnchorTag` and `AnchorTagOptions` / `TagFilter` / `VerifyTagMode` doc comments.

```rust
pub digest: B3Digest,
...
(Some(CommitDigestPin::H3(actual)), *actual.as_bytes())
```

**Failure mode:** `digest` is typed as the legacy H1 alias but carries H3 commit bytes, H3 tree bytes or H1 bytes depending on the path. Any consumer that uses `.digest` directly bypasses the H3/H1 type separation the module otherwise enforces. Separately, several doc comments still say `+blake3-<64-hex>` for what is now `+b3-` (for example `AnchorTagOptions::digest_name`).

**Fix:** remove `digest`, or replace it with an enum over `CommitDigestPin` / `TreeDigestPin`; `format_ok_line` can derive its output from the typed fields. Update the doc comments.

---

### Items I could not confirm from this partition

These hinge on code outside the four files. Each is worth a targeted check.

- **`report.status` is ignored in two places.** `create_anchor_tag` discards `_report`, and non-strict `verify_anchor_tag_oid` only consults it via `require_verified()`. In contrast, `format_digest_bound_tag` checks `DigestMismatch` and `failure_message()`. If `verify_commit_chain_in_session_oid` reports mismatches through `status` rather than `Err`, this would be High: signing or returning OK over a mismatching history.
- **`create_anchor_tag` with `allow_shallow = true`.** Confirm `session.links(..).digest` is `None` across a shallow boundary. Otherwise a truncated-history H3 gets signed into `Bolt-Commit:`.
- **Shared session in `--verify-all`.** Confirm a legacy `blake3:` tag on a commit already visited for an H3 tag still gets `report.digest` populated, rather than "missing computed legacy BLAKE3 commit digest".
- **Shallow gate with tree-only.** `verify_all_anchor_tags_in_session` rejects shallow repos before looking at `opts.mode`. Confirm `main.rs` sets `allow_shallow` for `--tree-only`, which is the mode meant for shallow clones.