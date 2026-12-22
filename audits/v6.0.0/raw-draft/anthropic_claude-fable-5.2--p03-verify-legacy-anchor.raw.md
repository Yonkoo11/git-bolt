# Audit of `git-bolt 6.0.0`, partition with Rust sources (`chain/verify.rs`, `chain/verify/walk.rs`, `chain/legacy_v3.rs`, `anchor.rs`)

**Verdict: FIX_FIRST.** I found no confirmed integrity bypass in these four files, but the v0 (`H3`) bridge path has a probable strict-mode false failure, a scaling problem, and a panic.

**Caveats.**
- The input was unnumbered, so line numbers are approximate (≈); function names are exact.
- `parse.rs`, `links.rs`, `hash.rs`, `cache.rs`, `hex.rs` and `canonical.rs` are not in this partition. Findings that depend on them are marked "confirm".
- Nothing here was run; all findings are from reading the code.

## HIGH

### 1. `--strict` on v0 (`H3`) pins is decided by the b31/H1 walker; the frozen verdict is discarded (confirm in `parse.rs`/`links.rs`)
- **Where:** `anchor.rs` `verify_anchor_tag_oid` ≈L690–720; `legacy_v3.rs` `FrozenV3Result` ≈L123–129 and L236–238.
- **What:** `require_carrying` calls `report.require_verified()` on the main-session report. That report is `Verified` only for a legacy H1 stamp or a current b31 record. `FrozenV3Result.verified` and `has_v3_records` are computed and never read.
- **Trigger:** a 5.1-era commit carrying only `bolt-links blake3-v3`, tagged `rel+b3-<…0|g>`, then `git bolt verify tag --strict` on 6.0.0.
- **Effect:** depending on how the 6.0 parser classifies the old header, the result is `Absent`, `Unsupported` or `Stale`, so strict fails. If the parser instead feeds v3 records into the b31 evidence, the `p=`/`t=` values are compared against b31 digests and produce a false exit-2 mismatch. I see no path in these files where strict can pass.
- **Fix:** in the `CommitDigestPin::H3` arm, when `require_carrying` is set, require `frozen.verified` instead of the b31 report. Make sure the main parser neither reconciles `blake3-v3` records as b31 claims nor reports them as an unsupported algorithm.

### 2. Every v0 pin triggers a full, uncached, unbounded-memory walk of history
- **Where:** `legacy_v3.rs` `verify_commit_v3_frozen` ≈L134–239; callers `verify.rs` `verify_ref_commit_in_session` ≈L690 and `anchor.rs` ≈L705.
- **What:** each call creates a fresh `DigestCache::memory_only()` and re-reads every ancestor commit. It keeps every raw commit in `raw_map` (plus a `raw.clone()` for parsing) and all parsed records until phase 2. It also re-hashes every tree in history.
- **Trigger:** `verify_all_anchor_tags` or a fetch hook on a repo with N v0 tags. Cost is O(N × history) tree hashing, on top of the b31 walk. On a kernel-sized history a single pin holds all commit bodies in RAM.
- **Why it matters:** the main walker bounds retained bodies with `MAX_METADATA_OBJECT_BYTES` and shares a session; the frozen path does neither. Repos migrating from 5.x are exactly the ones with many v0 tags.
- **Fix:** keep a per-session `HashMap<GitOid, H3Digest>` memo (memory-only, separate from the b31 cache). Drop `raw_map` and re-read each commit in the post-order phase, or reuse the `Body::save`/`Reload` budget.

## MEDIUM

### 3. Frozen verifier's cycle detection is dead code; a cycle panics
- **Where:** `legacy_v3.rs` ≈L151–156, L172, L189.
- **What:** `visited` is inserted on entry and checked before `active.insert`, so `active.insert` can never return false. On a cycle (A→B→A) the back-edge is skipped, B is ordered before A, and `digests[&p]` indexes a missing key and panics.
- **Trigger:** needs a store that returns a cyclic graph (replace refs or tampered objects, if `read_object_oid` honours or does not rehash them). The main walker returns a clean `Mismatch` for the same input.
- **Fix:** insert into `visited` at exit (or check `active` first), and replace the index with `digests.get(&p).ok_or_else(|| ChainError::mismatch(..))`.

### 4. `legacy_v3.rs` is "frozen" in name only
- **Where:** imports at `legacy_v3.rs` ≈L10–17.
- **What:** it depends on live shared code: `LINKS_TOKEN`, `is_v3_links_header`, `parse_historical`, `build_canonical_commit_v3`, `ctx.hash_commit`, `compute_tree_digest_with_lookup`, `GitlinkLookup::{H1,H3,Empty}`.
- **Effect:** any 6.x change to these silently changes v0 digests, which shows up as false exit-2 alarms. If `LINKS_TOKEN` has been or is later repointed to the b31 token, the `tok != LINKS_TOKEN` check at ≈L58 skips every v3 record.
- **Fix:** use a module-local `const V3_TOKEN: &str = "blake3-v3"` and add 5.1.0 known-answer tests for tree and commit digests (with and without `g=`, and with `bolt-gitlink` fallback).

### 5. b31-only stamps can never be `Verified` in a shallow clone, even with `allow_shallow`
- **Where:** `walk.rs` `Pending::finish` ≈L90–97 and L128–136.
- **What:** a graft skips the parent loop, so its `links.parents` stay `Unchecked` and its `links.digest` is `None`. Every descendant then lacks a b31 digest and reports `Stale`.
- **Effect:** strict checks in depth-limited CI clones fail with "has stale BLAKE3 headers", where an H1-stamped history passes using the claimed parent list. The refusal to trust claims is deliberate (see the comment at ≈L158), but the status and message are wrong.
- **Fix:** report a distinct status or message such as "b31 stamp present, unverifiable across shallow boundary", and document that strict needs full history for b31.

### 6. A missing b31 digest is reported as "shallow history" whatever the cause
- **Where:** `walk.rs` ≈L168–173 and the `SelectedTreeMap::Ambiguous` arm; `verify.rs` ≈L683; `anchor.rs` `create_anchor_tag` and the B31 arm of `verify_anchor_tag_oid`.
- **What:** one ancestor with ambiguous `bolt-links` gitlink maps yields `TreeCoverage::Ambiguous`, so `links.digest` is `None` for it and every descendant.
- **Effect:** `git bolt tag`, `+b3-` naming and all v1 pin checks fail from then on with "missing computed canonical b31 commit digest" or "(shallow history)". Anyone who lands one such commit blocks b31 for the repo, and the error does not name the commit.
- **Fix:** either define the b31 tree digest for ambiguous or absent maps (bare tree), or hard-fail naming the offending commit. At minimum, distinguish the causes in the message.

## LOW

7. **`digest_only` downgrades verified memos.** `walk.rs` ≈L267–270 and `finish` ≈L225–228. A `Historical` request on a `Checked(CoverageOnly, info)` memo re-walks and stores `DigestOnly`; `accept` then overwrites the `Checked` entry. Afterwards `session.links(oid)` is `None` and later coverage checks re-walk. Fix: keep the existing `info` when upgrading the value.

8. **`carrying_commits`/`plain_commits` are inconsistent.** `verify.rs` `inspect_tip` ≈L428–432. They count only newly walked commits, or a fabricated `(1,0)`/`(0,1)` on a full cache hit. They are not per-tip, despite the session documentation. Fix: document them as "new this walk" or compute per-tip.

9. **Legacy submodule branch can count "verified" without a comparison.** `verify.rs` `verify_submodules_for_commit` ≈L583–590. If `sub_rep.digest` is `None` and no shallow hit is flagged, `verified_now` is incremented. This is not reachable today but is fragile. Fix: require `Some(actual) == expected`.

10. **`finish` trusts the parser for `expected_h1.len() == parents.len()`.** `walk.rs` ≈L141 and L160. `ps.get(idx)` skips missing entries, and the hash uses the full claimed list including extras. Fix: assert equal length and return `Malformed` otherwise (confirm the parser already enforces this).

11. **Frozen `p=` mismatch check is traversal-order dependent.** `legacy_v3.rs` ≈L216–226. Only commits already in `digests` are checked, so a stale record naming a sibling-branch commit raises exit 2 or passes depending on parent order. Confirm this matches 5.1.0 behaviour.

12. **`allow_shallow` and `shallow_boundary_hit` are dead in the frozen verifier.** `legacy_v3.rs` ≈L143, L165, L238. `shallow_boundary_hit` is always `false`. Also, `anchor.rs` passes `opts.allow_shallow` where `verify.rs` passes `session.allow_shallow`.

13. **User-facing strings print `b31:<52>`.** `anchor.rs` B31 mismatch message and `AnchorDigestMode::expected_for_pin`. The accepted syntax is `b3:<52>`, so the printed form cannot be pasted back. The doc for `digest_name` says `+blake3-<64-hex>` and `validate_tag_prefix` mentions `+b31-`; both are stale.

14. **`chain_err_to_status` hides the cause of incomplete errors.** `verify.rs` ≈L328–335. `Incomplete` (for example, ambiguous gitlink context) becomes `StoreError::missing_msg`, and `verify_tip` re-wraps it and loses `ChainErrorKind`.

15. **Publisher-authored anchors can be silently ignored.** `anchor.rs` `signed_tag_body` and `trailing_trailer_paragraph`. Any earlier `-----BEGIN ` line in the message (not only signature armor) hides the trailers. A whitespace-only separator line does not end a paragraph. In both cases a signed anchored tag can be treated as unanchored by `TagFilter::Anchored` and `for_update`, which skip rather than fail. An attacker cannot induce this.

16. **One odd signed tag aborts the scan.** `anchor.rs` `verify_signed_anchor_tag_for_commit`, Commit mode. `verify_tree_anchor(..)?` propagates non-mismatch errors (store or incomplete) instead of pushing to `candidate_errors`, even when another valid signed tag exists.

17. **Stdin write can mask the real `git tag` error.** `anchor.rs` `create_anchor_tag`. If `git tag` exits early, `write_all` fails with EPIPE, the stderr is lost and the child is not reaped. Fix: ignore `BrokenPipe` and always call `wait_with_output`.

18. **Commit mode accepts a tag with only `Bolt-Tree:`.** `anchor.rs` `(None, Some(td))` arm. The OK line does say `tree:`. Consider requiring an explicit `--tree-only`, or document the behaviour.

## Checked and found sound
- **Signed region:** git-bolt truncates at the first `-----BEGIN ` line and git at the last signature marker, so everything git-bolt reads is inside git's signed payload.
- **Signature target:** `git verify-tag` runs on the immutable tag OID.
- **Tag rename and name/body agreement:** both are enforced.
- **v0/v1/H1 dispatch:** pins are never cross-compared between profiles, and mixed profiles are rejected.
- **No claimed-parent shortcut for b31:** the b31 digest is computed only when every parent has a measured b31 digest.
- **Rollback:** tag creation reads back and deletes with an old-OID guard.

## Findings by severity
1. HIGH — v0 strict uses b31 walker status; `FrozenV3Result.verified` unused (confirm parser side).
2. HIGH — frozen v0 verification is O(pins × history), uncached, unbounded memory.
3. MEDIUM — dead cycle detection and `digests[&p]` panic in `verify_commit_v3_frozen`.
4. MEDIUM — frozen module depends on live constants and functions; no isolation or known-answer tests.
5. MEDIUM — b31 stamps always `Stale` in shallow clones; misleading message.
6. MEDIUM — ambiguous-map ancestor blocks b31 for all descendants; reported as "shallow".
7. LOW — `digest_only` overwrites `Checked` memos with `DigestOnly`.
8. LOW — inconsistent per-tip commit counts.
9. LOW — legacy submodule counted verified when digest is `None`.
10. LOW — no length check on `expected_h1` in `finish`.
11. LOW — order-dependent frozen `p=` checks.
12. LOW — dead `allow_shallow`/`shallow_boundary_hit` in frozen verifier.
13. LOW — `b31:` in messages and stale docs.
14. LOW — incomplete errors reported as missing objects.
15. LOW — non-armor `-----BEGIN ` or whitespace-only lines hide anchors (skip, not fail).
16. LOW — `?` on tree-anchor errors aborts the signed-tag scan.
17. LOW — EPIPE masks `git tag` stderr.
18. LOW — Commit mode accepts tree-only anchors.