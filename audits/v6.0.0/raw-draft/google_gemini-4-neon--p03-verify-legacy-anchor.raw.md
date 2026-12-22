### Verdict: `FIX_FIRST`

The core `b31` verification walk (`src/chain/verify.rs`, `src/chain/verify/walk.rs`) and `v0`/`v1`/legacy-`H1` pin separation in `src/anchor.rs` are well-structured: `b31` never trusts claimed parent digests across shallow boundaries, `Body::Saved`/`Body::Reload` protects deep walks against both OOM and TOCTOU, and `TagAnchors` prevents name/body profile-mixing and `--tree-only` ref-rename spoofing.

However, the new `6.0.0` Migration Bridge code (`src/chain/legacy_v3.rs` and its integration in `src/anchor.rs`) contains a dead cycle-detector panic, a `--strict` migration regression for `5.1.0` carrying repos, an order-dependent header reconciliation gap, unbounded memory buffering, and user-facing `b31:` scheme leakage. Fix at least Findings 1–3 before shipping.

---

### Findings (Sorted by Severity)

#### 1. [HIGH] Dead cycle detector causes panic on commit graph cycles in `verify_commit_v3_frozen`
- **File**: `src/chain/legacy_v3.rs:144-169`, `src/chain/legacy_v3.rs:183-185`
- **Defect**: `visited.insert(oid)` runs on initial entry (`expanded == false`) at line 164 rather than on exit (`expanded == true`). Because `visited` is always a superset of `active`, `if visited.contains(&oid) { continue; }` (line 145) intercepts every back-edge before `if !active.insert(oid)` (line 148) can ever return `false`, making the cycle check completely dead code. Worse, `if !visited.contains(&p)` (line 168) skips pushing the active ancestor, producing an invalid post-order (`[B, A]` for `A -> B -> A`, or `[A]` for `A -> A`) that **panics** at `digests[&p]` (line 184) instead of returning `ChainError::mismatch`.
- **Trigger / Reproducer**: Point a frozen `v0` `+b3-<52>` tag at a crafted/corrupted loose commit with a self-parent (`A -> A`) or 2-commit cycle (`A <-> B`) and run `git bolt verify tag`. `verify_commit_v3_frozen` panics with `no entry found for key`.
- **Minimal Fix**: Move `visited.insert(oid);` into the `if expanded` branch (lines 140–143, alongside `active.remove(&oid); order.push(oid);`) and delete `visited.insert(oid);` from line 164. Also remove the dead `let shallow_hit = false;` / `let _ = shallow_hit;`.

#### 2. [HIGH] `--strict` tag verification rejects valid `5.1.0` (`v0`) tags on `5.1.0` carrying commits (and `compatObjectFormat` dual-record commits)
- **File**: `src/anchor.rs:741-772`, `src/chain/legacy_v3.rs:206`
- **Defect**: In `verify_anchor_tag_oid` under `VerifyTagMode::Commit { require_carrying: true }`, `report.require_verified()` is enforced at line 743 on the `b31`/H1 `VerifyReportOid` *before* dispatching on `anchors.commit`. A `5.1.0` carrying commit carries `bolt-links blake3-v3` (neither `b31` nor legacy H1 `bolt-tree`), so `verify_commit_chain_in_session_oid` classifies it as `CommitmentStatus::Unsupported { algorithms: ["blake3-v3"] }`. Consequently, `git bolt verify tag --strict` fails on valid `5.1.0` carrying commits with `v0` tags — even though `1.x`–`4.x` legacy H1 carrying commits pass `--strict`, and `FrozenV3Result` already computes `verified: bool`.
  Additionally, in `src/chain/legacy_v3.rs:206`, `let mut current_ok = recs.len() == 1 && ...` counts `blake3-v3` records across *all* object formats rather than filtering to `repo.object_format`, so a `compatObjectFormat` commit carrying both `sha1` and `sha256` `blake3-v3` headers gets `frozen.verified == false`.
- **Trigger / Reproducer**: On a `5.1.0`-stamped carrying repo tagged with `v1.0+b3-<v0>`, run `git bolt verify tag --strict v1.0+b3-<v0>`. Fails with policy error `carries only unsupported bolt algorithm(s): blake3-v3 (status: unsupported)`.
- **Minimal Fix**: Move the `require_carrying` enforcement into the `match (anchors.commit, anchors.tree)` arms in `verify_anchor_tag_oid`: for `CommitDigestPin::H3`, accept `report.tip_carries_lines() || frozen.verified` (keeping `report.require_verified()` for `B31`, `LegacyH1`, and tree-only). In `verify_commit_v3_frozen`, compute `current_ok` over records matching `repo.object_format` (`r.tree.0.format() == repo.object_format`).

#### 3. [MEDIUM] Order-dependent and incomplete `blake3-v3` header cross-checking in `verify_commit_v3_frozen`
- **File**: `src/chain/legacy_v3.rs:205-231`
- **Defect**: `verify_commit_v3_frozen` checks `r.tree` and `r.parents` inline during the post-order loop against only the `digests` computed so far:
  1. A `p=<B>:<WRONG>` claim on commit `A` referencing a sibling-branch commit `B` that appears later in `order` finds `digests.get(&B) == None` and is silently skipped (making rejection depend on parent order).
  2. A `t=<T_other>:<WRONG>` claim referencing another visited commit's tree (`T_other != tree_oid`) is never checked.
  3. Contradictory `g=<sub_oid>:<D1>` vs `g=<sub_oid>:<D2>` (or duplicate `p=` entries on the same commit) across commits are never reconciled.
  While `frozen.digest` itself is recomputed from raw objects, tampered/contradictory `blake3-v3` records and conflicting cross-commit submodule `g=` assertions silently pass instead of failing with exit-2 `Mismatch`.
- **Trigger / Reproducer**: Build a merge commit `M` with parents `[A, B]` where `A` carries a copied/tampered `bolt-links blake3-v3` record claiming `p=<B>:<00..00>`. Verify a `v0` pin on `M`: `A` is processed before `B`, so the mismatch is missed; reversing `M`'s parents to `[B, A]` catches it.
- **Minimal Fix**: Collect `tree_digests: HashMap<GitOid, H3Digest>` and all parsed `recs` during the post-order loop, then run one post-loop reconciliation pass validating every `r.tree` against `tree_digests`, every `r.parents` against `digests`, and cross-commit digest agreement for every OID across `t=`, `p=`, and `g=`.

#### 4. [MEDIUM] Unbounded memory retention of all raw commit objects in `verify_commit_v3_frozen`
- **File**: `src/chain/legacy_v3.rs:135-136`, `src/chain/legacy_v3.rs:161-162`
- **Defect**: Unlike `walk.rs` (which bounds retained commit bodies across pending frames to `MAX_METADATA_OBJECT_BYTES` via `Body::Saved`/`Body::Reload` with keyed-hash TOCTOU checks), `verify_commit_v3_frozen` holds every reachable commit's full raw bytes in `raw_map` simultaneously until the entire DFS finishes. On large histories (e.g. >500k–1M commits), verifying a single frozen `v0` tag can OOM.
- **Trigger / Reproducer**: Verify a frozen `v0` `+b3-<52>` tag on a repository with large commit history (hundreds of MB of commit text) under constrained RAM.
- **Minimal Fix**: Stream post-order with a single stack and reuse the `Body::Saved`/`Body::Reload` budget (`MAX_METADATA_OBJECT_BYTES`) from `walk.rs` (or extract `Body` to a shared helper).

#### 5. [LOW] User-facing digest-mismatch errors emit nonexistent `b31:` scheme instead of `b3:`
- **File**: `src/anchor.rs:750`, `src/anchor.rs:825`, `src/anchor.rs:828`, `src/anchor.rs:909`
- **Defect**: Error formatters still hardcode `b31:` instead of `b3:`. In `verify_signed_anchor_tag_for_commit` (lines 909/914 and 825/927), `signed_pin.display()` formats `b3:<52>` while the expected formatter emits `b31:<52>`, producing contradictory diagnostics (`signed b3:..., computed b31:...`), and line 750 prints `expected b31:..., got b31:...`. (Doc comments at `src/anchor.rs:28, 70, 148` also still reference `+b31-` / `+blake3-`.)
- **Minimal Fix**: Replace `b31:` with `b3:` at lines 750, 825, 828, and 909 (or format via `pin.profile().format_digest(...)`).

#### 6. [LOW] Non-disagreement `verify_tree_anchor` error aborts candidate-tag loop in `verify_signed_anchor_tag_for_commit`
- **File**: `src/anchor.rs:920-922`
- **Defect**: `verify_signed_anchor_tag_for_commit` intentionally continues past non-disagreement errors on candidate tags so one unusable/older tag cannot DoS another valid signed tag on the same commit (lines 892–898). However, line 921 propagates any error from `verify_tree_anchor(...)` via `?`, so a non-disagreement policy error on an older signed tag (e.g., an ambiguous `v3` gitlink map on a `v0` tag) aborts before a valid `v1` signed tag on `commit_oid` is checked.
- **Minimal Fix**: Match `verify_tree_anchor(...)`: return `Err(err)` immediately only if `err.is_disagreement()`, otherwise push to `candidate_errors` and `continue`.

#### 7. [LOW] `verify_anchor_tag_oid` mixes `session.allow_shallow` and `opts.allow_shallow` when a caller supplies a `VerifySession`
- **File**: `src/anchor.rs:734-741`, `src/anchor.rs:759`
- **Defect**: When `session` is `Some(existing)`, `verify_commit_chain_in_session_oid` uses `existing.allow_shallow`, while `verify_commit_v3_frozen` (line 759) uses `opts.allow_shallow`. If a caller passes a `VerifySession` whose `allow_shallow` differs from `opts.allow_shallow`, `b31`/H1 and frozen `H3` pins apply inconsistent shallow policies.
- **Minimal Fix**: Use the active session's `allow_shallow` consistently (or guard `opts.allow_shallow == session.allow_shallow` at `verify_all_anchor_tags_in_session` entry).