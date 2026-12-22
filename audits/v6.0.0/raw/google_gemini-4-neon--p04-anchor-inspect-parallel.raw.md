### Findings for Partition `p04-anchor-inspect-parallel`

#### `P04-1` — **Medium**: `verify_anchor_tag_oid` masks `Bolt-Commit` stated-digest mismatches (exit `2`) as policy errors (exit `1`) under `--strict` for `b31` and frozen `v3` tags, suppressing evidence capture

- **Location:** `src/anchor.rs`, `verify_anchor_tag_oid` (lines 606–639)
  ```rust
  (Some(CommitDigestPin::B31(exp_b31)), _) => {
      if require_carrying {
          let _ = report.require_verified().map_err(BoltError::policy)?;
      }
      let actual = s.links(&commit_oid).and_then(|l| l.digest).ok_or_else(|| BoltError::policy("missing computed canonical b3 commit digest"))?;
      if actual != exp_b31 {
          return Err(BoltError::stated_digest(format!(
              "tag {:?} Bolt-Commit: expected b3:{}, got b3:{}",
              sanitize_for_tty(bare),
              exp_b31.to_crockford(),
              actual.to_crockford()
          )));
      }
      (Some(CommitDigestPin::B31(actual)), *actual.as_bytes())
  }
  (Some(CommitDigestPin::H3(exp_h3)), _) => {
      let frozen = verify_commit_v3_frozen(repo, &ctx, &commit_oid, active_allow_shallow).map_err(|e| match e.kind {
          crate::chain::ChainErrorKind::Mismatch => BoltError::stated_digest(e.message),
          _ => BoltError::policy(e.message),
      })?;
      if require_carrying && !report.tip_carries_lines() && !frozen.verified {
          return Err(BoltError::policy(format!(
              "tag {:?} target {} lacks a verified blake3-v3 (or b31) carrying header (--strict)",
              sanitize_for_tty(bare),
              commit_oid.to_hex()
          )));
      }
      if frozen.digest != exp_h3 {
          return Err(BoltError::stated_digest(format!(
              "tag {:?} Bolt-Commit: expected b3:{}, got b3:{}",
              sanitize_for_tty(bare),
              exp_h3.to_crockford(),
              frozen.digest.to_crockford()
          )));
      }
      (Some(CommitDigestPin::H3(frozen.digest)), *frozen.digest.as_bytes())
  }
  ```

- **Concrete Failure Mode:**
  1. A `b31` (`v1`) or frozen `v3` (`v0`) commit-anchored tag (e.g., a lightweight `<prefix>+b3-<52>` tag, or an annotated/signed tag with `Bolt-Commit:` without a disagreeing `Bolt-Tree:`) points to a plain (non-carrying) or stale/partial commit whose computed canonical commit digest **disagrees** with the tag's pinned digest (for example, an attacker substituting a SHA-1 colliding plain commit for a carrying commit, or a tampered/mismatched digest-bound tag targeting a plain commit).
  2. The caller verifies with `--strict` (`VerifyTagMode::Commit { require_carrying: true }`), e.g., `git bolt verify tag --strict <tag>` or `git bolt verify tags --strict --evidence-dir <dir>`.
  3. Because the `if require_carrying` policy check runs **before** comparing `actual != exp_b31` (and `frozen.digest != exp_h3`), `verify_anchor_tag_oid` returns `BoltError::policy` (exit `1`) instead of `BoltError::stated_digest` (exit `2`), violating the typed exit-code contract.
  4. In `verify_all_anchor_tags_in_session` (lines 861–867), `sink.capture_stated_oid` only captures raw disagreeing object bytes when the error is `StatedDigest` (exit `2`), so masking exit `2` as exit `1` also silently suppresses forensic evidence capture for the disagreeing commit.
  5. This is inconsistent with both the `LegacyH1` arm in the same `match` (lines 604 & 640–652, where `exp_h1` is verified inside `verify_commit_chain_in_session_oid` *before* `require_carrying` runs, producing exit `2`) and `format_digest_bound_tag` (lines 169–177, which checks `CommitmentStatus::DigestMismatch` *before* `require_carrying`).

- **Minimal Defensive Fix:**
  Verify the stated commit digest **before** enforcing `require_carrying` in both the `CommitDigestPin::B31` and `CommitDigestPin::H3` arms of `verify_anchor_tag_oid`:
  ```rust
  (Some(CommitDigestPin::B31(exp_b31)), _) => {
      let actual = s.links(&commit_oid).and_then(|l| l.digest).ok_or_else(|| BoltError::policy("missing computed canonical b3 commit digest"))?;
      if actual != exp_b31 {
          return Err(BoltError::stated_digest(format!(
              "tag {:?} Bolt-Commit: expected b3:{}, got b3:{}",
              sanitize_for_tty(bare),
              exp_b31.to_crockford(),
              actual.to_crockford()
          )));
      }
      if require_carrying {
          let _ = report.require_verified().map_err(BoltError::policy)?;
      }
      (Some(CommitDigestPin::B31(actual)), *actual.as_bytes())
  }
  (Some(CommitDigestPin::H3(exp_h3)), _) => {
      let frozen = verify_commit_v3_frozen(repo, &ctx, &commit_oid, active_allow_shallow).map_err(|e| match e.kind {
          crate::chain::ChainErrorKind::Mismatch => BoltError::stated_digest(e.message),
          _ => BoltError::policy(e.message),
      })?;
      if frozen.digest != exp_h3 {
          return Err(BoltError::stated_digest(format!(
              "tag {:?} Bolt-Commit: expected b3:{}, got b3:{}",
              sanitize_for_tty(bare),
              exp_h3.to_crockford(),
              frozen.digest.to_crockford()
          )));
      }
      if require_carrying && !report.tip_carries_lines() && !frozen.verified {
          return Err(BoltError::policy(format!(
              "tag {:?} target {} lacks a verified blake3-v3 (or b31) carrying header (--strict)",
              sanitize_for_tty(bare),
              commit_oid.to_hex()
          )));
      }
      (Some(CommitDigestPin::H3(frozen.digest)), *frozen.digest.as_bytes())
  }
  ```

---

### Files Reviewed with No Concrete Defects Found
- `src/hooks/inspect.rs`: Profile-isolated `b31`/`v3`/`H1` pin handling, JSON escaping, `HEAD -> refs/bolt/index` symref guards, and evidence-capture paths are sound.
- `src/chain/parallel.rs`: Pipe micro-batching (`48 * 65 <= 4096 B`), worker poisoning on I/O or protocol errors, exact reachability BFS from `tip` (zero trust in `git rev-list`), Frontier cut and shallow-graft boundaries, DAG/cycle/`MAX_TREE_DEPTH` handling, wrong-type object rejection, and canonical tree/blob hash parity with `hash.rs` are sound.

### Partition Verdict
**`FIX_FIRST`** — Resolve `P04-1` in `src/anchor.rs` so `--strict` tag verification preserves exit `2` and forensic evidence capture on `b31` and frozen `v3` `Bolt-Commit` digest disagreements.