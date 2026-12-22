### Verdict: **BLOCK**

`src/pins/mod.rs` contains a critical `b31` Migration Bridge defect: `git bolt lock` writes canonical `6.0.0` `b31` digest bytes formatted with raw `to_crockford_32(...)` (emitting trailing version nibble `0` = `'0'`/`'g'`, i.e., frozen `5.0`/`5.1`), which either fails `parse_lockfile` immediately or causes `git bolt verify pins` to verify `b31` bytes as `DigestProfile::V3` and falsely alarm on every pin. In addition, there are three medium-severity issues (a `Frontier` cache-soundness gap on `.pack`/`.idx`/`multi-pack-index` files affecting Windows and same-tick Unix writes, a `5.x -> 6.0.0` `git bolt lock` migration deadlock, and unconditional coupling of `b31` commit-scope pins to the frozen `5.0`/`5.1` verifier) plus several low-severity issues.

---

### Findings (Sorted by Severity)

#### 1. [CRITICAL] `lock_pins` writes `b31` lockfile digests with raw `to_crockford_32` (version nibble `0` instead of `1`)
- **Location:** `src/pins/mod.rs` — `lock_pins` (around lines 988–997; also import at line 14 and `verify_pins` summary at ~line 748)
- **Code:**
  ```rust
  let entry = LockEntry { scope, digest: fetched.digest, profile: DigestProfile::B31 };
  ...
  atomic_write_new_file(lockfile_path, false, |w| {
      writeln!(w, "{LOCKFILE_HEADER}").map_err(|e| format!("write lockfile header: {e}"))?;
      for ((repo, oid), entry) in &desired {
          writeln!(w, "{repo}\t{}\t{}\tb3:{}", oid.to_hex(), entry.scope.as_str(), to_crockford_32(&entry.digest))
              .map_err(|e| format!("write lockfile entry: {e}"))?;
      }
      Ok(())
  })
  ```
- **Mechanism & Trigger:** `entry.digest` is a raw `B3Digest` (`[u8; 32]`) holding the `6.0.0` `b31` digest (`entry.profile == DigestProfile::B31`). Calling `to_crockford_32(&entry.digest)` zero-pads the 4 trailing bits of char #52 (`'0'`/`'g'`), encoding format version nibble `0` (frozen Dec 20 `5.0`/`5.1` `V3`) instead of nibble `1` (`'1'`/`'h'`, canonical `6.0.0+` `b31`). Every other formatting site in `src/pins/mod.rs` (`verify_pins` and `lock_pins` error formatting) properly goes through `profile.format_digest(...)` or `entry.display_digest()`.
- **Impact:** Running `git bolt lock` writes a corrupted/non-conformant `.bolt/pins.lock`:
  - If `parse_lockfile` enforces version nibble `1` under `LOCKFILE_HEADER`, every lockfile produced by `git bolt lock` immediately fails to parse on `git bolt verify pins`.
  - If `parse_lockfile` selects `DigestProfile` from the version nibble, `git bolt verify pins` parses the `b31` bytes as `DigestProfile::V3`, compares them against `v3_digest`, and raises a false-positive `StatedDigest` failure on every pin.
  - Even if `parse_lockfile` ignores the nibble, the lockfile violates the `6.0.0` `b31` specification and disagrees with `entry.display_digest()`.
- **Minimal Root-Cause Fix:**
  1. Replace the `writeln!` in `lock_pins` with `entry.display_digest()`:
     ```rust
     writeln!(w, "{repo}\t{}\t{}\t{}", oid.to_hex(), entry.scope.as_str(), entry.display_digest())
     ```
  2. Replace `to_crockford_32(&obs)` in `verify_pins` (`verified_lines.push(...)`) with `B31Digest::from_bytes(obs).to_crockford()` (and align the `[{}:b31:{}...]` label with `b3:` if user-facing output is standardized on `b3:`), then remove the `use crate::base32::to_crockford_32;` import from `src/pins/mod.rs` so raw unversioned base32 encoding cannot be used accidentally.

---

#### 2. [MEDIUM] `Frontier` `Seal` skips `Cutoff::stable` and byte re-witnessing for `.pack`, `.idx`, and `multi-pack-index` files
- **Location:** `src/cache/frontier.rs` — `pack_mapping` (~lines 164–192), `Seal::capture` (~lines 219–229), `Seal::still_same` (~lines 277–286); contrast with `Cutoff::stable` (~lines 53–67) and loose-object checks (~lines 251–268, 282–285)
- **Code:**
  ```rust
  // Seal::capture:
  let digest = match prev {
      None => None, // Optional witnesses for new packs wait until publication.
      Some((p, d)) if *p == id => *d,
      Some((_, None)) => return None,
      Some((_, d)) => { ... }
  };

  // Seal::still_same:
  pack_mapping(common) == Some(self.mapping)
      && self.packs.iter().map(|(p, _)| p).eq(&files.packs)
      && ...
  ```
- **Mechanism & Trigger:** `Cutoff::stable` is explicitly designed to catch both Unix same-tick racy writes and Windows' lack of kernel-enforced `ChangeTime`/stable inode identity (`#[cfg(not(unix))]` unconditionally returns `false`). Loose objects strictly require `cutoff.stable(fp) || witness(...) == digest` in both `Seal::capture` and `Seal::still_same`. However:
  - `.pack` files only check `*p == id` (`PackIdentity` equality) and never check `cutoff.stable(id.pack_fp)` or re-witness when unstable — even on Windows where `Cutoff::stable` is always `false`, and even when a pack witness `*d = Some(...)` was already saved.
  - `.idx` files and `multi-pack-index` / `multi-pack-index.d/*` have neither a `Cutoff::stable` check nor a byte witness.
- **Impact:**
  - On Windows, any same-size, same-mtime rewrite of a `.pack`, `.idx`, or `multi-pack-index` file silently bypasses `Frontier` invalidation indefinitely, causing stale `Fact`s to be reused.
  - On Unix, an in-place rewrite of a newly created `.pack`, `.idx`, or `multi-pack-index` within the same filesystem timestamp tick as `cutoff` likewise bypasses `Seal::capture` and `Seal::still_same`.
- **Minimal Root-Cause Fix:** Apply the same `Cutoff::stable` + witness discipline used for `loose` objects to `.pack`, `.idx`, and `multi-pack-index`:
  - In `Seal::capture`, only take the fast path `Some((p, d)) if *p == id && old_cutoff.stable(id.pack_fp) && old_cutoff.stable(id.idx_fp) => *d`. Otherwise re-witness the `.pack` (failing closed if `d.is_none()` or size exceeds `MAX_PACK_WITNESS_BYTES`) and `.idx`.
  - Store optional byte witnesses for `.idx` and `multi-pack-index` (which are small) and enforce `self.cutoff.stable(fp) || witness(...) == saved` in `Seal::still_same` (and reject publishing/reusing unstable unwitnessed packs/indexes).

---

#### 3. [MEDIUM] `git bolt lock` deadlocks `5.x` (`v2`/`v3`) -> `6.0.0` (`b31`) migration when `.bolt/pins.lock` contains any `signed-only` repo or standalone entry
- **Location:** `src/pins/mod.rs` — `lock_pins` (~lines 828–832 and ~lines 976–996)
- **Code:**
  ```rust
  if policy.is_signed_only() {
      // Keep any pre-existing lockfile rows for signed-only repos intact rather than
      // dropping them without verification.
      continue;
  }
  ...
  for (k, &v) in &existing {
      if !workflow_repos.contains(&k.0) {
          desired.entry(k.clone()).or_insert(v);
      }
  }
  ...
  let has_legacy_remaining = desired.values().any(|v| v.profile != DigestProfile::B31);
  if !check_only && (added > 0 || pruned > 0 || fs::symlink_metadata(lockfile_path).is_err()) {
      if has_legacy_remaining {
          return Err(BoltError::policy(format!(
              "cannot mix pre-b31 standalone entries when writing `{LOCKFILE_HEADER}` in {} (remove stale standalone v2/v3 entries first)",
              lockfile_path.display()
          )));
      }
  ```
- **Mechanism & Trigger:** Take a repository on `git-bolt 5.1` (`# git-bolt-pins-v3`) whose `.bolt/pins.lock` has either (a) a standalone entry not referenced in `.github/workflows/*.yml`, or (b) a row for a repo that `.bolt/policy` now governs as `signed-tag` (`policy.is_signed_only() == true`), alongside normal workflow pins. Run `git bolt lock` to migrate to `6.0.0`.
  - Signed-only and standalone entries are not added to `workflow_repos` or `lock_plan`, so they are copied into `desired` still carrying `DigestProfile::V3` (or `H1`).
  - Because the normal workflow pins were upgraded to `DigestProfile::B31`, `added > 0` and `has_legacy_remaining == true`, so `lock_pins` aborts and refuses to write the lockfile.
- **Impact:** Breaks automated `5.x -> 6.0.0` migration and forces users to manually delete verified pins from `.bolt/pins.lock` (contradicting the comment at line 829 that pre-existing rows for signed-only repos are preserved rather than dropped without verification).
- **Minimal Root-Cause Fix:** For any preserved entry in `existing` (`!workflow_repos.contains(&k.0)`) with `v.profile != DigestProfile::B31`, enqueue `(repo, oid, v.scope, url)` into `lock_plan` so `lock_pins` fetches, verifies the remote against `v.profile` (failing closed with `StatedDigest` on disagreement), and upgrades the preserved row to `DigestProfile::B31`.

---

#### 4. [MEDIUM] Unconditional `verify_commit_v3_frozen` in `PinScope::Commit` couples `b31` pins to the frozen `5.0`/`5.1` verifier, plus latent profile-confusion fallback in `FetchedPin::digest_for`
- **Location:** `src/pins/mod.rs` — `fetch_and_compute` (~lines 365–368) and `FetchedPin::digest_for` (~lines 98–104)
- **Code:**
  ```rust
  // fetch_and_compute (PinScope::Commit):
  let frozen_v3 = match verify_commit_v3_frozen(&mut repo, &ctx, &commit_oid, false) {
      Ok(r) => r,
      Err(e) => return Err(capture_chain(&mut repo, e)),
  };

  // FetchedPin::digest_for:
  fn digest_for(&self, profile: DigestProfile) -> B3Digest {
      match profile {
          DigestProfile::B31 => self.digest,
          DigestProfile::V3 => self.v3_digest.unwrap_or(self.digest),
          DigestProfile::H1 => self.legacy_h1_digest.unwrap_or(self.digest),
      }
  }
  ```
- **Mechanism & Trigger:**
  1. Every `PinScope::Commit` fetch unconditionally executes a full-history `verify_commit_v3_frozen` pass and aborts on any error, even when verifying or locking a `DigestProfile::B31` pin with `need_signed_tag == false` (contrast with `src/hooks/inspect.rs`, which only calls `verify_commit_v3_frozen` when `pin_v3.is_some()`). This doubles full-history verification cost and means any frozen-v3 incompatibility or error on a `6.0.0+` remote repo breaks `b31` commit-scope pins.
  2. `FetchedPin::digest_for` uses `.unwrap_or(self.digest)`. Although `fetch_and_compute` currently populates `Some(...)`, making `v3_digest` conditional without changing `digest_for` would silently compare a `V3`/`H1` lock entry against a `B31` digest.
- **Minimal Root-Cause Fix:** Pass a `need_v3: bool` flag (true only when verifying/upgrading a `DigestProfile::V3` lock entry or when `need_signed_tag == true`) into `fetch_and_compute` so `verify_commit_v3_frozen` is only run when required. Change `FetchedPin::digest_for` and `tip_tree_for` to return `Result<B3Digest, BoltError>` (never falling back to `self.digest` across profiles).

---

#### 5. [LOW] `Frontier::may_contain_oid` reads `.idx` files with misaligned stride when `oid.format() != self.fmt`
- **Location:** `src/cache/frontier.rs` — `Frontier::may_contain_oid` (~lines 615–632) and `pack_contains` (~lines 97–122)
- **Code:**
  ```rust
  pub(crate) fn may_contain_oid(&self, oid: &GitOid) -> bool {
      ...
      for (pack, _) in &self.seal.packs {
          let Ok(mut idx) = File::open(index_path(&self.common, pack)) else { return true; };
          if pack_contains(&mut idx, oid) != Some(false) { return true; }
      }
      false
  }
  ```
- **Mechanism & Trigger:** Unlike `Frontier::lookup` (which checks `if oid.format() != self.fmt { return None; }`), `may_contain_oid` passes `oid` directly to `pack_contains`, which computes `1032 + mid * oid.as_bytes().len()`. When a SHA-256 repo checks a SHA-1 submodule gitlink OID (or vice versa), or under `extensions.compatObjectFormat = sha256|sha1`, `pack_contains` binary-searches the `.idx` OID table with the wrong byte stride (20 vs 32), returning arbitrary `Some(false)` / `Some(true)` results (and under `compatObjectFormat`, potentially falsely declaring a compat-mapped local object absent).
- **Minimal Root-Cause Fix:** Add `if oid.format() != self.fmt { return true; }` at the start of `Frontier::may_contain_oid` (fail-closed and sound under `extensions.compatObjectFormat`). Similarly guard `if oid.format() != self.fmt { self.sources = Sources::Uncovered; return; }` in `Frontier::record_input`.

---

#### 6. [LOW] `inspect_revision_links` misclassifies non-mismatch `verify_commit_v3_frozen` errors as `CommitmentStatus::Malformed`
- **Location:** `src/hooks/inspect.rs` — `inspect_revision_links` (~lines 55–73)
- **Code:**
  ```rust
  Err(e) => {
      report.status = if e.kind == ChainErrorKind::Mismatch {
          CommitmentStatus::DigestMismatch { message: e.message }
      } else {
          CommitmentStatus::Malformed { message: e.message }
      };
  }
  ```
- **Mechanism & Trigger:** Inspecting a ref/tag carrying a frozen `5.0`/`5.1` `+b3-<nibble0>` pin in a shallow clone (or with a missing object / I/O error) maps `ChainErrorKind::ShallowBoundary` (and all non-`Mismatch` errors) to `CommitmentStatus::Malformed`, whereas `want_b31` (~line 78), `want_h1` (~line 93), and `anchored_tree_for` (~line 50) return `Err(BoltError::...)`.
- **Minimal Root-Cause Fix:** Only map `ChainErrorKind::Mismatch` to `CommitmentStatus::DigestMismatch` and genuine malformed-object kinds to `CommitmentStatus::Malformed`; propagate `ShallowBoundary`, missing-object, and I/O errors via `return Err(BoltError::from(e))`.

---

#### 7. [LOW] `Frontier::publish` does not enforce `!self.allow_commit_cuts` when persisting facts
- **Location:** `src/cache/frontier.rs` — `Frontier::publish` (~lines 655–705; contrast with `Frontier::lookup` ~lines 595–597)
- **Mechanism & Trigger:** `Frontier::lookup` filters out commit facts when `!self.allow_commit_cuts`, but `Frontier::publish` accepts any `Fact` variant. If a caller in a shallow repository ever passes commit facts to `publish()` and the user later runs `git fetch --unshallow` (which deletes `.git/shallow` while leaving existing packs/loose objects intact), `Seal::capture` will reuse the manifest with `allow_commit_cuts == true` and serve shallow-computed commit facts as complete-to-roots.
- **Minimal Root-Cause Fix:** Filter `facts` inside `Frontier::publish` with `.filter(|(_, f)| self.allow_commit_cuts || matches!(f, Fact::Blob(_) | Fact::Tree(_, _, _)))` so `Frontier` enforces its own shallow-safety invariant.

---

#### 8. [LOW] `PinOptions::unlisted_override` (`--unlisted ignore`) is not applied in `RepoPolicy::resolve`
- **Location:** `src/pins/mod.rs` — `RepoPolicy::resolve` (~lines 444–465) and `verify_pins` (~lines 584–596)
- **Mechanism & Trigger:** `RepoPolicy::resolve` computes `layer_requires_lock` from `layer.unlisted == UnlistedPolicy::Error` without consulting `opts.unlisted_override`. When `.bolt/policy` sets `unlisted error` and the user runs `git bolt verify pins --unlisted ignore --personal` with a personal `signed-tag` rule for an otherwise unlisted repo, `policy.is_governed()` becomes `true` (skipping the `effective_unlisted == Ignore` bypass) while `policy.needs_lock()` stays `true` from the repo layer's `unlisted error`, failing with `MISSING PIN`.
- **Minimal Root-Cause Fix:** Pass `opts.unlisted_override` into `RepoPolicy::resolve` and evaluate `unlisted_override.unwrap_or(layer.unlisted) == UnlistedPolicy::Error`.

---

#### 9. [LOW] `coverage_report` skips ref/tag anchor verification and retains stale `"incomplete v3 tip"` output
- **Location:** `src/hooks/inspect.rs` — `coverage_report` (~lines 302–352)
- **Mechanism & Trigger:** Unlike `fsck_repo` (which checks detached `HEAD` and verifies `+b3-<52>` / `Bolt-Tree` / `Bolt-Commit` anchors via `verify_single_ref_located`), `coverage_report` calls `peel_to_commit_oid` + `verify_ref_commit_in_session`, silently skipping tampered ref/tag anchors even when passed an `EvidenceSink`. It also prints `incomplete v3 tip` under `6.0.0` (`b31`).
- **Minimal Root-Cause Fix:** Update `"incomplete v3 tip"` to `"incomplete b31 tip"` (or `"incomplete bolt-links tip"`), and either verify ref/tag anchors via `peel_ref_with_anchors` or explicitly document that `coverage` only inspects commit-chain headers.