### Verdict: **BLOCK**

Do not ship `git-bolt 6.0.0` until Finding #1 is resolved. `DigestProfile::B31` and `DigestProfile::H1` collide on the same binary container profile ID byte (`1`), breaking cross-profile isolation in `GBIX` / `GBNB` containers. The remaining `base32`, `hex`, `canonical`, `links`, `hash`, and `stamp` logic is otherwise well-structured and fails closed on malformed pins, submodule containment escapes, and tree/gitlink tampering, with one bounds-check panic and two minor edge-case/spec inconsistencies noted below.

---

### Findings (Sorted by Severity)

#### 1. [CRITICAL] `DigestProfile::B31` and `DigestProfile::H1` collide on `byte_id() == 1`
* **Location:** `src/canonical.rs:61-68` and `src/canonical.rs:146`
* **Code:**
  ```rust
  // src/canonical.rs:61-68
  pub const fn byte_id(self) -> u8 {
      match self {
          Self::B31 => B31_PROFILE_BYTE,
          Self::V3 => 3,
          Self::H1 => 1,
      }
  }
  ...
  // src/canonical.rs:146
  pub const B31_PROFILE_BYTE: u8 = 1;
  ```
* **Trigger / Impact:** Both `DigestProfile::B31.byte_id()` and `DigestProfile::H1.byte_id()` return `1u8`. Any `GBIX` v3 / `GBNB` v3 binary index, bundle, or cache reader/writer that serializes or validates the profile discriminator byte via `DigestProfile::byte_id()` cannot distinguish `b31` (`6.0.0+`) from legacy `H1` (`1.x-4.x`). This defeats compile-time profile separation at the on-disk/wire boundary and enables silent cross-profile confusion, cache poisoning, or misinterpretation of an `H1` container as `b31` (or vice versa).
* **Minimal Root-Cause Fix:** Assign a unique `B31_PROFILE_BYTE` that does not collide with `H1` (`1`) or `V3` (`3`)—e.g. `4u8` (or if `B31` must occupy `1` in a bumped container format, assign `H1` a distinct byte)—and add a compile-time/unit test asserting all `DigestProfile` variants have pairwise-distinct `byte_id()` values:
  ```rust
  pub const B31_PROFILE_BYTE: u8 = 4;
  ```

---

#### 2. [MEDIUM] Out-of-bounds panic in `decode_crockford_32_version` when `expected >= 32` (and bogus error chars for `16..=31`)
* **Location:** `src/base32.rs:124-136`
* **Code:**
  ```rust
  pub fn decode_crockford_32_version(s: &str, expected: u8) -> Result<[u8; 32], String> {
      let (bytes, ver) = decode_crockford_32_any(s)?;
      if ver != expected {
          let c0 = CROCKFORD_ALPHABET[expected as usize] as char;
          let c1 = CROCKFORD_ALPHABET[(expected | 0x10) as usize] as char;
  ```
* **Trigger / Impact:** `decode_crockford_32_version` is a `pub fn` taking `expected: u8`. Unlike `to_crockford_32_version` (which asserts `version < 16`), `decode_crockford_32_version` performs no range check on `expected`. Since `ver` is always in `0..=15`, any call with `expected >= 32` unconditionally enters `if ver != expected` and panics indexing `CROCKFORD_ALPHABET` (`len == 32`). Calls with `expected` in `16..=31` do not panic, but silently format nonsensical identical expected characters (`c0 == c1`) because `(expected | 0x10) == expected`.
* **Minimal Root-Cause Fix:** Validate `expected < 16` at function entry (matching `to_crockford_32_version` or returning an `Err`):
  ```rust
  if expected >= 16 {
      return Err(format!("invalid expected b3 format version {expected} (must fit in 4 bits: 0..=15)"));
  }
  ```

---

#### 3. [LOW] `stamp_commit_in_cache` emits legacy `b31:` prefix instead of canonical `b3:` in gitlink mismatch error
* **Location:** `src/chain/stamp.rs:167-174`
* **Code:**
  ```rust
  return Err(ChainError::mismatch(format!(
      "bolt-links g mismatch for {} {}: header b31:{} on {}, computed b31:{}",
      id.format().as_str(),
      id.to_hex(),
      expected.to_crockford(),
      oid.to_hex(),
      actual.to_crockford()
  )));
  ```
* **Trigger / Impact:** When re-stamping a commit whose existing `bolt-links b31` `g=` entry disagrees with the verified checked-out submodule commit, the error formats digests as `b31:<52>` instead of the canonical `b3:<52>` user-facing prefix used everywhere else (`DigestProfile::B31.prefix()`, `CommitDigestPin::display()`, `src/chain/links.rs:354`). Users or scripts copying the reported digest back into `git-bolt` will get a parse failure.
* **Minimal Root-Cause Fix:** Replace `header b31:{}` and `computed b31:{}` with `header b3:{}` and `computed b3:{}`.

---

#### 4. [LOW] `canonical_commit_bytes` trailing-LF asymmetry on synthetic bodyless root commits with zero kept headers
* **Location:** `src/canonical.rs:596-600`
* **Code:**
  ```rust
  if let Some(body) = body_opt {
      out.push(b'\n');
      out.extend_from_slice(body);
  } else if kept_any || parent_count > 0 {
      out.pop();
  }
  ```
* **Trigger / Impact:** On a synthetic bodyless commit (`\n\n` absent) with `0` parents and `0` kept headers (e.g., `b"tree <oid>"`), `out` retains a trailing `\n` (`"tree <hex>\n"`), whereas any bodyless commit with `>= 1` parent or `>= 1` kept header strips the trailing `\n`. Real Git commits always carry `author`/`committer` headers (`kept_any == true`), so this does not affect standard repositories; however, an independent `b31` implementation written from a spec would likely diverge on synthetic test vectors unless either `else { out.pop(); }` is used unconditionally for `b31` or the exact condition is frozen in `SPEC.md`.
* **Minimal Root-Cause Fix:** For `DigestProfile::B31` (or all profiles if no frozen `H1`/`V3` vector covers empty-header bodyless root commits), simplify the `else` branch to `out.pop();`, or document the exact `kept_any || parent_count > 0` rule in `SPEC.md §2.3`.