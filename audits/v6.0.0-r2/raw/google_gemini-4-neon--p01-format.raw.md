Overall, `p01-format` is well-structured and closely matches `SPEC.md` and `LEGACY.md`. I found three issues—one performance/DoS bug on large valid commits, and two low-severity bugs.

---

### 1. Quadratic ($O(N^2)$) verification time on a commit with a large `bolt-links b31` line

- **Where:** `src/chain/stamp.rs`, `Record::new` (lines 23–36), and potentially `Record::of_parent` (lines 48–50).
- **How it happens:**
  `SPEC.md §9` allows commits up to 64 MiB, and `SPEC.md §4.1` allows a `bolt-links b31` line to contain arbitrary extra `p=<ID>:<digest>` entries (entries whose ID is not an actual parent of the commit are ignored after parsing). A single 64 MiB commit—even one with zero or one actual parent—can carry a valid `bolt-links b31 sha1` line with up to ~699,000 `p=<40-hex>:<52-b3>` parts (96 bytes each; ~559,000 for `sha256`).

  When `Stamps::read` parses that line via `Record::decode` → `Record::new`, lines 31–33 check for conflicting digests for the same parent ID using a linear scan over all preceding entries:
  ```rust
  if parents[..n].iter().any(|(earlier, other)| earlier == id && other != digest) {
      return Err(malformed("two digests for one parent"));
  }
  ```
  When all `p=` IDs are distinct, `any(...)` never short-circuits and performs $N(N - 1) / 2 \approx 2.44 \times 10^{11}$ comparisons over a ~45 MB `Vec<Pair>` (~16 TB of memory reads). On typical hardware, validating a single such commit hangs `git-bolt` (and therefore `git clone`, `git fetch`, or `git bolt verify`) for several minutes, while the commit itself compresses down to a few megabytes in a packfile.

  Similarly, `Record::of_parent` (line 49) linearly scans `self.parents`. If its caller (presumably `src/chain/verify.rs`, not shown) calls `record.of_parent(parent)` once per parent of a commit that has both many actual parents and many `p=` entries (e.g., ~300,000 of each still fits in ~43 MiB), that loop is also $O(P \cdot N)$. I would need to see `src/chain/verify.rs` to confirm how `of_parent` is called.
- **What it means for a user:** `Medium` — A malicious remote or crafted repository can stall `git clone`, `git fetch`, or `git bolt verify` for many minutes per commit using an object within the documented 64 MiB limit.
- **The smallest correction:**
  In `Record::new`, keep the slice scan when `parents.len() <= 16` (zero allocation for normal commits), and otherwise check for conflicting duplicates with a `HashMap<&GitOid, &B3Digest>` pre-sized to `parents.len()` ($O(N)$):
  ```rust
  if parents.len() > 16 {
      let mut seen = std::collections::HashMap::with_capacity(parents.len());
      for (id, digest) in &parents {
          if id.format() != tree.0.format() {
              return Err(malformed("IDs in two formats"));
          }
          if *id == tree.0 {
              return Err(malformed("the ID of the directory is also that of a parent"));
          }
          if seen.insert(id, digest).is_some_and(|earlier| earlier != digest) {
              return Err(malformed("two digests for one parent"));
          }
      }
      return Ok(Self { tree, parents });
  }
  ```
  (If `verify.rs` calls `of_parent` in a loop over `parents`, also index `parents` with a `HashMap` when `parents.len() > 16`.)
- **How sure you are:** Certain for `Record::new`; conditional on `src/chain/verify.rs` for `Record::of_parent`.

---

### 2. Off-by-one upper bound in `base32::range` error message

- **Where:** `src/base32.rs`, `range`, lines 47–53 (specifically line 49).
- **How it happens:**
  `SPEC.md §2.2` specifies that a digest prefix has 8 to 51 characters (`LEN` is 52). Line 48 enforces `8..52` (i.e., 8 to 51), but line 49 formats `{LEN}` instead of `LEN - 1`:
  ```rust
  if !(8..LEN).contains(&start.len()) {
      return Err(format!("8 to {LEN} characters are needed, not {}", start.len()));
  }
  ```
  Passing a 52-character string produces the contradictory error `"8 to 52 characters are needed, not 52"`, and passing `< 8` or `> 52` characters tells the user that 52 characters are accepted when they are not. (I would need to see the callers of `base32::range` to know whether a 52-character user input can reach `range` directly rather than being handled as a full digest first, though the `< 8` and `> 52` cases still report the wrong upper bound.)
- **What it means for a user:** `Low` — Incorrect/contradictory error message on invalid prefix length.
- **The smallest correction:**
  ```rust
  return Err(format!("8 to {} characters are needed, not {}", LEN - 1, start.len()));
  ```
- **How sure you are:** Certain.

---

### 3. `canonicalize_mode` accepts an empty byte slice as mode `0`

- **Where:** `src/canonical.rs`, `canonicalize_mode`, lines 146–153 (and `is_all_octal`, lines 131–133).
- **How it happens:**
  When `canonicalize_mode(b"")` is called, `is_all_octal(b"")` returns `true` (empty iterator), `parse_octal_u32(b"")` returns `Some(0)`, and `canonicalize_mode` returns `Ok((b"0", 0))` instead of an error.

  In `canonical_tree`, `check_mode` still rejects this because `0` is not a valid Git mode and `b"0" != b""`. In `tree_digest_with`, tree validation is delegated to `check_git_tree` / `tree_entry_at` (in `src/git.rs`, not shown); assuming those also reject mode value `0`, no invalid Git tree is accepted. However, `canonicalize_mode` is `pub` and documented to validate an octal Git tree mode string, so any caller relying on it alone (or inspecting its error message for an entry starting with `SP` like `b" name\0<id>"`) gets `Ok((b"0", 0))` instead of a malformed-mode error.
- **What it means for a user:** `Low` — Misleading error or silent acceptance only if a caller uses `canonicalize_mode` without also validating the returned mode value (would need to see `src/git.rs` to confirm whether `check_git_tree` / `tree_entry_at` depend on it).
- **The smallest correction:**
  In `canonicalize_mode` (line 147), reject empty input:
  ```rust
  if raw.is_empty() || !is_all_octal(raw) {
  ```
- **How sure you are:** Certain about the behavior of `canonicalize_mode(b"")`; would need `src/git.rs` to confirm whether any internal caller is impacted beyond error wording.