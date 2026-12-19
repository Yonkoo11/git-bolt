Audit of partition `p01-base32-hex-anchor` (`src/lib.rs`, `src/base32.rs`, `src/hex.rs`, `src/anchor.rs`).

`src/base32.rs` and `src/hex.rs` are clean: the 52-char lowercase Crockford Base32 codec enforces a strict bijection (zero uppercase/aliases/hyphens, strict 4 zero trailing bits on char #52, exact inclusive `[lo, hi]` prefix ranges with `lo[0] == hi[0]`), and `CommitDigestPin`/`TreeDigestPin` keep canonical H3 (`b3:`) strictly type-separated from legacy H1 (`blake3:`).

Four concrete defects were identified in `src/anchor.rs`:

---

### P01-1 — Medium: `validate_tag_prefix` allows uppercase, misplaced, and `/`/`.`-delimited digest pins that diverge from `extract_digest_pin_from_refname`

- **Location:**
  - `src/anchor.rs` — `validate_tag_prefix` (lines 42–44):
    ```rust
    if prefix.contains("+b3-") || prefix.contains("+blake3-") {
        return Err(format!("tag prefix must not already contain '+b3-' or '+blake3-': {:?}", sanitize_for_tty(prefix)));
    }
    ```
  - `src/anchor.rs` — `parse_digest_bound_tag_name` (lines 127–139):
    ```rust
    if let Some((prefix, b3_part)) = bare.rsplit_once("+b3-") {
        validate_tag_prefix(prefix)?;
        let dig = decode_crockford_32(b3_part)...?;
        return Ok((prefix, CommitDigestPin::H3(H3Digest::from_bytes(dig))));
    }
    ```
  - `src/anchor.rs` — `create_anchor_tag` (`check_written`, lines 354–377), which validates only `parse_anchor_tag_object(&raw)` and never calls `TagAnchors::resolve(&full_ref, Some(parsed))`.

- **Concrete Failure Mode:**
  1. **Self-bricking tag creation (`+B3-` / `+BLAKE3-`):** Calling `create_anchor_tag(repo, "v5.0.0+B3-rc1", "HEAD", opts)` (or `format_digest_bound_tag`) passes `validate_tag_prefix` and `check_written()`, creating and signing `refs/tags/v5.0.0+B3-rc1`. Subsequent `verify_anchor_tag` fails via `extract_digest_pin_from_refname` (`non-lowercase b3 digest pin prefix`), and `verify_all_anchor_tags_in_session` fails repository-wide across all `TagFilter` modes because every tag refname is passed through `extract_digest_pin_from_refname`.
  2. **Conflicting pin creation (`/` or `.` boundary):** Calling `create_anchor_tag(repo, "v5.0.0/b3-<52-crockford-of-other-commit>", "HEAD", opts)` (or `v5.0.0.b3-...` / `v5.0.0/blake3-<64-hex>`) passes `validate_tag_prefix` and `check_written()`, creating a signed tag whose refname pin disagrees with its signed `Bolt-Commit:` trailer, causing `verify_anchor_tag` and hooks/`fsck` to fail with exit `2` (`BoltError::stated_digest`).
  3. **Divergent parsing in `parse_digest_bound_tag_name`:** `parse_digest_bound_tag_name("v5.0.0/b3-<d1>+b3-<d2>")` and `parse_digest_bound_tag_name("v5.0.0+B3-foo+b3-<d2>")` return `Ok(...)`, silently ignoring conflicting or malformed pins in `prefix` that `extract_digest_pin_from_refname` rejects.

- **Minimal Defensive Fix:**
  Validate `prefix` against `extract_digest_pin_from_refname` inside `validate_tag_prefix`:
  ```rust
  match extract_digest_pin_from_refname(prefix) {
      Ok(None) => {}
      Ok(Some(_)) => {
          return Err(format!("tag prefix must not already contain a digest pin: {:?}", sanitize_for_tty(prefix)));
      }
      Err(e) => {
          return Err(format!("tag prefix contains malformed digest pin ({e}): {:?}", sanitize_for_tty(prefix)));
      }
  }
  ```
  Additionally, in `create_anchor_tag`'s `check_written()`, validate `TagAnchors::resolve(&full_ref, Some(parsed))?` so read-back enforces the exact same refname/body anchor rules as `verify_anchor_tag`.

---

### P01-2 — Low: `TagAnchors::combine` misclassifies mixed-profile pins (`+b3-` + `Bolt-Commit: blake3:`) as Exit `2` (`StatedDigest`)

- **Location:**
  - `src/anchor.rs` — `TagAnchors::combine` (lines 488–497):
    ```rust
    let commit = agree(name_commit, body_commit, |a, b| {
        format!(
            "tag {:?}: its refname pin states {} and its Bolt-Commit body states {}; both cannot match the commit",
            sanitize_for_tty(bare),
            a.display(),
            b.display()
        )
    })
    .map_err(BoltError::stated_digest)?;
    ```

- **Concrete Failure Mode:**
  If an annotated tag on commit `C` combines a v5 `+b3-<H3(C)>` refname pin with a legacy `Bolt-Commit: blake3:<H1(C)>` body trailer (or `+blake3-<H1(C)>` with `Bolt-Commit: b3:<H3(C)>`), `agree` compares distinct enum variants (`CommitDigestPin::H3 != CommitDigestPin::LegacyH1`) and returns `BoltError::stated_digest` (exit `2`, triggering raw-object evidence capture in `verify_all_anchor_tags_in_session`) with the factually inaccurate message `"both cannot match the commit"` — even when both digests validly match commit `C`. By contrast, mixing `+b3-` and `+blake3-` within the refname returns `BoltError::policy` (exit `1`) via `TagAnchors::resolve`.

- **Minimal Defensive Fix:**
  Explicitly reject cross-profile combinations as `BoltError::policy` (exit `1`) before calling `agree`:
  ```rust
  if matches!(
      (name_commit, body_commit),
      (Some(CommitDigestPin::H3(_)), Some(CommitDigestPin::LegacyH1(_)))
          | (Some(CommitDigestPin::LegacyH1(_)), Some(CommitDigestPin::H3(_)))
  ) {
      return Err(BoltError::policy(format!(
          "tag {:?} mixes canonical `b3:` and legacy `blake3:` commit pins",
          sanitize_for_tty(bare)
      )));
  }
  ```

---

### P01-3 — Low: `verify_all_anchor_tags_in_session` rejects shallow clones in `VerifyTagMode::TreeOnly` mode, diverging from `verify_anchor_tag`

- **Location:**
  - `src/anchor.rs` — `verify_all_anchor_tags_in_session` (lines 775–777):
    ```rust
    if !opts.allow_shallow && repo.has_shallow_grafts() {
        return Err(BoltError::policy("repository is a shallow clone (unshallow first)"));
    }
    ```

- **Concrete Failure Mode:**
  In a shallow clone, calling `verify_anchor_tag(repo, tag, VerifyTagOpts { verify_sig: true, mode: VerifyTagMode::TreeOnly, allow_shallow: false })` succeeds (verifying `Bolt-Tree:` per SPEC §6.1 rule 4 without traversing commit history), whereas calling `verify_all_anchor_tags` / `verify_all_anchor_tags_in_session` with the exact same `VerifyTagOpts` fails unconditionally with `"repository is a shallow clone (unshallow first)"`.

- **Minimal Defensive Fix:**
  Skip the upfront shallow rejection when verifying in `VerifyTagMode::TreeOnly`:
  ```rust
  if !opts.allow_shallow && !matches!(opts.mode, VerifyTagMode::TreeOnly) && repo.has_shallow_grafts() {
      return Err(BoltError::policy("repository is a shallow clone (unshallow first)"));
  }
  ```

---

### P01-4 — Low: `tag_has_bolt_anchor` does not normalize a leading `refs/tags/` prefix, causing false negatives on body-anchored tags

- **Location:**
  - `src/anchor.rs` — `tag_has_bolt_anchor` (lines 750–758):
    ```rust
    pub fn tag_has_bolt_anchor(repo: &mut GitRepo, bare: &str) -> Result<bool, String> {
        let full_ref = format!("refs/tags/{bare}");
        if extract_digest_pin_from_refname(&full_ref)?.is_some() {
            return Ok(true);
        }
        let Some(oid) = resolve_tag_ref(repo, &full_ref)? else {
            return Ok(false);
        };
    ```

- **Concrete Failure Mode:**
  Unlike `verify_anchor_tag` and `parse_digest_bound_tag_name` (which both strip an optional `"refs/tags/"` via `bare_tag_name`), `tag_has_bolt_anchor` prepends `"refs/tags/"` unconditionally. If a library caller passes a full refname `"refs/tags/v5.0.0"` for a body-anchored tag (carrying `Bolt-Tree:`/`Bolt-Commit:` without a `+b3-` name suffix), `resolve_tag_ref` queries `"refs/tags/refs/tags/v5.0.0"`, gets `Ok(None)`, and silently returns `Ok(false)`.

- **Minimal Defensive Fix:**
  Normalize the input with `bare_tag_name`:
  ```rust
  let full_ref = format!("refs/tags/{}", bare_tag_name(bare));
  ```