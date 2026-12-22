### Partition Audit Report: `p02-base32-hex-canonical-links`

Files audited:
- `src/lib.rs`
- `src/base32.rs`
- `src/hex.rs`
- `src/canonical.rs`
- `src/chain/mod.rs`
- `src/chain/parse.rs`
- `src/chain/links.rs`
- `src/chain/stamp.rs`

---

#### Finding P02-01 — Medium: `extract_digest_pin_from_refname` fails open (`Ok(None)`) on revision-walked or suffixed `b3-<52>` refs without `+`

- **Location:** `src/hex.rs`, `looks_like_b3_pin` (lines 177–185) and `extract_digest_pin_from_refname` (lines 259–278)
  ```rust
  fn looks_like_b3_pin(payload: &str) -> bool {
      if payload.len() == B3_CROCKFORD_LEN && !payload.contains('-') {
          return true;
      }
      payload.len() >= 40 && !payload.contains('-') && payload.bytes().all(|b| b.is_ascii_alphanumeric())
  }
  ```
- **Concrete Failure Mode:**
  `extract_digest_pin_from_refname` accepts `b3-<52>` at start-of-string, `/`, `.`, or `+` boundaries (e.g., `refs/tags/b3-<52>`, `b3-<52>`, `v6.0.0.b3-<52>` all return `Ok(Some(CommitDigestPin::...))`). However, when `delim != Some(b'+')` (`after_plus == false`) and a Git revision-walk operator or suffix is attached to the pin:
  1. `refs/tags/b3-<52>~1`, `b3-<52>^0`, `b3-<52>^{commit}`, `b3-<52>@{0}`, `b3-<52>:README.md`, `v6.0.0.b3-<52>~1`, `refs/tags/b3-<52>-rc1`, or `refs/tags/v6.0.0-b3-<52>~1` produce a `payload` of length `> 52` containing `~`, `^`, `@`, `:`, or `-`.
  2. `payload.len() == B3_CROCKFORD_LEN` is `false`, `after_plus` is `false`, and `looks_like_b3_pin(payload)` returns `false` because `~`, `^`, `@`, `:`, and `-` fail `!payload.contains('-') && payload.bytes().all(|b| b.is_ascii_alphanumeric())`.
  3. `extract_digest_pin_from_refname` therefore silently returns **`Ok(None)`** instead of failing closed with `Err`, allowing revision-walked digest-bound refs (e.g. `b3-<52>~1` resolving to the tag's parent) or uppercase/misplaced variants (`B3-<52>~1`, `v6.0.0-b3-<52>~1`) to bypass pin verification. By contrast, `looks_like_hex_pin` splits on `['~', '^', '@', ':', '-']` specifically to catch these cases for legacy `blake3-` pins.
- **Minimal Defensive Fix:**
  Mirror `looks_like_hex_pin`'s delimiter splitting in `looks_like_b3_pin` while keeping the `>= 40` threshold so descriptive branch names (`refs/heads/b3-20260401`, `refs/heads/b3-migration2`, `refs/heads/release-b3-migration2`) remain unaffected:
  ```rust
  fn looks_like_b3_pin(payload: &str) -> bool {
      if payload.len() == B3_CROCKFORD_LEN && !payload.contains('-') {
          return true;
      }
      // Only treat non-`+` tokens as digest typos or revision-walked pins when a
      // delimiter-separated segment is plausibly digest-length (>= 40 alnum chars),
      // so descriptive branch names like `refs/heads/b3-20260401` are never rejected.
      payload.split(['~', '^', '@', ':', '-']).any(|seg| seg.len() >= 40 && seg.bytes().all(|b| b.is_ascii_alphanumeric()))
  }
  ```

---

#### Finding P02-02 — Medium: Dual-stamped commits carrying `bolt-links b31` alongside a future `bolt-links <algo>` token are misclassified as `CommitClassOid::Unsupported`

- **Location:** `src/chain/parse.rs`, `classify_parsed_commit` (lines 227–260) and `parse_commit_detailed` (lines 274–301)
  ```rust
  let class = match st.tree_claim {
      None if st.parent_claims.is_empty() && st.gitlinks.is_empty() => {
          if has_unknown_algos {
              CommitClassOid::Unsupported
          } else {
              CommitClassOid::Plain
          }
      }
      ...
  ```
  ```rust
  let unknown_algorithms: Vec<String> = std::mem::take(&mut st.unknown_algos).into_iter().collect();
  match classify_parsed_commit(tree_parents, first_bolt_err, st, !unknown_algorithms.is_empty()) {
  ```
- **Concrete Failure Mode:**
  `b31` intentionally strips every `bolt-links` header regardless of algorithm token (`is_any_links_header`) so a future release can emit dual-stamped commits carrying both `bolt-links b31 ...` and `bolt-links b32 ...` without breaking `6.x` verification. However, on such a dual-stamped commit (which has no legacy H1 `bolt-tree blake3` header):
  1. `links::parse_line` parses `bolt-links b31 ...` into `records` (`records.len() == 1`) and inserts `"b32"` into `st.unknown_algos`.
  2. `st.tree_claim` is `None`, and `classify_parsed_commit` receives `has_unknown_algos = true` without checking whether `records.is_empty()`.
  3. `parsed.class` is set to `CommitClassOid::Unsupported` even though the commit carries a supported `b31` stamp (unlike a legacy H1 dual-stamped commit `bolt-tree blake3` + `bolt-tree future`, which classifies as `Carrying` while preserving `unknown_algorithms`).
  4. Downstream verification/coverage/policy code checking `CommitClassOid::Unsupported` treats a valid `b31`-stamped commit carrying a future companion header as unsupported.
- **Minimal Defensive Fix:**
  Only classify as `CommitClassOid::Unsupported` when no supported `b31` record is present either (while still preserving `unknown_algorithms` on `ParsedCommitOid`):
  ```rust
  let only_unknown_algos = !unknown_algorithms.is_empty() && records.is_empty();
  match classify_parsed_commit(tree_parents, first_bolt_err, st, only_unknown_algos) {
  ```

---

#### Finding P02-03 — Low: `stamp_commit_in_cache` frontier-replay guard checks H1 `SubmoduleCoverage` instead of `b31` `SubmoduleCoverage`

- **Location:** `src/chain/stamp.rs`, `stamp_commit_in_cache` (lines 120–124)
  ```rust
  let has_named_asserted = records.iter().any(|r| r.tree.0 == parsed.tree && !r.gitlinks.is_empty());
  // A newly resolved submodule (`g=` assertion) may itself be a commit behind a checkpoint.
  let input = verify_preloaded_with_replay(repo, &ctx, oid, &parsed.raw, cache, |rep, c| {
      c.used_frontier() && (rep.submodules.legacy_gitlinks() > 0 || has_named_asserted)
  })?;
  ```
- **Concrete Failure Mode:**
  `rep` is the H1 `VerifyReportOid`. When stamping a commit that carries a legacy H1 `bolt-gitlink blake3` header (and no `bolt-links b31` record yet) with a warm frontier cache (`c.used_frontier() == true`):
  1. Under H1, the gitlink was asserted by `bolt-gitlink blake3`, so `rep.submodules.legacy_gitlinks() == 0`.
  2. `has_named_asserted` is `false` because no `bolt-links b31` record exists yet.
  3. The `extra_replay` predicate returns `false`, skipping the full replay even though `b31` has no legacy `bolt-gitlink` fallback (`links.submodules().legacy_gitlinks() > 0`) and `resolve_b31_gitlinks_cached` subsequently promotes that submodule into a new `g=` assertion.
- **Minimal Defensive Fix:**
  Inspect `b31`'s `SubmoduleCoverage` from the verified cache entry as well:
  ```rust
  let input = verify_preloaded_with_replay(repo, &ctx, oid, &parsed.raw, cache, |rep, c| {
      let b31_legacy = c.get_verified(oid).and_then(|v| v.links.submodules()).is_some_and(|s| s.legacy_gitlinks() > 0);
      c.used_frontier() && (rep.submodules.legacy_gitlinks() > 0 || b31_legacy || has_named_asserted)
  })?;
  ```

---

#### Finding P02-04 — Low: `canonical_commit_bytes` retains a stray trailing `\n` on body-less root commits with zero kept headers

- **Location:** `src/canonical.rs`, `canonical_commit_bytes` (lines 611–614)
  ```rust
  if let Some(body) = body_opt {
      out.push(b'\n');
      out.extend_from_slice(body);
  } else if kept_any || parent_count > 0 {
      out.pop();
  }
  ```
- **Concrete Failure Mode:**
  `out` unconditionally starts with `"tree <64-hex>\n"`, and every emitted parent or kept header block appends `\n`. For any body-less input (`body_opt == None`), `out` therefore always ends with one extra `\n` relative to `lines.join("\n")`. When `body_opt` is `None`, `parent_count == 0`, and all input header blocks are stripped (e.g. a degenerate/synthetic root commit `b"tree <40-hex>"` or `b"tree <40-hex>\nbolt-links b31 ..."` passed to the public `build_canonical_commit_b31`), `kept_any || parent_count > 0` is `false`, so `out` retains a trailing `\n` (`"tree <64-hex>\n"`), whereas `parent_count > 0` or `kept_any == true` strips it. This creates an edge-case divergence against any independent implementation or formal model that formats canonical commit headers via `join("\n")`.
- **Minimal Defensive Fix:**
  Unconditionally pop the trailing `\n` when `body_opt` is `None` (at least for `DigestProfile::B31`, or across all profiles since valid Git commits always retain `author`/`committer`):
  ```rust
  if let Some(body) = body_opt {
      out.push(b'\n');
      out.extend_from_slice(body);
  } else {
      out.pop();
  }
  ```

---

### Partition Verdict

**`FIX_FIRST`** — `src/base32.rs` and `src/chain/links.rs` are clean and well-hardened, but **P02-01** (fail-open revision-walked `b3-<52>` refs) and **P02-02** (forward-compatibility misclassification of `b31` + future `bolt-links` dual-stamped commits) are concrete, low-risk fixes that should land before tagging `v6.0.0`, alongside **P02-03** and **P02-04**.