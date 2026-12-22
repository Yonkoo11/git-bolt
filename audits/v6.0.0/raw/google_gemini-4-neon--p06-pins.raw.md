### Partition `p06-pins` Audit Findings

#### P06-1 — High: Unconditional `v3` and `H1` verification in `fetch_and_compute` violates profile isolation and can abort pure `b31` (`# git-bolt-pins-v4`) verification and locking
- **Location:** `src/pins/mod.rs`, `fetch_and_compute`
  ```rust
  PinScope::Tree => {
      let td_b31 = match compute_commit_tree_b31_oid(&mut repo, &ctx, &commit_oid) { ... };
      let td_v3 = match compute_commit_tree_v3_frozen(&mut repo, &ctx, &commit_oid) { ... };
      let td_h1 = match compute_commit_tree_digest_oid(&mut repo, &ctx, &commit_oid) { ... };
      ...
  }
  PinScope::Commit => {
      let mut session = crate::chain::VerifySession::new(false);
      let rep = match crate::chain::verify_commit_chain_in_session_oid(&mut repo, &ctx, &commit_oid, None, true, &mut session) { ... };
      let h1 = rep.digest.ok_or_else(...)?;
      let b31 = session.links(&commit_oid).and_then(|l| l.digest).ok_or_else(...)?;
      let frozen_v3 = match verify_commit_v3_frozen(&mut repo, &ctx, &commit_oid, false) { ... };
      ...
  }
  ```
- **Concrete Failure Mode:**
  1. For every `PinScope::Commit` pin—even when verifying or locking a pure `# git-bolt-pins-v4` (`b31`) lockfile with no `v3`/`H1` lock entries and no `signed-tag` rule—`fetch_and_compute` unconditionally runs both `verify_commit_chain_in_session_oid(..., check_trailers = true, ...)` (validating `b31` and legacy `H1` trailers) and `verify_commit_v3_frozen` (full memory-only frozen `5.1.0` `v3` history walk with bounded RAM).
  2. If a pinned dependency repository's commit history exceeds `legacy_v3.rs`'s bounded RAM limit, `verify_commit_v3_frozen` errors and aborts `git bolt verify pins` / `git bolt lock` (exit `1`) even though no `v0`/`v3` artifact is in use.
  3. If an upstream repository's history contains a mismatched/stale legacy `H1` (`Bolt-Commit:`/`Bolt-Tree:`) trailer or frozen `v3` `bolt-links` header, `b31` pin verification aborts with exit `2` (`StatedDigest`) instead of isolating `b31` from retired profiles. Similarly, under `need_signed_tag == true`, a `v3` or `H1` verification error aborts before `verify_signed_anchor_tag_for_commit` can accept a valid `b31` (`v1`) signed anchor tag.
  4. Under `PinScope::Tree`, unconditionally evaluating all three tree digest functions couples `b31` gitlink/header semantics to frozen `v3` and legacy `H1` (e.g., if a commit is valid under the active profile but errors under an unused profile).
  5. Additionally, `FetchedPin::digest_for` uses `.unwrap_or(self.digest)`, which would silently substitute a `b31` digest if `v3_digest` or `legacy_h1_digest` were ever `None` after refactoring.
- **Minimal Defensive Fix:**
  - Thread the required profiles into `fetch_and_compute` (derived from `lock_ent.profile` / `prev.profile` and `need_signed_tag`), computing `v3` and `H1` only when required by a `v2`/`v3` lockfile entry or `need_signed_tag`.
  - When `need_signed_tag == true`, store optional/fallible `v3` and `H1` digests (`Result<B3Digest, BoltError>`) so a valid `b31` (`v1`) signed anchor tag still verifies if the retired `v3`/`H1` computation fails, surfacing the retired-profile error only when the tag itself selects that profile.
  - When verifying/locking a pure `b31` pin (`!need_h1`), do not fail on legacy `H1` commit trailers (`check_trailers` / separate `b31`-only check), and remove the silent `.unwrap_or(self.digest)` fallback in `FetchedPin::digest_for` in favor of returning an explicit error if the requested profile was not computed.

---

#### P06-2 — Medium: `Commit`-scope fetches omit `tree_raw`, dropping exit-4 collision proof capture when verifying `Tree`-scoped lock entries
- **Location:** `src/pins/mod.rs`, `fetch_and_compute`, used by `verify_pins` and `lock_pins`
  ```rust
  let capture_commit_raw = sink.is_some();
  let commit_raw = if capture_commit_raw { repo.read_object_oid(&commit_oid).ok().map(|(_, raw)| raw) } else { None };
  let tree_raw = if capture_commit_raw && scope == PinScope::Tree {
      commit_raw
          .as_ref()
          .and_then(|raw| parse_commit_oid(raw.clone(), repo.object_format).ok())
          .and_then(|parsed| repo.read_object_oid(&parsed.tree).ok().map(|(_, raw)| (parsed.tree, raw)))
  } else {
      None
  };
  ```
- **Concrete Failure Mode:**
  1. `PinScope::Commit` fetches are used to verify `PinScope::Tree` lockfile entries in two paths:
     - `verify_pins` when `need_signed && task.scope == PinScope::Commit && lock_ent.scope == PinScope::Tree` (e.g., `signed-tag <repo> commit` or `--full-history` with an existing `tree` pin in `.bolt/pins.lock`).
     - `lock_pins` when upgrading an existing `tree` lock entry to `commit` scope (`prev.scope == PinScope::Tree && entry.scope == PinScope::Commit`).
  2. If the remote serves a colliding tree object (same Git tree OID, different raw bytes), `tip_tree_for` detects the digest mismatch and calls `capture_pin_evidence(sink, hit, &mut upgraded)`. Because `hit.tree_raw` is `None` for `Commit`-scope fetches, `capture_raw_object_bytes` is never called for the tree OID: the colliding tree bytes are not persisted to `.git/bolt/evidence/`, and if a prior witness for that tree OID already exists, exit `2` fails to upgrade to exit `4` (`CollisionProof`).
- **Minimal Defensive Fix:**
  - Change `if capture_commit_raw && scope == PinScope::Tree` to `if capture_commit_raw` so the single tip tree object is captured whenever an `EvidenceSink` is active.

---

#### P06-3 — Medium: Workflow YAML scanner desynchronizes `flow_depth` and falsely rejects valid workflows on block keys containing `{`/`[` or `-uses` and on plain values starting with `--- `
- **Location:** `src/pins/policy.rs`, `strip_yaml_doc_and_properties`, `line_opens_flow`, `detect_unsupported_uses_syntax`, and `YamlBlockState::scan_line`
  ```rust
  fn line_opens_flow(after_dash: &str) -> bool {
      let stripped = strip_yaml_doc_and_properties(after_dash);
      if stripped.starts_with('{') || stripped.starts_with('[') {
          return true;
      }
      if let Some((_, v)) = split_yaml_key_value(stripped) {
          let val = strip_yaml_doc_and_properties(v);
          if val.starts_with('{') || val.starts_with('[') {
              return true;
          }
      }
      false
  }
  ...
  let is_flow_line = in_flow || line_opens_flow(after_dash);
  if is_flow_line {
      let (has_uses, delta, ends_in_plain) = scan_flow_line(stripped, in_flow && starts_in_plain)?;
  ```
- **Concrete Failure Mode:**
  1. **Block-key flow desynchronization:** In YAML 1.2 block context, `{` and `[` are valid non-initial characters in plain mapping keys (e.g., `env:` entry `key{: [1, 2]`). When `!in_flow` and a mapping value opens a flow collection, `detect_unsupported_uses_syntax` passes the entire `stripped` line (including the block key) to `scan_flow_line`. `scan_flow_line` counts `{` in the key as `delta += 1`, returning a net `+1` even though `[1, 2]` closed cleanly. `self.flow_depth` remains permanently `>= 1` for the rest of the workflow file, causing all subsequent standard block `uses:` lines to fail with exit `1` (`flow-collection { uses: ... } is not supported`). Likewise, any valid non-`uses` block key ending in `-uses` whose value is a flow collection (e.g. `allowed-uses: [a, b]`) triggers `contains_flow_uses_key(stripped)` and falsely aborts verification.
  2. **`---` stripped inside mapping values:** `line_opens_flow` and `YamlBlockState::scan_line` call `strip_yaml_doc_and_properties` on mapping values (`v`/`rhs`). In YAML 1.2, `---` is only a document-start marker at column 0; after `name: `, `name: --- {foo` is a single-line plain string scalar, not a flow collection. Stripping `--- ` makes `line_opens_flow` treat `{foo` as an unclosed flow mapping (`delta = +1`), latching `self.flow_depth = 1` and rejecting all subsequent `uses:` lines.
- **Minimal Defensive Fix:**
  - Split `strip_yaml_doc_and_properties` into a line-start version (allowing leading `---`) and a value-only `strip_yaml_node_properties` (stripping only `&anchor`/`!tag`, never `---`), and use `strip_yaml_node_properties` on `v`/`rhs`.
  - Change `line_opens_flow(after_dash)` to return `Option<&str>` yielding only the flow slice (`stripped` when it starts with `{`/`[`, or `val` when the mapping value starts with `{`/`[`), and when `!in_flow`, pass only that flow slice to `scan_flow_line`.

---

#### P06-4 — Low: `--unlisted` CLI override (`opts.unlisted_override`) is not applied in `RepoPolicy::resolve`, producing inconsistent lockfile requirements with `--personal` policy overlays
- **Location:** `src/pins/mod.rs`, `RepoPolicy::resolve` and `verify_pins`
  ```rust
  impl RepoPolicy {
      fn resolve(repo: &str, layers: &[PolicyLayer], full_history: bool) -> Self {
          ...
          for layer in layers {
              ...
              let layer_requires_lock = has_pin.is_some() || (has_signed.is_none() && layer.unlisted == UnlistedPolicy::Error);
              needs_lock |= layer_requires_lock;
          }
  ```
- **Concrete Failure Mode:**
  1. `verify_pins` respects `opts.unlisted_override` in `effective_unlisted`, but `RepoPolicy::resolve` inspects raw `layer.unlisted`.
  2. If `.bolt/policy` sets `unlisted = error` and the user runs `git bolt verify pins --personal --unlisted ignore` with a personal `signed-tag actions/checkout` rule (and no lockfile entry), `verify_pins` would skip `actions/checkout` without `--personal` (exit `0`), yet fails with `MISSING PIN` (exit `1`) with `--personal` because `RepoPolicy::resolve` ignores `opts.unlisted_override` and sees `layer.unlisted == Error`.
  3. Conversely, if `.bolt/policy` sets `unlisted = ignore` and the user passes `--personal --unlisted error` with a personal `signed-tag actions/checkout` rule, `RepoPolicy::resolve` sees `layer.unlisted == Ignore` and fails to enforce a lockfile requirement for the repo layer.
- **Minimal Defensive Fix:**
  - Pass `opts.unlisted_override` into `RepoPolicy::resolve` and use `opts.unlisted_override.unwrap_or(layer.unlisted)` when evaluating `layer_requires_lock`.

---

### Partition Verdict
**`FIX_FIRST`** — No silent `uses:` parser bypass or forged exit-4 defect was found, but `P06-1` breaks `b31`/`v3`/`H1` profile isolation in `fetch_and_compute` (and can abort pure `b31` `v4` lockfile/tag verification on large or legacy-header repos), `P06-2` drops exit-4 tree collision evidence during `Commit`-scope verification of `Tree` pins, and `P06-3` causes valid workflows to fail closed due to `flow_depth` desynchronization.