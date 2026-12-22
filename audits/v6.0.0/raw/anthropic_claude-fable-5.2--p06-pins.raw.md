# Audit of partition p06-pins (`src/pins/policy.rs`, `src/pins/mod.rs`) — git-bolt v6.0.0

**Verdict: FIX_FIRST.** I found no Critical or High defect: no digest-comparison bypass, no cross-profile acceptance, and no way to hide a `uses:` key from the workflow scanner. There are four Medium and six Low defects, mostly in the v2/v3→v4 migration path, profile isolation and coverage.

This is a read-through of the two files only; nothing was compiled or run. Code outside the partition (`base32.rs`, `chain/*`, `anchor.rs`, `fsutil.rs`, `error.rs`, `main.rs`) was not visible, so findings that depend on it are marked conditional.

---

## Findings

### P06-01 — Medium — `lock` cannot migrate standalone or signed-only legacy rows, and reports a pure-legacy file as up to date

**Location:** `src/pins/mod.rs`, `lock_pins`

```rust
if policy.is_signed_only() { continue; }          // row never enters lock_plan / workflow_repos
...
for (k, &v) in &existing {
    if !workflow_repos.contains(&k.0) { desired.entry(k.clone()).or_insert(v); }   // keeps V3/H1 profile, unverified
}
...
let has_legacy_remaining = desired.values().any(|v| v.profile != DigestProfile::B31);
let would_write = added > 0 || pruned > 0 || fs::symlink_metadata(lockfile_path).is_err();
if would_write && has_legacy_remaining {
    return Err(BoltError::policy(format!("cannot mix pre-b31 standalone entries ... (remove stale standalone v2/v3 entries first)")));
}
```

**Failure mode:**
1. A `# git-bolt-pins-v3` (or `-v2`) lockfile holds workflow rows plus at least one standalone row, or a row for a repo that policy makes signed-only.
2. `git bolt lock` verifies and re-derives the workflow rows as `b31`, so `added > 0`.
3. The preserved legacy row trips the guard and the run exits 1. The workflow rows cannot be upgraded and Dependabot bumps cannot be locked.
4. The only remedy offered is to delete the legacy pins by hand, which discards them without the promised verify-before-upgrade.
5. Separately, a legacy lockfile with only standalone rows gives `added == 0 && pruned == 0`, so `lock` returns `Ok((0,0,0))` and leaves the file in v2/v3 with no notice. It will become unreadable at 7.0.0.

**Fix:**
- Add every preserved non-`B31` row to `lock_plan` at `prev.scope`. Fetch it, compare `digest_for(prev.profile)` against `prev.digest`, and re-emit it as `b31` at the same scope. A mismatch should be exit 2, as for workflow rows.
- If `existing` contains any non-`B31` row and nothing was written, return a distinct "legacy lockfile, not migrated" status rather than `(0,0,0)`.

---

### P06-02 — Medium — Canonical `b31` pin verification hard-depends on the legacy `H1` and frozen `v3` verifiers

**Location:** `src/pins/mod.rs`, `fetch_and_compute`

```rust
let td_v3 = match compute_commit_tree_v3_frozen(&mut repo, &ctx, &commit_oid) { Ok(td) => td, Err(e) => return Err(capture_chain(&mut repo, e)) };
let td_h1 = match compute_commit_tree_digest_oid(...) { ..., Err(e) => return Err(capture_chain(&mut repo, e)) };
...
let h1 = rep.digest.ok_or_else(|| BoltError::policy(format!("... missing computed legacy commit digest")))?;
let frozen_v3 = match verify_commit_v3_frozen(&mut repo, &ctx, &commit_oid, false) { Ok(r) => r, Err(e) => return Err(capture_chain(&mut repo, e)) };
```

**Failure mode:**
1. Every fetch computes all three profiles, whatever the lockfile profile or `need_signed_tag`.
2. For a `# git-bolt-pins-v4` lockfile, any failure in the frozen `v3` verifier or the `H1` walk makes a valid `b31` pin unverifiable and unlockable. Examples would be its bounded-RAM or cycle guards on a large upstream history, an unreconcilable `v0` trailer upstream, or `rep.digest == None`.
3. The resulting exit code (1, 2 or 3) and the evidence capture are attributed to the pin, although the `b31` digest was never compared.
4. `commit`-scope pins also pay two extra history walks per pin (one `H1`, one frozen `v3`); `b31` is taken from the same session as the `H1` walk.

Which legacy failures actually occur depends on `chain/*`; the unconditional coupling and the extra cost are visible in this file.

**Fix:** Pass the set of needed profiles into `fetch_and_compute`:
- `B31` always.
- `V3`/`H1` only when a lock entry for that key has that profile, or when signed-tag verification is requested and the anchor matcher needs them.
- Leave the unused `Option`s as `None`, and have `AnchorDigestMode` take `Option`s.

---

### P06-03 — Medium — `verify pins` OK line shows a `b31` digest that was never compared when the lockfile is v2/v3

**Location:** `src/pins/mod.rs`, `verify_pins`

```rust
(hit.digest_for(lock_ent.profile), hit)
...
last_observed = Some((lock_ent.scope, lock_fetch.digest));     // always the b31 digest
...
"  OK {}@{} <- {} [{}:b3:{}...]", ..., &to_crockford_32(&obs)[..12]
```

**Failure mode:**
1. With a `# git-bolt-pins-v2` (`blake3:` H1) or `-v3` lockfile, the comparison uses the legacy digest.
2. The success line prints the first 12 characters of the `b31` digest under `b3:`. The truncation removes the version character.
3. The printed value matches nothing in the lockfile and was checked against nothing.
4. `PinVerifyReport` has no field recording that a legacy profile satisfied the pin, so the caller cannot emit a pre-`b31` notice.

The user sees a `b3:` identifier and exit 0 for a pin held only by `H1`. This is the silent conflation the release says it never does.

**Fix:**
- Record the compared value: `last_observed = Some((lock_ent.scope, observed_dig, lock_ent.profile))`.
- Print with `profile.format_digest`.
- In the Commit-fetch/Tree-lock branch, stop pairing `lock_ent.scope` with the commit digest.
- Add `legacy_profile_pins: usize` (or per-profile counts) to `PinVerifyReport`.

---

### P06-04 — Medium — Local composite actions are ignored, so unpinned third-party `uses:` can pass `unlisted = error`

**Location:** `src/pins/policy.rs`, `parse_uses_after_dash` and `collect_workflow_files`

```rust
if val.starts_with("./") || val.starts_with(".\\") || val.starts_with("docker://") {
    return Ok(UsesLine::IgnoredUses);
}
...
if matches!(path.extension().and_then(|s| s.to_str()), Some("yml" | "yaml")) { entries.push(path); }   // non-recursive
```

**Failure mode:**
1. A PR adds `.github/actions/build/action.yml` containing `- uses: evil/repo@main`.
2. A workflow references it as `uses: ./.github/actions/build`.
3. The workflow line is `IgnoredUses`, and the directory scan never opens the `action.yml`.
4. `git bolt verify pins` exits 0 with policy `unlisted = error`.

**Fix:**
- For an `IgnoredUses` local path, resolve `<repo-root>/<path>/action.yml|action.yaml` and feed it through `parse_workflow_file`. Refuse symlinks, guard against cycles, and fail closed if the path escapes the repo.
- At minimum, count local references in the report and document the gap in `SPEC.md` §6.

---

### P06-05 — Low — Cross-profile fallback in `FetchedPin::digest_for`

**Location:** `src/pins/mod.rs`

```rust
DigestProfile::V3 => self.v3_digest.unwrap_or(self.digest),
DigestProfile::H1 => self.legacy_h1_digest.unwrap_or(self.digest),
```

**Failure mode:** If a legacy digest is ever `None` (for example after the P06-02 fix), a `b31` digest is silently compared and printed as V3/H1. Today both are always `Some`, and a mismatch would fail closed, but the mismatch message would label a `b31` value as `blake3:`.

**Fix:** Return `Result<B3Digest, BoltError>` and fail with a policy error such as "profile digest not computed". Never substitute another profile.

---

### P06-06 — Low — Credentials in URL repo keys are printed unredacted

**Location:** `src/pins/policy.rs` and `src/pins/mod.rs`

- `normalize_repo_key` deliberately preserves `user:password@`.
- `redact_url_for_tty` is applied only to `remote_url`.
- The raw key reaches stdout/stderr in `parse_lockfile` ("conflicting lockfile entries for {repo}"), in `verify_pins` ("`{}@{}` ({}): locked …", "MISSING PIN … standalone `{repo}@…`", the `OK {}@{}` lines) and in `lock_pins` ("refusing to overwrite/downgrade …").

**Failure mode:** A standalone row `https://ci:TOKEN@git.corp/x.git\t…` causes the token to appear in CI logs on every run, including successful ones.

**Fix:** Pass every user-facing `repo` through `redact_url_for_tty`. Ideally reject userinfo in lockfile and policy keys and require credentials via `--map` or a credential helper.

---

### P06-07 — Low (conditional on `BoltError`) — `ErrorCollector` drops evidence notes and later distinct errors

**Location:** `src/pins/mod.rs`, `ErrorCollector::push_verify` and `finish`

```rust
self.stated.entry((repo.to_owned(), oid)).or_insert_with(|| (Vec::new(), err.message().to_owned())).0.push(loc);
self.other.entry((repo.to_owned(), oid)).or_insert_with(|| (Vec::new(), err)).0.push(loc);
```

**Failure mode:**
- The signed-tag path attaches evidence with `err.with_note(note)`. Stated-digest errors are stored by `message()` only. If notes are held separately from the message, the "evidence saved / NOT saved" line is lost. The same applies to notes added by `capture_stated_oid`. The lock-mismatch path avoids this by inlining the note into the message, which suggests the difference is unintended.
- A second error for the same `(repo, oid)` with a different kind is discarded by `or_insert_with`. This is reachable when two `--map` keys normalise to the same slug, and it can mask an exit-3 kind behind an exit-1 one.

**Fix:** Store the full `BoltError` in `stated`. For a second error on the same key, keep the higher-precedence kind, for example with `BoltError::join`.

---

### P06-08 — Low — Unicode whitespace trimming differs from YAML (space and tab only)

**Location:** `src/pins/policy.rs`

- `line.trim_start()` in `scan_line` and `parse_workflow_uses_line`
- `rhs.trim_start()` and `.trim()` in `split_yaml_value`
- `starts_with(char::is_whitespace)` in `strip_yaml_dashes` and `strip_yaml_doc_and_properties`
- `val.trim()` before `is_yaml_block_scalar_header`

**Failure mode:**
- `uses: owner/repo@<sha>\u{00A0}` is recorded as a SHA-pinned ref and locked, although YAML's value has a trailing NBSP.
- `key: \u{00A0}|` is a plain scalar in YAML, but the scanner enters block-scalar skip mode.
- A line containing only NBSP is treated as blank inside a block scalar.

I could not build a valid workflow that hides a `uses:` key this way, because the lines that follow are invalid YAML. It is still a parser differential in a fail-closed scanner.

**Fix:** Use `trim_start_matches([' ', '\t'])` and equivalents throughout. In `validate_workflow_line_breaks`, reject any non-ASCII `char::is_whitespace()` character other than space and tab.

---

### P06-09 — Low — `--map` targets bypass validation and resolve relative to the temp directory

**Location:** `src/pins/mod.rs`, `resolve_remote_url` and `run_temp_git`

```rust
if let Some((_, mapped)) = opts.remote_map.iter().find(|(k, _)| normalize_repo_key(k) == norm) { return Ok(mapped.clone()); }
...
scrubbed_git_cmd(real_git, None).current_dir(dir)
```

**Failure mode:**
- A mapped value is never passed to `validate_remote_spec`. Values such as `ext::sh -c …` reach `git fetch` and `git ls-remote`. The `--` separator prevents option injection but not transport helpers.
- A relative path such as `--map a/b=../mirror` is resolved against the ephemeral bare repo, so it fails or silently points somewhere else.
- Two map keys that normalise identically (`A/b`, `a/B`) are resolved by BTreeMap order with no error.

**Fix:**
- Require mapped values to be an allowed-scheme URL or an absolute existing path.
- Reject `::` transports and set `-c protocol.ext.allow=never` on temp-repo commands.
- Reject duplicate normalised map keys when options are built.

---

### P06-10 — Low — Assorted

1. **Partial runs prune live pins.** `lock_pins` prunes every existing row whose repo appears in `workflow_repos`. Running `git bolt lock .github/workflows/a.yml` deletes rows for the same repo at other SHAs used only by `b.yml`. *Fix:* prune only when the scanned set is the default full set, or behind an explicit `--prune`.

2. **Column 2 is not always a commit OID.** The lock key is `pin.git_oid` as written in the workflow, while the digest is for `peel_to_commit_oid`. A `uses:` pinned to an annotated-tag object SHA writes a tag OID into the column documented as `<commit-oid>`. An independent implementation would mis-key it. *Fix:* reject non-commit OIDs (`commit_oid != oid`) or document the column as the OID as written.

3. **Unbounded network calls.** `ls_remote_matching_refs` buffers the whole `git ls-remote` output with `.output()` and no size cap, and there is no timeout on any network subprocess. A hostile or hung remote stalls or exhausts memory in `verify pins`. *Fix:* cap stdout and add a timeout.

---

## Reviewed with no defect found

- **Workflow scanner bypass attempts** (`YamlBlockState`, `scan_flow_line`, `strip_yaml_comment_outside_quotes`, `detect_unsupported_uses_syntax`). I tried the following and each one either errors or over-reports:
  - quoted, escaped, anchored, tagged, alias, `?` and document-prefixed `uses` keys;
  - JSON-style `"k":"v # …"` comment truncation, which is caught as an unclosed quote in `scan_flow_line`;
  - multi-line flow desynchronisation — once in flow mode, any `uses` followed by `:` errors;
  - block-scalar header and indent tricks: `- name: |` with a sibling `uses:`, unrecognised `- |`, `key:\n  |`, `[a]: |`, explicit indentation indicators, tab lines;
  - multi-line plain and quoted scalars;
  - `\` and `//` path separators and multiple `@` in the value.
- **Policy layering** (`RepoPolicy::resolve`). A `--personal` layer cannot waive a repo layer's lock or scope requirement. The Tree-lock plus Commit-signed case verifies both from a single fetch.
- **Lockfile parsing.** Per-header column counts, duplicate and conflict handling, and repo/OID normalisation are sound. Profile isolation rests on `decode_crockford_32` rejecting `v0` and `v2..15`, and on `decode_crockford_32_v0` rejecting `v1`; confirm this in the `base32.rs` partition.
- **Writer.** A `# git-bolt-pins-v4` file is never emitted containing a legacy digest; the `has_legacy_remaining` guard is airtight, which is exactly what causes P06-01.
- **Not checkable from here.** Whether `git bolt lock` is refused under `--read-only` must be confirmed in `main.rs`. `lock_pins` itself has no read-only gate and takes a `FileLock` under `.git/`.