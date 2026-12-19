# Audit of partition p08-pins (`src/pins/policy.rs`, `src/pins/mod.rs`) — 6 concrete defects found

I found two High, two Medium and two Low defects. Everything below comes from reading the two files; nothing was compiled or run. P08-02 depends on code outside this partition, and P08-03, P08-04 and P08-06 on parser or GitHub behaviour; each says so.

---

## P08-01 — High — Flow-collection continuation lines hide `uses:` behind a quote at line start

**Location:** `src/pins/policy.rs`, `scan_flow_line` (and the same per-line reset in `strip_yaml_comment_outside_quotes`):

```rust
let mut expect_key = true;
let mut at_node_start = true;          // reset for EVERY physical line
...
let (tok, is_suspicious_escape, is_quoted) = if at_node_start && (b == b'"' || b == b'\'') {
    let (end, closed, has_escape) = scan_yaml_quoted(bytes, i);
```

**Failure mode:** The scanner assumes every flow line starts at a node boundary. YAML allows a plain scalar to continue onto the next line inside a flow collection, and there a leading `"` is a literal character, not a quote.

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    steps: [ { name: foo
      "bar, uses: evil/action@main, with: { k: a"b } } ]
```

1. Any YAML 1.1/1.2 parser reads the step as `{name: 'foo "bar', uses: 'evil/action@main', with: {k: 'a"b'}}`.
2. Line 1 opens the flow and sets `flow_depth = 2`.
3. On line 2 the scanner sees `"` at "node start" and swallows `bar, uses: evil/action@main, with: { k: a` as one closed quoted token.
4. That token is not followed by `:`, so `saw_uses` stays false.
5. The remaining `} } ]` gives delta −3 and `saturating_add_signed` brings `flow_depth` back to 0.
6. No pin is emitted and no error is raised. `verify pins` exits 0 with a floating, unlocked, unsigned action in the workflow, even under `unlisted = error`. `git bolt lock` also skips it.

**Fix:** Persist flow lexer state in `YamlBlockState` across lines, at minimum "previous flow line ended inside a plain scalar", and start that line with `at_node_start = false`. As a fail-closed backstop, reject any line in flow context (`flow_depth > 0` or `line_opens_flow`) whose comment-stripped text contains `uses` followed by optional whitespace and `:`, whatever the scanner thinks about quoting.

---

## P08-02 — High — Legacy `# git-bolt-pins-v2` tree rows are checked against the v3 tree digest and relabelled as `b3:`

**Location:** `src/pins/policy.rs::parse_lockfile` and its consumers in `src/pins/mod.rs`:

```rust
let entry = LockEntry { scope, digest, legacy_h1: is_legacy && scope == PinScope::Commit };
```
```rust
// verify_pins
let obs = if lock_ent.legacy_h1 { hit.legacy_h1_digest.unwrap_or(hit.digest) } else { hit.digest };
// fetch_and_compute, Tree scope
(*td_v3.as_bytes(), Some(td_h1), Some(*td_v3.as_bytes()), AnchorDigestMode::Tree { v3: td_v3, legacy_h1: td_h1 })
// lock_pins
let has_legacy_remaining = desired.values().any(|v| v.legacy_h1);
```

**Assumption:** This relies on `compute_commit_tree_digest_oid` (legacy) and `compute_commit_tree_v3_oid` producing different values. Both live outside this partition. `fetch_and_compute` computes both and `AnchorDigestMode::Tree` carries both, which strongly suggests they differ. If they are byte-identical, then `td_h1` is dead code and this finding reduces to that.

**Failure mode:** `fetch_and_compute` stores the legacy tree digest in `legacy_h1_digest` for Tree scope, but nothing ever reads it, because `legacy_h1` is forced to false for tree rows.

1. **False exit 2 on verify.** A v2 row `owner/repo\t<oid>\ttree:blake3:<hex>` is compared against `hit.digest`, which is the v3 tree digest. Every legacy tree pin reports "locked … fetched …" as a stated-digest disagreement and triggers evidence capture. The message prints the locked value as `tree:b3:<crockford>`, a string that is not in the file.
2. **Same mismatch on scope upgrade.** The Tree→Commit paths compare against `tip_tree_digest`, which is v3 only. This affects `verify_pins` (signed tag plus Commit scope) and `lock_pins` (`prev.scope == Tree && entry.scope == Commit`).
3. **No migration path.** `git bolt lock` on a v2 file hits `observed_prev != prev.digest` and fails with "refusing to overwrite" (exit 2).
4. **Profile laundering.** Standalone legacy tree rows have `legacy_h1 == false`, so they pass the "cannot mix legacy" guard. They are rewritten under `# git-bolt-pins-v3` as `tree:b3:<crockford(legacy digest)>` without being fetched or verified. The file then fails verification permanently.

**Fix:**
- Record the file profile on every row: `legacy: is_legacy`, with no scope condition.
- For legacy tree rows, compare against the legacy tree digest. Add `legacy_tip_tree_digest: Option<B3Digest>` to `FetchedPin`, populated in both scopes, and use it in all three comparison sites.
- Make `display_digest` and `has_legacy_remaining` key off the new flag, so legacy tree rows are either re-verified and upgraded or block the v3 write.

---

## P08-03 — Medium — Unclosed quoted scalar on a sequence item or own line is accepted; its continuation lines can arm the block-scalar skip

**Location:** `src/pins/policy.rs`, `YamlBlockState::scan_line`. The multi-line-quote rejection only runs on the value after the first `:`:

```rust
if let Some((key, rhs)) = after_dash.split_once(':') {
    ...
    if is_yaml_block_scalar_header(val.trim()) { self.block_indent = Some(key_indent); return Ok(None); }
    if matches!(val.as_bytes().first(), Some(b'"' | b'\'')) && !scan_yaml_quoted(val.as_bytes(), 0).1 {
        return Err(... "multi-line quoted YAML scalar is not supported" ...)
```

`strip_yaml_comment_outside_quotes` also sees the unclosed quote and silently continues: `if !closed { return line; }`.

**Failure mode:** A line such as `"see` or `- "see` has no colon, so the check never runs. The continuation lines are then scanned as code. As far as I recall, libyaml and its ports (PyYAML, go-yaml, YamlDotNet) do not enforce indentation on quoted-scalar continuation lines; I did not test this.

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      NOTE:
        "see
x: |
        below"
    steps:
      - uses: evil/action@main
```

1. A lenient parser reads `NOTE` as `"see x: | below"` and the workflow is valid.
2. The scanner treats `x: |` at column 0 as a block-scalar header and sets `block_indent = Some(0)`.
3. Every following line with indent > 0 is skipped to end of file, including `steps:` and the `uses:` line.
4. `verify pins` and `lock` see zero pins and pass.

Spec-strict parsers reject this document, so the bypass depends on the consuming parser.

**Fix:** Treat an unclosed quote at node start as a hard error anywhere on a line. Have `strip_yaml_comment_outside_quotes` return `Result` and propagate `Err("multi-line quoted YAML scalar is not supported")` from the `!closed` branch. This is consistent with the existing value-position check.

---

## P08-04 — Medium — First-raw-colon splitting hides a single-line flow collection behind a key that contains `:`

**Location:** `src/pins/policy.rs`, `line_opens_flow` (and the same `after_dash.split_once(':')` in `scan_line`):

```rust
if let Some((_, v)) = stripped.split_once(':') {
    let val = strip_yaml_doc_and_properties(v);
    if val.starts_with('{') || val.starts_with('[') { return true; }
}
```

**Failure mode:** The split takes the first colon byte, not the first YAML separator colon (`is_yaml_colon_sep`) outside quotes.

```yaml
    strategy:
      matrix:
        "k:v": &s [ { uses: evil/action@main } ]
    steps: *s
```

1. The first line splits into key `"k` and value `v": &s [ … ]`.
2. The value does not start with `[` or `{`, so `line_opens_flow` returns false and `scan_flow_line` never runs.
3. `steps: *s` is not flagged, because only alias keys and `uses: *x` are rejected.
4. The `uses` is never seen. A plain key such as `k:v:` behaves the same.

This is reachable if GitHub's anchor/alias support (which I believe was added in 2025) lets `steps: *s` reference a sequence defined under a free-form key such as `strategy.matrix`. I did not confirm that.

Related gaps from the same root cause:
- `strip_yaml_dash` strips only one dash, so `- - { uses: … }` and `- - uses: …` are never examined.
- A real block scalar under a colon-bearing key (`"a:b": |`) is not recognised. That only over-scans and can produce false errors; it is not a bypass.

**Fix:** Find the key/value separator with a quote-aware scan (first `is_yaml_colon_sep` outside node-start quotes) in both places, and strip all leading `- ` indicators. As a backstop, if a comment-stripped block-context line contains `{` or `[` outside quotes together with the token `uses`, fail closed.

---

## P08-05 — Low — Early `?` returns bypass `ErrorCollector`, skipping all verification and masking exit 2/4

**Location:** `src/pins/mod.rs`, `verify_pins` (twice) and `lock_pins`:

```rust
let url = resolve_remote_url(&pin.repo, opts).map_err(BoltError::policy)?;
...
let url = resolve_remote_url(repo, opts).map_err(BoltError::policy)?;   // standalone lock rows
```

**Failure mode:** `parse_lockfile` accepts URL repository columns (`validate_remote_spec(repo_col, true)`), but `resolve_remote_url` refuses them unless `--allow-custom-remotes` or `--map` is given.

1. One standalone row such as `https://host/x.git\t<oid>\ttree:b3:…` makes the whole run return exit 1.
2. This happens before any fetch, so no other pin is verified.
3. A real stated-digest disagreement (exit 2) or witness upgrade (exit 4) on another pin is never computed, and its evidence is never captured.

**Fix:** Route these failures through `errors.push_pre(repo, oid.to_hex(), loc, msg)` and `continue`, so remaining tasks still run and `finish()` picks the correct exit class.

---

## P08-06 — Low — Flow and comment scanners treat `:` and `?` at token start, and `,` `[` `{` `?` anywhere, as node starts

**Location:** `src/pins/policy.rs`:

```rust
// scan_flow_line
if b == b':' { expect_key = false; at_node_start = true; i += 1; continue; }
if matches!(b, b',' | b'?') { expect_key = true; at_node_start = true; ... }
// strip_yaml_comment_outside_quotes
if matches!(b, b'{' | b'[' | b',' | b'?') || is_yaml_colon_sep(bytes, i) || ...
```

**Failure mode:** Under YAML 1.2 rules a plain scalar in flow context may begin with `:` or `?` when followed by a non-space character (for example, I believe eemeli/yaml reads `:"foo` as a plain scalar).

1. Take `- { name: :"foo, uses: evil/action@main, with: { k: b"ar } }`.
2. The scanner consumes the second `:`, then treats `"foo, uses: … k: b"` as a quoted token.
3. The `uses` key is hidden, as in P08-01.

libyaml-family parsers reject this input, so the impact depends on the consuming parser. In block context the same heuristic keeps text that YAML treats as a comment (`name: a, "b # c"`), so the scanner and YAML disagree on where the line ends.

**Fix:** In `scan_flow_line`, only treat `:` as an indicator when `is_yaml_colon_sep` holds or the previous token was quoted (JSON-style key); otherwise fold it into the plain token. Apply the same rule to `?`. In `strip_yaml_comment_outside_quotes`, only honour `, [ { ?` as node starts when actually inside a flow collection. The backstop from P08-01 also covers this.