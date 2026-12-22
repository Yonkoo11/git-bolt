# git-bolt v6.0.0 — p06-pins correctness review

**Partition verdict: `FIX_FIRST` — functional correctness and interoperability.**

I can review the supplied implementation for ordinary functional correctness, format compatibility, diagnostic accuracy, and specification conformance. I can’t conduct targeted vulnerability discovery or develop security-control bypasses against a specific release candidate.

The following findings are based on static inspection of both supplied files. They do not constitute security clearance of the candidate commit.

| ID | Severity | Location | Finding |
|---|---|---|---|
| P06-001 | Medium | `src/pins/mod.rs` | Successful legacy verification reports the canonical digest rather than the verified legacy digest |
| P06-002 | Medium | `src/pins/policy.rs` | Valid quoted workflow text can be misclassified as an unsupported flow collection |
| P06-003 | Low | `src/pins/policy.rs` | Ordinary workflow input declarations named `uses` are misclassified as action references |
| P06-004 | Low | `src/pins/policy.rs` | URL scheme validation and normalization have inconsistent case handling |

## P06-001 — Successful legacy verification reports the wrong digest profile

**Severity:** Medium  
**Location:** `src/pins/mod.rs` — `verify_pins`, task evaluation and successful verification reporting

### Offending code

The implementation correctly selects the digest corresponding to the lockfile profile for comparison:

```rust
(hit.digest_for(lock_ent.profile), hit)
```

However, the value retained for reporting is:

```rust
last_observed = Some((lock_ent.scope, lock_fetch.digest));
```

`FetchedPin::digest` is explicitly defined as the canonical digest:

```rust
/// Current canonical `b31` digest (`Tree` or `Commit` scope).
digest: B3Digest,
```

The reporting path then unconditionally formats that value as canonical Crockford Base32:

```rust
let b3_str = to_crockford_32(&obs);
verified_lines.push(format!(
    "  OK {}@{} <- {} [{}:b3:{}...]",
    task.repo,
    &oid_hex[..12],
    verified_via.join(" + "),
    obs_scope.as_str(),
    &b3_str[..12]
));
```

### Concrete failure mode

1. An existing user has a valid frozen `# git-bolt-pins-v3` lockfile.
2. The user runs pin verification without a signed-tag requirement.
3. Verification computes the frozen digest and successfully compares it with the recorded digest.
4. The successful verification report displays the independently computed canonical `b31` digest prefix instead.

The same reporting inconsistency occurs for valid H1 lockfiles, where the diagnostic additionally changes the apparent digest encoding from hexadecimal to Crockford Base32.

The comparison itself uses the appropriate profile in this path. The defect is that the success report does not identify the value actually compared.

### Minimal defensive fix

Retain the observed profile and digest together.

For example, replace the lockfile observation assignment with:

```rust
last_observed = Some(LockEntry {
    scope: lock_ent.scope,
    digest: observed_dig,
    profile: lock_ent.profile,
});
```

Change the surrounding observation type accordingly and use the existing profile-aware formatter:

```rust
let observed = entry.display_digest();
```

For signed-tag verification, report the tag result separately from the lockfile observation rather than overwriting the latter.

A successful legacy verification should identify the legacy profile explicitly, for example:

```text
OK owner/repo@0123456789ab <- pins.lock [tree, v3, b3:...]
```

This is particularly important for a migration-bridge release where users are expected to compare old and new identifiers.

---

## P06-002 — Quoted workflow text misclassified as a flow collection

**Severity:** Medium  
**Location:** `src/pins/policy.rs` — `detect_unsupported_uses_syntax`, `contains_flow_uses_key`

### Offending code

```rust
if (stripped.contains('{') || stripped.contains('['))
    && contains_flow_uses_key(stripped)
{
    return Err(
        "flow-collection `{ uses: ... }` is not supported; \
         use standard block `uses: owner/repo@<sha>`"
    );
}
```

The helper searches the supplied bytes without distinguishing YAML scalar content from mapping syntax:

```rust
if &bytes[i..i + 4] == b"uses" {
    let prev_ok = i == 0
        || !bytes[i - 1].is_ascii_alphanumeric()
            && bytes[i - 1] != b'_';
```

### Concrete failure mode

Consider a normal workflow containing a descriptive step name:

```yaml
name: Documentation
on: push

jobs:
  documentation:
    runs-on: ubuntu-latest
    steps:
      - name: "Document uses: [example]"
        run: echo documentation
```

The step name is a quoted YAML scalar. There is no external action reference in this workflow.

Nevertheless:

1. `strip_yaml_comment_outside_quotes` processes the quoted scalar successfully.
2. `line_opens_flow` determines that the line does not open a flow collection.
3. The subsequent substring check finds `[`.
4. `contains_flow_uses_key` finds `uses:` inside the quoted description.
5. The workflow parser returns an unsupported-flow-collection error.

Both `verify_pins` and `lock_pins` propagate this ordinary parsing failure.

### Minimal defensive fix

Make the fallback detection operate on YAML structural tokens rather than all scalar text.

The scanner already has a quote-aware scalar reader:

```rust
fn scan_yaml_quoted(
    bytes: &[u8],
    start: usize,
) -> (usize, bool, bool)
```

Reuse the same lexical rules consistently when distinguishing scalar content from mapping syntax. Retain rejection of genuine unsupported mapping constructs and malformed scalars.

Add regression coverage for quoted step names, quoted descriptions, and quoted shell commands containing documentation examples.

---

## P06-003 — Workflow input declarations named `uses` are treated as dependencies

**Severity:** Low  
**Location:** `src/pins/policy.rs` — `YamlBlockState::scan_line`, `parse_uses_after_dash`

### Offending code

The workflow scanner records scalar and flow state but not the enclosing workflow mapping:

```rust
#[derive(Default)]
struct YamlBlockState {
    block_indent: Option<usize>,
    flow_depth: usize,
    flow_in_plain: bool,
}
```

Recognition of an action reference is based on the current line:

```rust
let Some(rhs) = (!in_flow)
    .then(|| {
        after_dash
            .strip_prefix("uses")
            .and_then(|s| s.trim_start().strip_prefix(':'))
    })
    .flatten()
else {
    // ...
};
```

An empty right-hand side is then rejected:

```rust
if val.is_empty() || val.starts_with('|')
    || val.starts_with('>')
    || val.starts_with('&')
    || val.starts_with('*')
    || val.contains("${{")
{
    return Err(...);
}
```

### Concrete failure mode

A workflow author defines a manually dispatched workflow with an input named `uses`:

```yaml
name: Generate report

on:
  workflow_dispatch:
    inputs:
      uses:
        description: "Expected number of uses"
        required: false
        type: string

jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - run: echo report
```

The `uses` mapping here declares a workflow input. It is not an action reference.

The supplied scanner nevertheless:

1. Encounters the `uses:` input declaration.
2. Interprets it as a dependency reference.
3. Obtains an empty right-hand side.
4. Rejects the workflow as unsupported `uses:` syntax.

Consequently, an otherwise unrelated workflow input can prevent pin maintenance.

### Minimal defensive fix

Represent enough enclosing YAML mapping structure to distinguish dependency references from ordinary user-defined mapping keys.

In particular, dependency extraction should be based on workflow-schema context rather than solely on the spelling of a mapping key.

Add a regression test confirming that the above workflow produces zero external pins and no parsing error, while preserving the documented treatment of unsupported dependency-reference syntax.

---

## P06-004 — URL scheme normalization and validation disagree

**Severity:** Low  
**Location:** `src/pins/policy.rs` — `normalize_repo_key`, `validate_remote_spec`, `parse_policy_file`, `parse_lockfile`

### Offending code

Normalization explicitly lowercases URL schemes:

```rust
if let Some((scheme, rest)) = repo.split_once("://") {
    let lower_scheme = scheme.to_ascii_lowercase();
```

Validation, however, recognizes only lowercase scheme spellings:

```rust
if spec.starts_with("https://")
    || spec.starts_with("http://")
    || spec.starts_with("file://")
    || spec.starts_with("ssh://")
{
    if allow_custom_remotes {
        return Ok(());
    }
    // ...
}
```

Both policy and lockfile parsing validate before normalization:

```rust
validate_remote_spec(repo_tok, true)
    .map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
let repo = normalize_repo_key(repo_tok);
```

```rust
validate_remote_spec(repo_col, true)
    .map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
let repo = normalize_repo_key(repo_col);
```

### Concrete failure mode

For an ordinary custom repository URL:

```text
HTTPS://Example.org/Team/Project.git
```

The public normalization function produces:

```text
https://example.org/Team/Project.git
```

However, the public validation function rejects the original spelling even when custom remotes are explicitly allowed.

Thus, the normalization and parsing APIs disagree about the accepted textual domain. URI schemes are conventionally case-insensitive.

### Minimal defensive fix

Choose one documented convention and apply it consistently.

If case-insensitive URL schemes are intended, compare the scheme using `eq_ignore_ascii_case` against the existing allowlist, without changing the custom-remote opt-in requirement.

Continue preserving path and userinfo case.

If lowercase schemes are deliberately mandatory for the serialized formats, document that restriction explicitly in the corresponding API and specification instead.

This finding concerns API consistency; the exact normative requirement cannot be confirmed without `SPEC.md`.

---

## Recommended functional regression tests

| Test | Expected result |
|---|---|
| Valid v2 lockfile verification without signed-tag requirements | Successful report identifies H1 and its hexadecimal digest |
| Valid v3 lockfile verification without signed-tag requirements | Successful report identifies frozen v3 and its recorded digest |
| Valid v4 lockfile verification | Successful report identifies canonical `b31` |
| Quoted descriptive step name containing YAML documentation | No spurious flow-collection error |
| Workflow-dispatch input named `uses` | No external dependency inferred from the input declaration |
| Mixed-case URL scheme with custom remotes enabled | Behavior agrees with the documented normalization convention |

## Review coverage and limitations

| Area | Status |
|---|---|
| `src/pins/policy.rs` | Supplied source inspected for functional correctness |
| `src/pins/mod.rs` | Supplied source inspected for functional correctness |
| Legacy verification reporting | Concrete inconsistency identified |
| Workflow interoperability | Concrete false-positive cases identified |
| URL normalization consistency | API inconsistency identified |
| `SPEC.md`, `LEGACY.md`, Lean and KAT parity | Not independently established; files not supplied |
| Runtime and cross-platform regression testing | Not performed |
| Candidate commit and published BLAKE3 identifiers | Not independently authenticated |
| Security vulnerability discovery and bypass testing | Not assessed |

## Final verdict

**`FIX_FIRST` — four functional correctness and interoperability findings.**

P06-001 deserves particular attention before publishing the Migration Bridge release. Users verifying previously published identifiers should be able to distinguish the digest they actually verified from a newly computed canonical digest. The current success-reporting implementation does not reliably make that distinction.

P06-002 and P06-003 also warrant regression coverage because both `lock` and `verify pins` share the affected workflow parser.

This verdict is limited to the functional findings above and should not be interpreted as a comprehensive security audit or authorization to release.