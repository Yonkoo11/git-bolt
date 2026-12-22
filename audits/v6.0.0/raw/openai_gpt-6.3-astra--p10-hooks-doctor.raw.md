# p10-hooks-doctor — v6.0.0 review

**Verdict: FIX_FIRST — diagnostic correctness and migration-reporting conformance.**

I can review the supplied source for ordinary functional correctness, diagnostic consistency, and migration-reporting behavior. I can’t conduct targeted vulnerability discovery or provide security-bypass triggers against this release candidate. Consequently, this is a limited correctness review, not a security sign-off.

The findings below are based on static inspection of the supplied source. I have not compiled the candidate, executed its test suite, or independently verified the supplied commit and BLAKE3 IDs.

## Findings summary

| ID | Severity | Component | Finding |
|---|---|---|---|
| P10-D01 | Medium | `doctor --json` | Header presence is incorrectly described as verified integrity |
| P10-D02 | Medium | Migration diagnostics | Disabling Notebook recording suppresses pre-`b31` migration discovery |
| P10-D03 | Medium | `doctor --json` | Several emitted diagnostic codes have no corresponding metadata |
| P10-D04 | Medium | `doctor --json` | Configuration and filesystem inspection errors receive factually incorrect summaries |
| P10-D05 | Low | Notebook diagnostics | WAL statistics errors are silently replaced with fabricated statistics |

---

## P10-D01 — Header presence is incorrectly described as verified integrity

**Severity:** Medium

**Location:** `src/hooks/doctor.rs` — `doctor_code_meta`, `inspect_head_state`, `diagnose`

### Offending code

```rust
"head.carrying" => ("HEAD commit carries verified BLAKE3 commitment headers", None),
```

The corresponding inspection operation is:

```rust
Ok((ObjKind::Commit, raw)) => match crate::chain::parse_commit_links_oid(raw, repo.object_format) {
    Ok((p, records)) => HeadState::Commit {
        oid: commit_oid,
        carrying: is_carrying_commit(&p, &records)
    },
```

The same file explicitly documents different semantics for machine-readable status:

```rust
/// A carrying HEAD describes header presence only, never an integrity verdict.
```

### Concrete failure mode

1. Run `git bolt doctor --json` in a repository whose HEAD is classified as carrying.
2. `inspect_head_state` parses the commit and determines whether it carries commitment headers.
3. `diagnose` emits `head.carrying`.
4. `doctor_code_meta` describes those headers as **verified**.

The diagnostic claims that a stronger operation occurred than the one performed by this inspection path.

The human-readable output does not make that claim:

```rust
format!("head: {} carries BLAKE3 headers", &oid.to_hex()[..7])
```

Consequently, the human and machine-readable reports disagree about the meaning of the same check.

### Minimal defensive fix

Change the metadata to describe header presence exclusively:

```rust
"head.carrying" => (
    "HEAD commit carries BLAKE3 commitment headers; integrity not checked",
    None,
),
```

Keep `doctor` as an onboarding diagnostic rather than introducing an implicit full-history verification operation.

---

## P10-D02 — Disabling Notebook recording suppresses pre-`b31` migration discovery

**Severity:** Medium

**Location:** `src/hooks/doctor.rs` — `diagnose`, Notebook diagnostic dispatch

### Offending code

The disabled branch deliberately retains some maintenance discovery:

```rust
Ok(Some(reason)) => {
    push("notebook.disabled", CheckLevel::Info,
         format!("notebook: disabled via {reason}"));

    // Still perform read-only maintenance discovery on an already-existing Notebook dir
    // without creating files or testing writability.
```

However, the pre-`b31` discovery logic is nested exclusively inside the other branch:

```rust
Ok(None) => match Notebook::default_path() {
```

Specifically:

```rust
if std::env::var_os("GIT_BOLT_NOTEBOOK").is_none_or(|v| v.is_empty())
    && let Ok(old_nb) = crate::notebook::Notebook::legacy_default_path()
    && old_nb.is_dir()
    && std::fs::read_dir(&old_nb).is_ok_and(|it| {
        it.flatten().any(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            s.ends_with(".nb") || s.ends_with(".tsv")
        })
    })
{
    push(
        "notebook.pre_b31",
        CheckLevel::Warn,
```

### Concrete failure mode

1. A user has an existing pre-`b31` Notebook containing legacy shards.
2. The user upgrades to `6.0.0`.
3. Notebook recording is disabled through `bolt.notebook=false` or `GIT_BOLT_NO_NOTEBOOK=1`.
4. The user runs `git bolt doctor`.
5. The disabled branch performs current-directory maintenance discovery but never examines the legacy default Notebook directory.
6. No `notebook.pre_b31` migration notice appears.

Recording preference and the existence of historical data are independent facts. The Migration Bridge notice becomes unavailable to this class of users despite their having historical data.

This is a reporting omission, not demonstrated data loss.

### Minimal defensive fix

Move legacy Notebook discovery outside the recording-enabled dispatch:

```rust
match notebook_disabled_reason(&real_git) {
    // Existing recording and current Notebook diagnostics.
}

// Independent read-only migration discovery.
if std::env::var_os("GIT_BOLT_NOTEBOOK").is_none_or(|v| v.is_empty()) {
    // Existing legacy_default_path() discovery and warning.
}
```

Preserve the existing explicit Notebook-path override behavior unless the migration specification requires otherwise.

**Regression coverage:** The presence of a legacy default Notebook should produce the migration notice with recording enabled, explicitly disabled, and environment-disabled.

---

## P10-D03 — Emitted diagnostic codes lack corresponding JSON metadata

**Severity:** Medium

**Location:** `src/hooks/doctor.rs` — `doctor_code_meta`, `diagnose`, `doctor_report_json`

### Offending code

The metadata table defines:

```rust
"git.version" if level == CheckLevel::Pass =>
    ("Git supports native 2.54+ config hooks", None),

"git.version" => (
    "Git lacks 2.54+ native config hooks",
    Some("Upgrade to Git 2.54+ or use `git bolt scan` and `git bolt fetch`")
),
```

But the actual producer emits:

```rust
push("git.native_hooks", CheckLevel::Pass, ...);
```

and:

```rust
push(
    "git.native_hooks",
    CheckLevel::Fail,
```

Likewise, the metadata table defines:

```rust
"hook.mode" if level == CheckLevel::Pass =>
    ("git-bolt hooks are configured and active", None),
```

while `diagnose` emits distinct onboarding codes.

Any unmatched code receives:

```rust
_ => ("Diagnostic check", None),
```

### Concrete failure mode

The following emitted diagnostic codes have no exact corresponding arm in the supplied metadata table:

| Emitted code | Information lost from JSON summary or remediation |
|---|---|
| `git.native_hooks` | Native-hook compatibility and upgrade guidance |
| `hooks.off` | Zero-hook onboarding state |
| `hooks.verify` | Read-only verification mode |
| `hooks.stamp` | Commit-stamping mode |
| `hooks.review` | Configuration review requirement |
| `repository.partial` | Partial-clone incompatibility explanation |
| `repository.unavailable` | Repository diagnostics were skipped |
| `notebook.pre_b31` | Legacy Notebook migration guidance |

For example, an existing legacy Notebook produces a useful human-readable migration instruction, while the corresponding JSON check becomes effectively:

```json
{
  "code": "notebook.pre_b31",
  "level": "WARN",
  "summary": "Diagnostic check",
  "remediation": null
}
```

The code and severity survive, but the explanation and remediation do not. This is particularly relevant to the `6.0.0` Migration Bridge release.

### Minimal defensive fix

Make the metadata table recognize the actual emitted identifiers, preserving existing external codes.

For example:

```rust
"git.native_hooks" if level == CheckLevel::Pass => (
    "Git supports native 2.54+ config hooks",
    None,
),
"git.native_hooks" => (
    "Git lacks 2.54+ native config hooks",
    Some("Upgrade to Git 2.54+ or use `git bolt scan` and `git bolt fetch`"),
),
"notebook.pre_b31" => (
    "A pre-b31 Notebook was found",
    Some("Run `git bolt migrate <repo>...` before upgrading to 7.0.0"),
),
"repository.partial" => (
    "Partial clone is incompatible with git-bolt",
    None,
),
```

Add corresponding entries for the onboarding states and remaining emitted codes.

Preferably, replace free-form diagnostic code strings with an internal enum whose metadata implementation uses an exhaustive `match`. That would make future additions compile-time checked rather than silently falling through to generic metadata.

---

## P10-D04 — Inspection errors receive factually incorrect machine-readable summaries

**Severity:** Medium

**Location:** `src/hooks/doctor.rs` — `doctor_code_meta`, `diagnose`

### Offending code

The ignore-path metadata is unconditional:

```rust
"policy.ignore_paths" =>
    ("Global/system bolt.ignorePaths exclusions are active", None),
```

But the same code is emitted for a failed configuration read:

```rust
Err(e) => push(
    "policy.ignore_paths",
    CheckLevel::Warn,
    format!("policy: {e}")
),
```

The orphan-file diagnostic has the same problem:

```rust
"notebook.orphans" => (
    "Orphaned .bolt.tmp.* temporary file(s) found in Notebook",
    Some("Run `git bolt doctor --repair` or `git bolt notebook compact`")
),
```

Its producer also emits that identifier when scanning fails:

```rust
Err(e) => push(
    "notebook.orphans",
    CheckLevel::Warn,
    format!("notebook: {e}")
),
```

### Concrete failure mode

**Configuration inspection:**

1. Reading the relevant Git configuration returns an error.
2. Human-readable diagnostics report the failure.
3. JSON diagnostics instead state that exclusions are active.

**Notebook maintenance inspection:**

1. The orphan-file scan returns an error, for example because directory enumeration is unavailable.
2. Human-readable diagnostics report the scan error.
3. JSON diagnostics state that orphaned temporary files were found and recommend maintenance.

In both cases, an unknown inspection result becomes an affirmative statement about local state.

The orphan-file case cannot be fixed by matching on severity alone: both successful discovery and inspection failure use `CheckLevel::Warn`.

### Minimal defensive fix

Use distinct identifiers for discovery and inspection failure.

```rust
Err(e) => push(
    "policy.ignore_paths_unavailable",
    CheckLevel::Warn,
    format!("policy: {e}"),
),
```

```rust
Err(e) => push(
    "notebook.orphans_unavailable",
    CheckLevel::Warn,
    format!("notebook: {e}"),
),
```

Add path-free metadata:

```rust
"policy.ignore_paths_unavailable" => (
    "Could not read global/system bolt.ignorePaths configuration",
    Some("Check Git configuration readability"),
),
"notebook.orphans_unavailable" => (
    "Could not inspect Notebook temporary files",
    Some("Check Notebook directory readability"),
),
```

Retain the existing identifiers for successful discovery.

---

## P10-D05 — WAL statistics failures are replaced with fabricated statistics

**Severity:** Low

**Location:** `src/hooks/doctor.rs` — `diagnose`, Notebook statistics reporting

### Offending code

```rust
let (wal_entries, wal_limit) =
    crate::notebook::wal_stats_at(&nb_path).unwrap_or((0, 4096));

push(
    "notebook.stats",
    CheckLevel::Pass,
    format!(
        "notebook: {total_entries} entries (WAL: {wal_entries}/{wal_limit})"
    )
);
```

### Concrete failure mode

1. `Notebook::count_entries_at` succeeds.
2. The subsequent WAL statistics operation returns an error, such as a transient filesystem inspection error.
3. `unwrap_or((0, 4096))` discards the error.
4. The report prints `WAL: 0/4096` with a `PASS` classification.

The implementation has not established that the WAL contains zero entries or that the applicable limit is 4096. The report substitutes an apparently measured value for an unavailable measurement.

This finding concerns diagnostic accuracy only. It does not establish that the underlying Notebook implementation accepts damaged WAL contents.

### Minimal defensive fix

Report the successful entry count independently from unavailable WAL statistics:

```rust
match crate::notebook::wal_stats_at(&nb_path) {
    Ok((wal_entries, wal_limit)) => {
        push(
            "notebook.stats",
            CheckLevel::Pass,
            format!(
                "notebook: {total_entries} entries \
                 (WAL: {wal_entries}/{wal_limit})"
            ),
        );
    }
    Err(e) => {
        push(
            "notebook.stats",
            CheckLevel::Pass,
            format!("notebook: {total_entries} entries"),
        );
        push(
            "notebook.wal_stats_unavailable",
            CheckLevel::Warn,
            format!("notebook: WAL statistics unavailable: {e}"),
        );
    }
}
```

Add matching path-free metadata for the new diagnostic code.

---

## Recommended regression tests

| Test | Expected result |
|---|---|
| `doctor_json_carrying_describes_presence_only` | Carrying-header metadata does not assert completed integrity verification. |
| `doctor_legacy_notice_recording_enabled` | Existing legacy Notebook produces a migration notice. |
| `doctor_legacy_notice_recording_disabled` | Migration notice remains available when recording is disabled. |
| `doctor_legacy_notice_environment_disabled` | Migration notice remains available when recording is environment-disabled. |
| `doctor_all_emitted_codes_have_metadata` | Every emitted diagnostic identifier has explicit metadata. |
| `doctor_json_pre_b31_has_remediation` | Migration warning contains a path-free migration instruction. |
| `doctor_json_inspection_error_not_discovery` | An unsuccessful inspection is distinguished from affirmative discovery. |
| `doctor_wal_statistics_unavailable` | A failed statistics operation does not report invented measurements. |
| `doctor_json_path_free` | New metadata preserves the existing path-free JSON contract. |

## Review coverage and limitations

| Supplied file | Review disposition |
|---|---|
| `src/hooks/mod.rs` | Considered for configuration and diagnostic context. |
| `src/hooks/events.rs` | Considered for hook behavior and terminology context; no security assessment issued. |
| `src/hooks/doctor.rs` | Static diagnostic correctness and migration-reporting review; five findings above. |

The supplied partition does not contain `SPEC.md`, `LEGACY.md`, the Lean model, the KATs, `src/hooks/inspect.rs`, the Notebook implementation, or the CLI exit-code dispatch in `src/main.rs`. Independent conformance conclusions about those components cannot be established from these excerpts.

## Overall verdict

**FIX_FIRST — diagnostic correctness and migration-reporting conformance.**

The most relevant release-specific issues are **P10-D02** and **P10-D03**: users can miss the pre-`b31` migration notice, and machine-readable consumers do not receive its intended remediation even when the notice is emitted.

The five findings are localized to diagnostic logic and reporting. Their correction should not require changing canonical digest construction, published IDs, Notebook serialization, or legacy artifact interpretation.

This verdict does not certify the partition's security properties, cryptographic correctness, crash safety, or release readiness.