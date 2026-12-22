# git-bolt 6.0.0 — Partition `a07-hooks-and-doctor`

**Candidate:** `6287c845680ca3a85563d9118d48251deb2eac78`  
**Review basis:** Supplied Rust source, static inspection only.

I can review ordinary functional correctness, diagnostic accuracy, and defensive design principles. I can’t conduct a targeted vulnerability-discovery audit identifying exploitable resource-exhaustion paths, verification bypasses, or isolation weaknesses in this repository.

The following are **non-security diagnostic correctness findings** from the supplied partition. They concern inaccurate or inconsistent reporting rather than the underlying integrity implementation.

## Findings summary

| ID | Severity | Category | Finding |
|---|---|---|---|
| A07-D01 | Medium | Robustness | Doctor JSON describes header presence as verified integrity |
| A07-D02 | Medium | Robustness | Unavailable WAL statistics are reported as known values |
| A07-D03 | Low | Robustness | Several emitted diagnostic codes lack corresponding JSON metadata |
| A07-D04 | Low | Robustness | Diagnostic summaries do not distinguish discovery failures from positive results |

---

## A07-D01 — Header presence described as verified integrity

**Severity:** Medium  
**Category:** Robustness

### Location

`src/hooks/doctor.rs` — `inspect_head_state`

```rust
Ok((p, records)) => HeadState::Commit {
    oid: commit_oid,
    carrying: is_carrying_commit(&p, &records)
},
```

`src/hooks/doctor.rs` — `doctor_code_meta`

```rust
"head.carrying" => (
    "HEAD commit carries verified BLAKE3 commitment headers",
    None
),
```

Compare the documented contract of `status_report_json`:

```rust
/// A carrying HEAD describes header presence only, never an integrity verdict.
```

### Mechanism & Impact

The displayed doctor JSON summary assigns a stronger meaning to `carrying` than the status interface documents.

The supplied diagnostic path parses commit links and determines whether the commit is carrying headers. It does not establish an independent integrity verdict in the shown implementation.

Consequently, the machine-readable description and the documented onboarding semantics disagree.

The human-readable doctor output is already more precise:

```rust
format!("head: {} carries BLAKE3 headers", &oid.to_hex()[..7])
```

### Defensive Design Options & Trade-offs

**Recommended:** Change the JSON summary to:

```rust
"head.carrying" => (
    "HEAD commit carries BLAKE3 commitment headers",
    None
),
```

This preserves the diagnostic code, schema, performance, and existing classification behavior.

An alternative is to introduce a distinct verification diagnostic when explicit verification has actually occurred. That would provide richer information but should remain separate from lightweight onboarding inspection.

---

## A07-D02 — Unavailable WAL statistics are presented as known values

**Severity:** Medium  
**Category:** Robustness

### Location

`src/hooks/doctor.rs` — `diagnose`

```rust
let (wal_entries, wal_limit) =
    crate::notebook::wal_stats_at(&nb_path).unwrap_or((0, 4096));

push(
    "notebook.stats",
    CheckLevel::Pass,
    format!(
        "notebook: {total_entries} entries \
         (WAL: {wal_entries}/{wal_limit})"
    ),
);
```

### Mechanism & Impact

When WAL statistics cannot be obtained, the diagnostic substitutes:

- `0` observed WAL entries;
- `4096` maximum WAL entries.

The resulting output does not distinguish an observed empty WAL from unavailable statistics.

The surrounding `count_entries_at` success establishes that an entry count was obtained, but does not establish that the separate WAL statistics operation succeeded.

There is also a reporting inconsistency with `status_report`, which omits WAL statistics when they cannot be obtained:

```rust
match crate::notebook::wal_stats_at(&nb_path) {
    Ok((wal_n, wal_max)) if wal_n > 0 =>
        format!("{} ({n} entries, WAL {wal_n}/{wal_max})", nb_path.display()),
    _ => format!("{} ({n} entries)", nb_path.display()),
}
```

### Defensive Design Options & Trade-offs

**Option A — Preserve an unknown state (recommended).**

Report the successfully obtained Notebook entry count while describing WAL statistics as unavailable.

```text
PASS notebook: 125000 entries
WARN notebook: WAL statistics unavailable
```

**Option B — Omit unavailable optional statistics.**

This matches the existing concise status behavior, but provides less diagnostic information.

**Option C — Treat statistics failures as fatal.**

This offers stronger completeness guarantees, but risks making routine diagnostics unnecessarily disruptive when optional telemetry is temporarily unavailable.

The preferred approach is to distinguish **unknown**, **empty**, and **observed nonempty** without manufacturing numeric measurements.

---

## A07-D03 — Emitted diagnostic codes lack JSON metadata

**Severity:** Low  
**Category:** Robustness

### Location

`src/hooks/doctor.rs` — `diagnose`, `doctor_code_meta`

The diagnostic producer emits:

```rust
push(
    "git.native_hooks",
    CheckLevel::Pass,
    format!(
        "git: {} ({ver}; native config hooks supported)",
        real_git.display()
    )
);
```

The metadata function instead recognizes:

```rust
"git.version" if level == CheckLevel::Pass =>
    ("Git supports native 2.54+ config hooks", None),
```

Unrecognized codes receive:

```rust
_ => ("Diagnostic check", None),
```

### Mechanism & Impact

Several codes emitted by `diagnose` do not have corresponding metadata entries in the supplied `doctor_code_meta` implementation.

| Emitted code | Metadata behavior |
|---|---|
| `git.native_hooks` | Generic fallback |
| `hooks.off` | Generic fallback |
| `hooks.verify` | Generic fallback |
| `hooks.stamp` | Generic fallback |
| `hooks.review` | Generic fallback |
| `notebook.pre_b31` | Generic fallback |
| `repository.partial` | Generic fallback |
| `repository.unavailable` | Generic fallback |

The JSON output retains the original code and level, but loses the intended explanatory summary and applicable remediation.

This particularly affects consumers that render structured diagnostics without access to the human-readable output.

### Defensive Design Options & Trade-offs

**Option A — Complete the mapping.**

Add explicit metadata arms for every emitted code. This is the smallest compatibility-preserving correction.

**Option B — Introduce a typed diagnostic code.**

Represent diagnostic codes through an exhaustive Rust enum with methods such as:

```rust
enum DoctorCode {
    GitNativeHooks,
    HooksOff,
    HooksVerify,
    HooksStamp,
    HooksReview,
    // ...
}
```

Provide separate methods for stable external identifiers and static descriptions.

This introduces modest refactoring but allows the Rust compiler to enforce metadata coverage.

**Option C — Add a metadata coverage test.**

Maintain a test asserting that every supported diagnostic code has a non-generic summary.

This is inexpensive, although a manually maintained code list can itself drift.

**Recommendation:** Preserve existing externally emitted identifiers and make their metadata exhaustive.

---

## A07-D04 — Diagnostic summaries conflate successful discovery and discovery failure

**Severity:** Low  
**Category:** Robustness

### Location

`src/hooks/doctor.rs` — `diagnose`, `doctor_code_meta`

For Notebook orphan discovery:

```rust
Err(e) => push(
    "notebook.orphans",
    CheckLevel::Warn,
    format!("notebook: {e}")
),
```

The corresponding static metadata is:

```rust
"notebook.orphans" => (
    "Orphaned .bolt.tmp.* temporary file(s) found in Notebook",
    Some("Run `git bolt doctor --repair` or `git bolt notebook compact`")
),
```

Similarly, ignore-path discovery reports errors using:

```rust
Err(e) => push(
    "policy.ignore_paths",
    CheckLevel::Warn,
    format!("policy: {e}")
),
```

But its metadata states:

```rust
"policy.ignore_paths" => (
    "Global/system bolt.ignorePaths exclusions are active",
    None
),
```

### Mechanism & Impact

The same diagnostic identifiers represent semantically different outcomes:

| Diagnostic | Successful discovery | Unsuccessful discovery |
|---|---|---|
| `notebook.orphans` | Orphaned files found | Discovery could not complete |
| `policy.ignore_paths` | Exclusions are configured | Configuration could not be read |

The machine-readable summaries describe the positive discovery even when the corresponding operation did not complete.

For the orphan diagnostic, both outcomes can have `CheckLevel::Warn`, so the level alone cannot disambiguate them.

### Defensive Design Options & Trade-offs

**Option A — Separate diagnostic identifiers (recommended).**

For example:

```text
notebook.orphans
notebook.orphans_unavailable

policy.ignore_paths
policy.ignore_paths_unavailable
```

This makes structured output unambiguous and allows different remediation guidance.

**Option B — Use neutral summaries.**

For example:

```text
Notebook temporary-file maintenance requires attention
```

This avoids schema changes but sacrifices diagnostic specificity.

**Option C — Add an explicit outcome field.**

A structured result could distinguish:

```text
present
absent
unavailable
```

This scales well across future diagnostics but requires consideration of JSON schema compatibility.

---

## Recommended diagnostic regression tests

These functional contract tests would help maintain consistency without imposing meaningful overhead on large repositories.

| Test | Expected behavior |
|---|---|
| Carrying HEAD classification | Summary describes header presence without claiming verification |
| Empty WAL | Reports observed zero entries |
| Unavailable WAL statistics | Does not substitute fabricated numeric measurements |
| Native-hook support diagnostic | Receives a specific JSON summary |
| Every onboarding mode | Receives a specific JSON summary |
| Orphan discovery failure | Distinguished from confirmed orphan presence |
| Ignore-path discovery failure | Distinguished from configured exclusions |
| Diagnostic metadata coverage | No supported code unexpectedly receives the generic fallback |
| JSON privacy contract | Static summaries contain no arbitrary local paths or configuration values |

## General defensive engineering recommendations

For the broader release-hardening effort, the following design principles are appropriate independently of any specific vulnerability assessment:

- Prefer incremental processing and explicit resource accounting over arbitrary repository-wide limits.
- Distinguish operational failures, unavailable information, malformed data, and established integrity disagreements.
- Keep header presence, asserted commitments, measured digests, and verified commitments semantically distinct.
- Preserve read-only diagnostic behavior separately from explicitly requested maintenance operations.
- Use representative large-repository benchmarks to establish performance budgets before selecting resource limits.
- Treat human-readable and machine-readable output as alternative renderings of the same typed diagnostic result.

## Partition disposition

**Diagnostic correctness:** Four concrete reporting inconsistencies identified.

**Resource-safety and security assessment:** Not assessed. This review does not establish the absence of resource-exhaustion, isolation, or verification defects.

Accordingly, a `PASS` disposition would not be justified.