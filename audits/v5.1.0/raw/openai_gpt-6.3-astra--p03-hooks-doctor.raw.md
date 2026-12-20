## Audit result — `p03-hooks-doctor`

**Release candidate:** `v5.1.0`  
**Commit:** `43b1e40e6a903a9ea569c7d1c52423bbb50040ab`  
**Review method:** Static inspection of the three supplied source files.

I can review ordinary correctness, diagnostic consistency, and maintenance behavior. I can’t conduct vulnerability discovery against the release candidate or develop concrete verification-bypass triggers.

The following findings concern diagnostic correctness and consistency. They do not establish a security or data-integrity vulnerability.

### Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P03-01 | Medium | `src/hooks/doctor.rs` | Doctor and machine-readable status do not report effective hook exclusion |
| P03-02 | Low | `src/hooks/doctor.rs` | Disabling Notebook recording suppresses orphan diagnostics, although repair remains available |
| P03-03 | Low | `src/hooks/doctor.rs` | Repository-opening errors are indistinguishable from running outside a repository |

---

## P03-01 — Effective hook exclusion is absent from doctor and JSON status

**Severity:** Medium

**Location:** `src/hooks/doctor.rs` — `diagnose`, `status_report_json`, `status_report`

### Offending code

`diagnose`:

```rust
OnboardingState::Stamp { .. } => push(
    "hooks.stamp",
    CheckLevel::Pass,
    "hooks: per-commit stamping mode (all 4 hooks active)".to_owned()
),
```

`status_report_json`:

```rust
let mode = inv.onboarding.json_mode();
```

In contrast, the human-readable `status_report` explicitly determines whether the current repository is excluded:

```rust
let ignored_suffix = match super::matched_ignore_path_for_repo(repo) {
    Ok(Some(prefix)) => format!(
        " [hooks ignored via bolt.ignorePaths: {}]",
        sanitize_for_tty(&prefix)
    ),
    _ => String::new(),
};
```

### Concrete failure mode

1. A user enables stamping globally.
2. The user intentionally configures an exclusion for a directory containing disposable test repositories.
3. Inside one of those repositories, the user runs the diagnostic commands.
4. Human-readable status identifies the exclusion.
5. Doctor reports that all four hooks are active and separately lists the configured exclusion prefixes without identifying whether one matches.
6. JSON status reports the configured stamping mode without representing the effective exclusion.

The commands therefore expose different information about the same repository. In particular, the doctor's wording **“all 4 hooks active”** describes effective operation rather than merely installed configuration.

This matters for automated onboarding checks and troubleshooting parallel test environments.

### Minimal defensive fix

Represent installed configuration and effective activation separately.

Retain the existing `hook_mode` field for compatibility, and add a repository-specific field such as:

```json
{
  "hook_mode": "stamp",
  "repository": {
    "hooks_ignored": true
  }
}
```

In `diagnose`, emit a repository-specific diagnostic when an intentional exclusion applies:

```rust
match super::matched_ignore_path_for_repo(repo) {
    Ok(Some(_)) => push(
        "repository.hooks_ignored",
        CheckLevel::Info,
        "repo: hooks excluded by bolt.ignorePaths".to_owned(),
    ),
    Ok(None) => {}
    Err(e) => push(
        "repository.hooks_ignore_status",
        CheckLevel::Warn,
        format!(
            "repo: could not determine hook exclusion: {}",
            sanitize_for_tty(&e)
        ),
    ),
}
```

Change inventory-only descriptions from “active” to “configured.”

Use the same effective-state helper for human status, JSON status, and doctor. Preserve the existing JSON privacy contract by emitting a Boolean rather than a configured path.

---

## P03-02 — Disabled recording suppresses orphan diagnostics while repair remains available

**Severity:** Low

**Location:** `src/hooks/doctor.rs` — `diagnose`, `notebook_disabled_reason`, `doctor_repair`

### Offending code

The entire Notebook diagnostic block is conditional on recording not being explicitly disabled:

```rust
match notebook_disabled_reason(&real_git) {
    Err(e) => push(
        "policy.notebook",
        CheckLevel::Fail,
        format!("policy: {e}")
    ),
    Ok(Some(reason)) => push(
        "notebook.disabled",
        CheckLevel::Info,
        format!("notebook: disabled via {reason}")
    ),
    Ok(None) => match Notebook::default_path() {
        // ...
        // scan_orphan_tmp_files(...)
        // count_legacy_tsv_shards(...)
    },
}
```

However, `doctor_repair` independently and unconditionally resolves the Notebook path and invokes:

```rust
match Notebook::repair_and_sweep_at(&path, mode) {
```

### Concrete failure mode

1. A Notebook exists from an earlier period of normal use.
2. An interrupted operation leaves an orphaned temporary file.
3. The user subsequently disables automatic Notebook recording.
4. `git bolt doctor` reports the disabled state but does not inspect the existing Notebook for orphaned files.
5. `git bolt doctor --repair` can nevertheless discover and remove those files.

The read-only diagnostic and maintenance commands have different discovery scopes. This is particularly relevant to the new disk-space recovery feature because disabling future recording does not remove existing temporary files.

Legacy TSV compaction recommendations are suppressed by the same branch.

### Minimal defensive fix

Separate **recording-policy diagnostics** from **existing-storage maintenance diagnostics**.

For an existing Notebook:

- Report whether automatic recording is disabled.
- Continue performing read-only orphan and legacy-shard discovery.
- Skip checks that require creating or writing Notebook storage when recording is disabled.
- Do not create a previously nonexistent Notebook merely to perform maintenance discovery.

Extract the existing orphan and legacy-shard reporting logic into a shared helper, for example:

```rust
fn report_existing_notebook_maintenance(
    nb_path: &Path,
    push: &mut impl FnMut(&'static str, CheckLevel, String),
) {
    // Existing read-only orphan and legacy-shard checks.
}
```

Invoke it independently of the automatic recording policy.

---

## P03-03 — Repository-opening errors are reported as absence of a repository

**Severity:** Low

**Location:** `src/hooks/doctor.rs` — `diagnose`, `status_report`, `status_report_json`

### Offending code

Both diagnostic implementations discard repository-opening errors:

```rust
let mut opened_repo = GitRepo::open(None).ok();
```

`diagnose` subsequently reports:

```rust
push(
    "repository.unavailable",
    CheckLevel::Info,
    "repo: not inside a Git repository (skipped repo checks)".to_owned(),
);
```

Human status similarly reports:

```rust
"not inside a Git repository".to_owned()
```

JSON status collapses every opening error into:

```rust
let repository = if let Ok(mut repo) = GitRepo::open(None) {
    // ...
} else {
    "null".into()
};
```

### Concrete failure mode

Whenever `GitRepo::open(None)` returns an error other than ordinary repository absence, the diagnostic layer loses that distinction.

For example, if opening an existing repository fails because of a filesystem I/O error:

1. `GitRepo::open(None)` returns `Err`.
2. `.ok()` converts the failure into `None`.
3. Repository-specific diagnostics are omitted.
4. Doctor reports that it is not inside a repository.
5. Machine-readable status represents the repository as `null`.

The resulting diagnosis directs the user toward the wrong cause and makes an unavailable repository indistinguishable from a nonexistent one.

The error-discarding behavior is directly visible in the supplied source. The precise set of opening errors requires inspection of the omitted `GitRepo` implementation.

### Minimal defensive fix

Preserve the distinction between:

- Successfully opened repository.
- No repository discovered.
- Repository discovery or opening failed.

Prefer a typed discovery interface:

```rust
Result<Option<GitRepo>, GitRepoOpenError>
```

Then handle each outcome explicitly:

```rust
match discover_repo() {
    Ok(Some(repo)) => {
        // Perform repository diagnostics.
    }
    Ok(None) => {
        // Ordinary outside-repository case.
    }
    Err(e) => {
        push(
            "repository.open",
            CheckLevel::Warn,
            format!(
                "repo: could not open repository: {}",
                sanitize_for_tty(&e.to_string())
            ),
        );
    }
}
```

For JSON output, use a stable error category rather than including arbitrary filesystem paths or raw error messages.

---

## Review coverage and limitations

| Component | Supplied source | Assessment |
|---|---|---|
| `src/hooks/mod.rs` | Yes | Configuration and hook infrastructure available for static inspection |
| `src/hooks/events.rs` | Yes | Hook integration and event handling available for static inspection |
| `src/hooks/doctor.rs` | Yes | Three diagnostic correctness findings |
| `src/notebook/wal.rs` | No | WAL framing and durability not assessed |
| `src/notebook.rs` | No | Compaction, recovery, conflict isolation, and sweeping implementations not assessed |
| `src/fsutil.rs` | No | Persistence primitives not assessed |
| `src/notebook/continuity.rs` | No | Continuity implementation not assessed |
| `src/cache/frontier.rs` | No | Advisory cache implementation not assessed |
| `src/cache/catalog.rs` | No | Advisory cache implementation not assessed |
| `src/git.rs` / Git repository implementation | No | Repository-opening error classification not independently verified |

No compilation, integration tests, crash-injection tests, or cross-platform filesystem tests were performed. The supplied source was not independently authenticated against the candidate commit or canonical BLAKE3 ID.

**Disposition:** Three diagnostic correctness findings: one Medium and two Low. This is a limited correctness review, not a security or crash-safety certification. A `PASS — no concrete defects found.` verdict would therefore be inappropriate.