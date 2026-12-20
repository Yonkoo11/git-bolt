# git-bolt v5.1.0 — Functional correctness review

**Partition:** `p01-delta-v500-to-v510`  
**Candidate:** `43b1e40e6a903a9ea569c7d1c52423bbb50040ab`  
**Review method:** Static inspection of the supplied diff; no execution or independent repository verification.

I can review ordinary functional correctness, reporting accuracy, and CLI behavior. I can’t conduct targeted vulnerability discovery or provide security-bypass triggers against this release candidate. Accordingly, this is a limited correctness review, not a security or crash-safety certification.

**Result: Three functional correctness findings.**

| ID | Severity | Finding |
|---|---|---|
| P01-C01 | Medium | Fast entry counting double-counts logical observations |
| P01-C02 | Low | WAL repair statistics mix incompatible counting units |
| P01-C03 | Low | Compact CLI consumes option flags as notebook paths |

---

## P01-C01 — Medium — Fast entry counting double-counts logical observations

**Location:** `src/notebook.rs` — `Notebook::count_entries_header_fast`

```rust
if !Self::is_single_file_path(path) {
    match wal::load_wal_opt(path) {
        Ok(Some(w)) => total = total.saturating_add(w.len()),
        Ok(None) => {}
        Err(e) => errors.push(e),
    }
}
```

### Concrete failure mode

The fast counter adds the WAL's entry count to the accumulated shard counts without accounting for observations present in both storage layers.

This can occur during ordinary H1-to-H3 promotion:

1. A binary shard contains a legacy H1 commit observation.
2. The same commit is subsequently observed and promoted to H3.
3. The promotion is persisted in `wal.nb` through the normal append path.
4. The binary shard still contains the original observation until checkpointing.
5. The fast counter counts both physical representations, while `load_dir()` overlays them into one logical entry.

For example:

| Storage | Entries |
|---|---:|
| Binary shards | 200,000 |
| WAL containing 10 promotions | 10 |
| Actual logical entries | 200,000 |
| Fast reported count | 200,010 |

Consequently, a subsequent compaction can appear to reduce the Notebook entry count despite preserving every logical observation.

### Minimal defensive fix

Use the logical counter when the Notebook contains overlapping storage layers. Retain the header-only optimization for uncomplicated binary-only Notebooks.

A straightforward correctness-first change is:

```rust
if !Self::is_single_file_path(path)
    && wal::load_wal_opt(path)?.is_some()
{
    return Self::count_entries_at(path);
}
```

This should occur before accumulating the binary shard counts, with the existing additive WAL block removed.

For the intended 200k-entry workload, a more performant implementation would inspect only shards whose prefixes occur in the WAL and subtract overlapping OIDs.

**Regression assertion:**

```rust
assert_eq!(
    Notebook::count_entries_header_fast(&path)?,
    Notebook::count_entries_at(&path)?
);
```

Exercise this assertion before and after ordinary legacy promotion and compaction.

---

## P01-C02 — Low — WAL repair statistics mix incompatible counting units

**Location:** `src/notebook/wal.rs` — `salvage_wal`

Frame-level accounting:

```rust
Err(_) => {
    dropped += 1;
    // Scan forward for a subsequent BLAKE3-verified frame...
```

Record-level accounting:

```rust
} else {
    dropped += 1;
    seen.push("invalid WAL record kind byte");
}
```

The result is subsequently propagated through `src/notebook.rs` — `Notebook::repair_wal_file`:

```rust
Repair::Repaired {
    kept: salvaged.kept.len(),
    dropped: salvaged.dropped,
    cause: salvaged.cause,
    backup,
}
```

### Concrete failure mode

The same `dropped` counter represents different units:

- An unreadable frame or contiguous region contributes one.
- An individually rejected record contributes one.
- `kept` represents the number of retained logical Notebook entries.

For example, an unreadable batch that originally contained 100 observations contributes exactly one to `dropped`, just as a single individually rejected record does.

These numbers cannot reliably be interpreted as a retained-versus-discarded record count. Moreover, the original number of records in an unreadable region may be unknowable.

### Minimal defensive fix

Separate record-level and region-level accounting:

```rust
struct WalRecoveryStats {
    kept_records: usize,
    dropped_records: usize,
    unreadable_regions: usize,
}
```

Report the units explicitly:

```text
Recovered 1,250 records; rejected 2 individual records;
1 unreadable WAL region (record count unknown).
```

Do not infer a discarded record count from an unreadable region's unverified header.

This change concerns reporting accuracy and does not require changing the recovery selection behavior.

---

## P01-C03 — Low — Compact CLI consumes option flags as notebook paths

**Location:** `src/main.rs` — `cmd_notebook`

```rust
"--notebook" => {
    let v = it.next().ok_or_else(
        || BoltError::policy("--notebook requires a value")
    )?;
    nb_path = Some(PathBuf::from(v));
}
```

### Concrete failure mode

Consider an ordinary command-line mistake:

```bash
git bolt notebook compact --notebook --json
```

The parser:

1. Encounters `--notebook`.
2. Consumes `--json` as its argument.
3. Constructs a relative path named `--json`.
4. Leaves the `json` variable set to `false`.
5. Calls `Notebook::compact_at` with the unintended path.

The new compaction implementation explicitly returns success for nonexistent Notebook paths:

```rust
if matches!(
    fs::symlink_metadata(path),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound
) {
    return Ok(CompactReport::default());
}
```

Therefore, when no directory named `--json` exists, this malformed invocation can report successful no-op compaction in human-readable format instead of returning an argument error.

Repeated `--notebook` arguments are also silently accepted, with the last one winning.

### Minimal defensive fix

Reject duplicate notebook arguments and recognized option tokens where a path value is required:

```rust
"--notebook" => {
    if nb_path.is_some() {
        return Err(BoltError::policy(
            "--notebook specified more than once"
        ));
    }

    let v = it.next().ok_or_else(|| {
        BoltError::policy("--notebook requires a value")
    })?;

    if matches!(
        v.as_str(),
        "--notebook" | "--json" | "--help" | "-h"
    ) {
        return Err(BoltError::policy(
            "--notebook requires a path, not an option"
        ));
    }

    nb_path = Some(PathBuf::from(v));
}
```

Users who genuinely need a relative directory named `--json` can specify `./--json`.

---

## Recommended functional regression coverage

| Test | Expected result |
|---|---|
| Fast count with binary-only Notebook | Equals logical count |
| Fast count with new WAL observations | Equals logical count |
| Fast count following H1-to-H3 promotion | No count increase from promotion |
| Count immediately before and after compaction | Identical logical totals |
| WAL recovery reporting | Record and unreadable-region counts distinguished |
| `compact --notebook --json` | Argument error |
| Repeated `--notebook` | Argument error |
| `compact --json --notebook <path>` | Valid JSON output |
| `compact --notebook <path> --json` | Valid JSON output |

## Review disposition

**Functional correctness: Findings present — not PASS.**

The most consequential confirmed reporting issue is **P01-C01**, because it affects the user-visible consistency of the Notebook's principal entry-count metric during normal legacy migration.

The requested security-boundary, integrity-bypass, and adversarial crash-safety assessments are outside this review. No conclusion about their safety should be inferred from the absence of findings in those categories.