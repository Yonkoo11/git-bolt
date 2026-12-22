# git-bolt 6.0.0 — CLI and release engineering review

**Partition:** `a10-cli-and-release`  
**Candidate:** `6287c845680ca3a85563d9118d48251deb2eac78`  
**Review method:** Static inspection of the three supplied files; no runtime testing.

I can review ordinary performance, allocation efficiency, and functional correctness using legitimate workloads. I can’t conduct targeted vulnerability discovery against this release, including identifying externally triggerable resource-exhaustion conditions or weaknesses in verification and trust-boundary enforcement.

The following are concrete, non-security resource-efficiency observations within that scope. **This is not a security assessment or a PASS determination.**

## Summary

| ID | Severity | Category | Finding |
|---|---|---|---|
| A10-P01 | Low | Resource-Memory | Legacy Notebook data remains allocated during subsequent repository migration |
| A10-P02 | Low | Resource-Memory | Release staging retains the previous artifact buffer while loading the next artifact |

---

## A10-P01 — Legacy Notebook allocations outlive the merge phase

**Severity:** Low  
**Category:** Resource-Memory

### Location

`src/main.rs` — `cmd_migrate`

```rust
let (legacy_nb, legacy_v2_files) = if legacy_meta.is_some() {
    Notebook::load_pre_b31_dir(&legacy_path)?
} else {
    (Notebook::default(), 0)
};
```

```rust
let blob_tree_obs: Vec<(
    git_bolt::git::ObjKind,
    GitOid,
    git_bolt::canonical::B3Digest
)> =
    legacy_nb.iter()
        .filter(|(k, _, _)| matches!(
            k,
            git_bolt::git::ObjKind::Blob |
            git_bolt::git::ObjKind::Tree
        ))
        .collect();
```

The merge subsequently completes:

```rust
let (added, matched, total) =
    Notebook::merge_and_save_locked(
        &target_path,
        &blob_tree_obs,
        false
    )?;
```

Repository scanning then begins within the same enclosing function scope:

```rust
for repo_opt in targets {
    // ...
    let scan = scan_repo_to_path(
        &mut repo,
        &target_path,
        true,
        false
    )?;
```

### Mechanism and impact

The migration has two logically distinct phases:

1. Load and merge the trusted legacy Notebook.
2. Scan repositories into the current Notebook.

The first phase owns both the loaded `legacy_nb` and a separate, collected `blob_tree_obs` vector.

Neither collection is needed during repository scanning. However, both remain within their original Rust destruction scope.

For users migrating substantial existing Notebook installations, this unnecessarily overlaps legacy migration storage with the working memory needed for subsequent repository scans.

The exact allocation cost depends on the omitted `Notebook` and `GitOid` implementations. The redundant vector and overlapping allocation lifetimes are nevertheless visible in this partition.

### Defensive design options and trade-offs

**Option A — Explicitly release completed-phase collections.**

After the merge and its associated reporting:

```rust
drop(blob_tree_obs);
drop(legacy_nb);
```

- Minimal change.
- No format, verification, or repository-size restrictions.
- Makes the intended allocation lifetime explicit.
- Requires future maintainers to preserve the phase boundary.

**Option B — Extract legacy migration into a separate function.**

Have the helper return only the summary information needed by the remaining command, including `legacy_commits`.

- Provides a structural allocation-lifetime guarantee.
- Separates legacy migration from repository scanning.
- Easier to benchmark independently.
- Requires modest refactoring.

**Recommendation:** Option B for long-term maintainability, or Option A as a small release-candidate improvement.

This optimization does not require imposing any arbitrary limit on legitimate Notebook size.

---

## A10-P02 — Release staging overlaps consecutive artifact buffers

**Severity:** Low  
**Category:** Resource-Memory

### Location

`.github/workflows/release-artifacts.yml` — `stage-release-assets` → `Check sidecars and stamp install.sh`

```python
for name in names:
    data = pathlib.Path(name).read_bytes()
    base = pathlib.Path(name).name
    digest = hashlib.sha256(data).hexdigest()
    sha = pathlib.Path(name + ".sha256").read_bytes().decode()
```

Later in the same iteration:

```python
got = blake3_ref.hash(data).hex()
line = pathlib.Path(name + ".b3").read_bytes().decode()
if line != f"{got}  {base}\n":
    sys.exit(f"BLAKE3 sidecar mismatch for {name}")
```

### Mechanism and impact

The Python loop retains `data` between iterations.

When evaluating the next assignment:

```python
data = pathlib.Path(name).read_bytes()
```

Python evaluates the right-hand side before replacing the previous binding. Consequently, the previous artifact's byte buffer can remain live while the next artifact is loaded.

This creates unnecessary overlap between consecutive release artifacts during an otherwise sequential verification process.

For ordinary release builds, the practical impact is likely modest. The observation is primarily relevant to keeping CI memory consumption predictable as binaries and packaged archives grow.

### Defensive design options and trade-offs

**Option A — Release the buffer after both digest checks.**

```python
del data
```

Place this after the final comparison inside the loop.

- Minimal workflow change.
- Preserves both digest checks.
- Eliminates the unnecessary Python reference between iterations.
- Does not guarantee immediate return of allocator-managed memory to the operating system.

**Option B — Scope verification to a helper function.**

```python
def verify_artifact(name):
    data = pathlib.Path(name).read_bytes()
    # Existing SHA-256 and BLAKE3 comparisons.

for name in names:
    verify_artifact(name)
```

- Naturally scopes per-artifact temporary objects.
- Improves readability and independent testability.
- Preserves the existing verification semantics.

**Option C — Use incremental hashing where supported.**

This can reduce per-artifact working memory further, but would require confirming that the project's reference BLAKE3 implementation provides an appropriate incremental interface.

- More substantial implementation change.
- Requires interoperability and digest-equivalence testing.
- Probably unnecessary for the current release pipeline unless measurements justify it.

**Recommendation:** Option B. It improves allocation lifetime without changing the integrity checks or introducing additional dependencies.

---

## Recommended performance validation

For these two observations, the maintainers can establish regression measurements using trusted, representative data.

| Workload | Measurement | Acceptance criterion |
|---|---|---|
| Migration of an existing large personal Notebook | Peak resident memory | No unnecessary overlap between completed legacy migration storage and subsequent scans |
| Migration across multiple legitimate repositories | Memory by migration phase | Completed-phase collections are released before repository processing |
| Release staging with normal production artifacts | Python allocation peak and process RSS | No unnecessary retention of consecutive artifact buffers |
| Release staging after refactoring | Computed digests and staged output | Byte-for-byte identical results |
| Migration after refactoring | Notebook contents and migration summaries | Identical records, counts, and verification results |

## Review disposition

The two observations above concern ordinary allocation efficiency and can be addressed without introducing repository-size limits, modifying digest profiles, or changing verification policy.

**The requested malformed-input, vulnerability-discovery, and trust-boundary assessment remains outside the scope of this review.** No conclusion about the absence of defects in those areas should be inferred.