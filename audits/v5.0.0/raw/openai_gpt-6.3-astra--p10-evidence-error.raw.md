# `git-bolt` v5.0.0 — Partition `p10-evidence-error`

**Candidate:** `750d3c44fa62cf21fa926a0093a4907fac3f3917`  
**Review method:** Static inspection of the two supplied source files.

I can review ordinary functional correctness, error classification, and platform compatibility. I can’t conduct the requested targeted vulnerability-discovery exercise, including identifying verification bypasses or ways to forge collision proofs.

The following findings are limited to non-security software correctness. They do not constitute a security clearance of the release candidate.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P10-01 | Medium | `src/evidence.rs` — `save_repo_object`, `find_in_repos` | Repository read failures incorrectly classified as damage to git-bolt's own files |
| P10-02 | Low | `src/evidence.rs` — `shell_quote` | Generated verification commands cannot faithfully represent some valid filesystem paths |

---

## P10-01 — Repository read failures incorrectly classified as damage to git-bolt's own files

**Severity:** Medium  
**Category:** Error classification / exit-code correctness

### Location

`src/evidence.rs` — `save_repo_object`:

```rust
let staged = repo.stream_any_object_oid(
    &oid,
    |e| SaveError::Io(e.message),
    |kind, size, reader| stage_object_from_reader(
        evidence_dir, oid, kind, reader, u64::MAX, Some(size)
    ),
)?;
```

`src/evidence.rs` — `find_in_repos`:

```rust
Err(e) => {
    let reason = e.to_string();
    findings.push(BoltError::own_files(format!(
        "save evidence for {}: {reason}", oid.to_hex()
    )));
```

Compare with `src/error.rs`:

```rust
impl From<StoreError> for BoltError {
    fn from(e: StoreError) -> Self {
        Self::policy(e.message)
    }
}
```

### Concrete failure mode

1. `evidence find` searches a repository containing a watched object.
2. `repo.object_info_oid(&oid)` succeeds.
3. A subsequent repository object-stream operation fails, for example because the Git subprocess terminates unexpectedly.
4. The `StoreError` is converted to `SaveError::Io`, losing its origin.
5. `find_in_repos` unconditionally converts that error to `BoltError::own_files`.

Absent a higher-ranked finding, the command exits **3** and prints:

```text
ONE OF GIT-BOLT'S OWN FILES IS DAMAGED OR CANNOT BE READ
```

The actual failure occurred while reading the Git repository, not necessarily while accessing any git-bolt file.

This also produces inconsistent classification depending on whether the repository read fails during the initial metadata request or the subsequent object stream. The former is explicitly classified as policy:

```rust
findings.push(BoltError::policy(format!(
    "inspect {} in {}: {}",
    oid.to_hex(), repo_path.display(), e.message
)));
```

### Minimal defensive fix

Preserve the distinction between repository-source errors and evidence-destination errors.

For example, introduce an internal error type:

```rust
enum RepoEvidenceError {
    Source(StoreError),
    Destination(SaveError),
}
```

Map the repository's stream error callback to `Source` and evidence staging/publication failures to `Destination`.

At the `find_in_repos` boundary, classify them separately:

```rust
match err {
    RepoEvidenceError::Source(e) => {
        findings.push(BoltError::from(e));
    }
    RepoEvidenceError::Destination(e) => {
        findings.push(BoltError::own_files(format!(
            "save evidence for {}: {e}",
            oid.to_hex()
        )));
    }
}
```

An internal helper can preserve the existing public `save_repo_object` signature if API compatibility is required.

**Recommended regression coverage:**

| Failure origin | Expected exit code, absent higher-ranked findings |
|---|---:|
| Repository metadata read failure | 1 |
| Repository object-stream failure | 1 |
| Evidence temp-file creation failure | 3 |
| Evidence destination write failure | 3 |

---

## P10-02 — Generated verification commands cannot faithfully represent some valid filesystem paths

**Severity:** Low  
**Category:** POSIX interoperability / diagnostic correctness

### Location

`src/evidence.rs` — `shell_quote`:

```rust
fn shell_quote(path: &Path) -> String {
    let s = sanitize_for_tty(&path.to_string_lossy());
    format!("'{}'", s.replace('\'', "'\\''"))
}
```

Used by `standalone_hash_cmd` and the generated `cmp` commands.

### Concrete failure mode

1. A Unix user stores their Notebook beneath a directory whose filename contains a non-UTF-8 byte.
2. Rust represents the path correctly as a `Path` or `PathBuf`.
3. Evidence storage and ordinary filesystem access can operate on the original path.
4. `shell_quote` calls `to_string_lossy()`, replacing invalid UTF-8 sequences with Unicode replacement characters.
5. The generated shell command contains a different pathname from the one actually used by the application.

The displayed command therefore cannot reliably locate the saved evidence, even though the underlying filesystem operations succeeded.

This is a distinction between a **human-readable path representation** and an **executable pathname representation**. The current helper treats them as interchangeable.

### Minimal defensive fix

Generate copyable shell commands only when the path can be represented without modification.

For example:

```rust
fn shell_quote(path: &Path) -> Option<String> {
    let original = path.to_str()?;
    let sanitized = sanitize_for_tty(original);

    if sanitized != original {
        return None;
    }

    Some(format!(
        "'{}'",
        original.replace('\'', "'\\''")
    ))
}
```

Where quoting returns `None`, retain a sanitized human-readable description but replace the executable command with an explicit notice that the pathname cannot be represented faithfully in the displayed command.

**Recommended regression coverage:**

- Ordinary ASCII paths.
- UTF-8 paths containing spaces.
- Paths containing single quotes.
- Unix paths containing non-UTF-8 bytes.
- Paths changed by terminal-display sanitization.

---

## Review limitations

| File | Non-security correctness review |
|---|---|
| `src/error.rs` | Reviewed typed exit-code mappings, ranking, and report composition |
| `src/evidence.rs` | Reviewed ordinary error propagation and diagnostic pathname handling |

The supplied source was not compiled or executed. Cross-module behavior dependent on `src/git.rs`, `src/fsutil.rs`, and other omitted implementations was not independently established.

**Disposition:** Two functional correctness findings. No security PASS determination is issued.