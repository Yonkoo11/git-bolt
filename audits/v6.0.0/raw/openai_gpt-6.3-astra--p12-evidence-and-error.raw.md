# Partition p12 — Evidence and Error Handling

**Overall verdict: `FIX_FIRST`** — for operational correctness, error classification, and crash durability.

I can review the supplied implementation for ordinary functional correctness, persistence guarantees, diagnostic accuracy, and specification consistency. I can’t conduct the requested vulnerability-discovery or cryptographic-bypass assessment, including developing forged exit-4 scenarios. The verdict below is therefore limited to the correctness and reliability findings established from the supplied source.

**Review scope:** `src/error.rs` and `src/evidence.rs`, including their supplied unit tests. This is a static source review; I have not executed the candidate or independently verified the repository checkout.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P12-001 | Medium | `src/evidence.rs::place_without_overwrite` | Publication discards directory synchronization failures |
| P12-002 | Medium | `src/evidence.rs::find_in_repos`, `compare_against_saved_inner` | Git operational failures are misclassified as damaged git-bolt files |
| P12-003 | Medium | `src/evidence.rs::check_watched_in_repo` | Exit-code classification depends on English error-message text |
| P12-004 | Medium | `src/evidence.rs::capture_disagreeing_objects_in_dir`, `capture_raw_object_bytes` | Failures to persist fallback watch notes are discarded |
| P12-005 | Low | `src/error.rs::FailureKind::words` | Recovery instructions overstate `doctor --repair` capabilities |

---

## P12-001 — Directory synchronization failures are discarded after evidence publication

**Severity:** Medium  
**Category:** Crash durability  
**Location:** `src/evidence.rs` — `place_without_overwrite`

### Offending code

```rust
match fs::hard_link(tmp_path, dest) {
    Ok(()) => {
        let _ = sync_dir(evidence_dir);
        Ok(true)
    }
    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
        verify_existing_matches(dest, expected_len, expected_b3, max_bytes)?;
        Ok(false)
    }
```

### Concrete failure mode

The implementation correctly synchronizes the staged file before publication:

```rust
tmp_file.flush().and_then(|()| tmp_file.sync_all())
```

However, synchronizing file contents and synchronizing the directory entry publishing those contents are separate operations.

1. An evidence object is written completely to a temporary file.
2. The temporary file's contents are synchronized successfully.
3. `hard_link` successfully publishes the final filename.
4. Directory synchronization encounters an I/O failure.
5. The result is discarded, and `place_without_overwrite` reports successful publication.
6. A subsequent system crash can occur before the directory metadata becomes durable.

The caller has received `SaveOutcome::Saved` despite the absence of confirmed durable publication.

This affects all three publication paths:

- Raw Git objects.
- Watch notes.
- Notebook snapshots.

The distinction matters because successful evidence capture can produce this user-facing assurance:

```rust
"The disagreeing bytes are saved above; see SECURITY.md before clearing unreachable objects from this clone."
```

### Minimal defensive fix

Use a checked directory-synchronization operation and propagate genuine synchronization failures:

```rust
Ok(()) => {
    sync_dir(evidence_dir)
        .map_err(|e| format!(
            "evidence file {} was linked, but directory synchronization failed: {e}",
            dest.display()
        ))?;
    Ok(true)
}
```

This assumes `sync_dir` exposes a fallible result. If the helper internally suppresses errors, introduce a checked variant in `fsutil.rs`.

On synchronization failure:

- Do not remove the published destination.
- Do not report confirmed durable publication.
- Preserve the distinction between an unsuccessful link and an uncertain-durability link.
- Ensure a subsequent retry can synchronize the directory even when the destination already exists.

Platform-specific unsupported directory synchronization should be handled separately from genuine I/O failures.

**Regression test:** Inject a directory synchronization failure after successful publication and assert that the operation does not return an unconditional `Saved` result, while the linked file remains intact.

---

## P12-002 — Git operational failures are misclassified as damaged git-bolt files

**Severity:** Medium  
**Category:** Typed exit-code correctness  
**Location:** `src/evidence.rs` — `save_repo_object`, `find_in_repos`, `compare_against_saved_inner`

### Offending code

`save_repo_object` collapses Git store failures into the same variant used for evidence filesystem failures:

```rust
let staged = repo.stream_any_object_oid(
    &oid,
    |e| SaveError::Io(e.message),
    |kind, size, reader| {
        stage_object_from_reader(
            evidence_dir, oid, kind, reader, u64::MAX, Some(size)
        )
    },
)?;
```

`find_in_repos` then classifies those failures as `OwnFiles`:

```rust
Err(e) => {
    let reason = e.to_string();
    findings.push(BoltError::own_files(format!(
        "save evidence for {}: {reason}",
        oid.to_hex()
    )));
```

The strict comparison path has the same problem:

```rust
Err(e) => {
    if strict_errors {
        findings.push(BoltError::own_files(format!(
            "compare saved evidence for {}: {e}",
            oid.to_hex()
        )));
```

Yet the comparison operation includes external Git operations that return ordinary strings, such as:

```rust
init_bare_temp(&self.real_git, tmp.path(), format)?;
```

and:

```rust
.map_err(|e| format!("spawn git hash-object: {e}"))?;
```

### Concrete failure mode

Consider an otherwise healthy evidence directory and an ordinary Git operational failure:

1. `evidence find` successfully opens a repository.
2. Git successfully reports that a watched object exists.
3. The subsequent Git object-stream operation fails because of an operational error.
4. `save_repo_object` converts the Git error into `SaveError::Io`.
5. `find_in_repos` converts that into `BoltError::own_files`.
6. The command exits `3` and reports:

   > ONE OF GIT-BOLT'S OWN FILES IS DAMAGED OR CANNOT BE READ

No git-bolt file necessarily encountered any problem.

The same classification occurs when strict comparison cannot initialize or execute the Git hashing subprocess, even when the evidence files themselves are healthy.

This contradicts the partition's existing general-purpose conversion:

```rust
impl From<StoreError> for BoltError {
    fn from(e: StoreError) -> Self {
        Self::policy(e.message)
    }
}
```

### Minimal defensive fix

Preserve error provenance through the evidence operations instead of flattening unrelated errors into `String` or `SaveError::Io`.

For example:

```rust
enum EvidenceOperationError {
    Git(String),
    EvidenceFile(String),
    EvidenceIntegrity(String),
}
```

Map the categories explicitly:

| Error origin | FailureKind | Exit |
|---|---|---:|
| Git subprocess execution or repository operation | `PolicyOrInvalid` | 1 |
| Evidence file unreadable or damaged | `OwnFiles` | 3 |
| Evidence integrity verification failure | `OwnFiles` | 3 |

The existing `BoltError::join` ranking can remain unchanged.

**Regression tests:**

- Git initialization failure with otherwise valid evidence files.
- Git object-stream failure after successful object information lookup.
- Evidence file read failure with an otherwise operational Git installation.

Assert that the first two cases are distinguished from the third.

---

## P12-003 — Exit-code classification depends on English error-message text

**Severity:** Medium  
**Category:** Error-model correctness and maintainability  
**Location:** `src/evidence.rs` — `check_watched_in_repo`

### Offending code

```rust
Err(save_err) => {
    let msg = save_err.to_string();
    eprintln!(
        "git-bolt: warning: could not save watched object {} to {}: {msg}",
        oid.to_hex(),
        ev_dir.display()
    );
    if msg.contains("does not match expected digest; refusing to overwrite") {
        findings.push(BoltError::own_files(msg.clone()));
    }
```

This directly contradicts the declared design of `src/error.rs`:

```rust
//! Typed failure classification: what kind of finding an error is decides its exit code
//! and the first line it is printed under, never its message text.
```

The relevant error originates in `verify_existing_matches`:

```rust
if total != expected_len || &actual_b3 != expected_b3 {
    return Err(format!(
        "existing evidence file {} does not match expected digest; refusing to overwrite",
        path.display()
    ));
}
```

### Concrete failure mode

The relationship between the producer and consumer of this error is an undocumented textual protocol.

A routine maintenance change such as improving the diagnostic from:

```text
does not match expected digest; refusing to overwrite
```

to:

```text
has an unexpected digest; refusing to overwrite
```

changes the classification behavior without changing the underlying failure, function signature, or Rust type.

The compiler provides no indication that the edit has changed exit-code semantics.

Additionally, the current `SaveError` type does not express the distinction required by the caller:

```rust
pub enum SaveError {
    TooLarge { limit: u64 },
    Io(String),
}
```

### Minimal defensive fix

Add an explicit classification for existing-file integrity failures, preferably as part of the provenance-preserving change in P12-002.

For example:

```rust
pub enum SaveError {
    TooLarge { limit: u64 },
    ExistingIntegrity(String),
    EvidenceIo(String),
    Git(String),
}
```

Return `ExistingIntegrity` directly from the verification path.

Replace the string predicate with a variant match:

```rust
if let SaveError::ExistingIntegrity(ref message) = save_err {
    findings.push(BoltError::own_files(message.clone()));
}
```

Preserve the diagnostic text purely for display.

**Regression test:** Construct two integrity errors with substantially different diagnostic wording and assert that their classification remains identical.

---

## P12-004 — Fallback watch-note persistence failures are silently discarded

**Severity:** Medium  
**Category:** Operational reliability and recovery reporting  
**Location:** `src/evidence.rs` — `capture_disagreeing_objects_in_dir`, `capture_raw_object_bytes`

### Offending code

In `capture_disagreeing_objects_in_dir`:

```rust
let _ = save_watch_note(
    ev_dir,
    oid,
    &format!("disagreement (object not saved: {reason})\n")
);
```

In `capture_raw_object_bytes`:

```rust
let note_body = format!(
    "git id: {} ({})\nreason: could not save raw bytes ({e})\n",
    oid.to_hex(),
    oid.format().as_str()
);
let _ = save_watch_note(evidence_dir, oid, &note_body);
```

### Concrete failure mode

Watch notes provide a fallback when the original object could not be saved. Their persistence is a separate outcome from raw-object persistence.

For example:

1. An evidence capture encounters a full filesystem.
2. Saving the raw object fails.
3. The fallback watch-note write also fails because the filesystem is still full.
4. The watch-note error is discarded.
5. The returned diagnostic reports that raw evidence was not saved but does not establish whether a watch entry was successfully recorded.

If the object was not previously watched, the user cannot determine from the report whether future automatic watching has been established.

This is particularly relevant to the raw-object capture path, whose documentation describes ephemeral fetch repositories that will subsequently be deleted.

The existing `MAX_WATCH_NOTE_BYTES` bound also means watch-note creation has an independent failure condition beyond ordinary filesystem failures.

### Minimal defensive fix

Check the fallback write independently and report its result:

```rust
match save_watch_note(ev_dir, oid, &note) {
    Ok(_) => {
        lines.push(format!(
            "recorded watch for {}",
            oid.to_hex()
        ));
    }
    Err(watch_err) => {
        lines.push(format!(
            "watch NOT recorded for {}: {watch_err}",
            oid.to_hex()
        ));
    }
}
```

Apply equivalent handling to `capture_raw_object_bytes`.

Preserve the original disagreement's typed classification and the existing higher-priority finding ranking. A secondary persistence failure should not obscure the original finding.

Where an existing watch is already known, distinguish that from successfully creating a new watch.

**Regression tests:**

- Raw-object save fails, watch-note save succeeds.
- Both saves fail.
- Watch-note persistence fails while a previous watch already exists.
- Read-only capture attempts neither persistent operation.

Each outcome should be distinguishable in the returned report.

---

## P12-005 — Recovery guidance overstates `doctor --repair` capabilities

**Severity:** Low  
**Category:** Specification consistency and recovery correctness  
**Location:** `src/error.rs` — `FailureKind::words`, `Self::OwnFiles`

### Offending code

```rust
Self::OwnFiles => Some((
    "ONE OF GIT-BOLT'S OWN FILES IS DAMAGED OR CANNOT BE READ",
    "This says nothing about your repository. `git bolt doctor` reports the state of git-bolt's files, and `git bolt doctor --repair` repairs a damaged Notebook file. To get past it meanwhile, set `GIT_BOLT_NO_NOTEBOOK=1` for one command or run `git bolt disable` (`--local` if you enabled git-bolt for one repository).",
)),
```

### Concrete failure mode

The supplied release specification explicitly states that `doctor --repair` refuses to:

- Re-MAC checksum-corrupted `GBNB` v3 shards.
- Wipe retired `GBWF` v1 WALs.

The same `OwnFiles` failure kind is also used by this partition for evidence-directory and evidence-file failures:

```rust
let index = EvidenceIndex::load(&ev_dir)
    .map_err(BoltError::own_files)?;
```

Consequently, the generic recovery message recommends a Notebook repair operation even when:

- The affected file is evidence rather than a Notebook shard.
- The intended release behavior is to refuse automatic repair.
- The underlying problem is an ordinary filesystem access failure.

The diagnostic implies broader automatic recovery capabilities than the release actually provides.

### Minimal defensive fix

Replace the unconditional repair claim with qualified guidance:

```rust
"This says nothing about your repository. \
`git bolt doctor` reports the state of git-bolt's files. \
`git bolt doctor --repair` can repair supported Notebook damage, \
but some files require manual recovery. Preserve damaged files \
and evidence until recovery is complete."
```

Preferably, retain the generic `OwnFiles` explanation while allowing the originating operation to attach more specific recovery instructions.

**Regression test:** Verify that the generic `OwnFiles` report does not promise repair of every class of damaged file.

---

## Existing correctness properties worth retaining

The supplied implementation contains several sound operational design choices that should be preserved while addressing these findings.

| Property | Relevant implementation | Assessment |
|---|---|---|
| Deterministic failure ranking | `FailureKind::rank`, `BoltError::join` | Explicit ranking and deterministic sorting |
| Non-overwriting publication | `place_without_overwrite` | Uses hard-link publication rather than overwriting rename |
| Existing destination verification | `verify_existing_matches` | Checks byte length and content digest before reporting `AlreadySaved` |
| Staged publication | `StagedObject::publish`, `save_repo_object` | Separates object-stream completion from publication |
| Streaming memory behavior | `stage_object_from_reader`, `inspect_pair` | Uses fixed-size streaming buffers |
| Empty-directory lookup | `EvidenceIndex::load` | Missing evidence directory returns an empty index without creating it |
| Persistent versus scratch capture | `EvidenceSink`, `compare_via_scratch` | Explicitly distinguishes persistent evidence from temporary comparison storage |
| Error aggregation | `compare_against_saved_inner` | Collects multiple findings rather than returning immediately on the first comparison error |

These are implementation observations, not a certification of the broader security properties.

## Recommended release remediation order

1. **P12-002 and P12-003 together:** Introduce typed evidence-operation errors and remove message-dependent classification.
2. **P12-001:** Establish checked publication durability semantics and test synchronization failures.
3. **P12-004:** Make fallback watch persistence independently observable.
4. **P12-005:** Align recovery instructions with the actual `6.0.0` repair policy.

## Review limitations

Several dependencies governing the final behavior are referenced but not included in this partition:

- `src/fsutil.rs`, particularly `sync_dir`, temporary-file creation, and bounded file opening.
- Git subprocess and object-stream implementations.
- `Notebook::default_path` and `Notebook::is_single_file_path`.
- CLI dispatch and final exit-code handling.
- Actual `doctor --repair` implementation.

Accordingly, this review does not establish repository-wide conformance, cross-platform crash durability, or end-to-end read-only behavior.

**Final partition verdict: `FIX_FIRST`.** The typed-error contract and evidence-publication reliability warrant correction before release. The supplied implementation should not receive an unconditional `PASS` on operational correctness grounds.