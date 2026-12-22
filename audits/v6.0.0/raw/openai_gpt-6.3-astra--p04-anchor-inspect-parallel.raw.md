# git-bolt v6.0.0 — Partition review

**Partition:** `p04-anchor-inspect-parallel`  
**Candidate:** `6287c845680ca3a85563d9118d48251deb2eac78`  
**Verdict: `FIX_FIRST` — functional correctness and reliability**

I reviewed the three supplied Rust source files for functional correctness, specification consistency, interoperability, resource accounting, and ordinary operational failure handling. I can provide that review, but not the requested targeted vulnerability discovery or security-bypass analysis.

This is a static source review. I have not independently fetched the candidate, compiled the project, executed Git integration tests, or verified the supplied BLAKE3 IDs. The specification, Lean model, golden vectors, and implementations of imported modules were not included in this partition.

## Findings summary

| ID | Severity | File | Finding |
|---|---|---|---|
| P04-01 | Medium | `src/chain/parallel.rs` | Worker-thread creation failure panics instead of falling back to sequential verification |
| P04-02 | Medium | `src/chain/parallel.rs` | Retained probe commits are excluded from the raw commit cache budget |
| P04-03 | Medium | `src/hooks/inspect.rs` | Same-profile digest expectation disagreements receive inconsistent error classifications |
| P04-04 | Low | `src/hooks/inspect.rs` | `fsck` can incorrectly report that no BLAKE3 commitments were verified |
| P04-05 | Low | `src/anchor.rs` | Trailer paragraph recognition differs from Git for whitespace-only separator lines |

---

## P04-01 — Worker-thread creation failure panics instead of falling back

**Severity:** Medium  
**Location:** `src/chain/parallel.rs` — `prefetch_cold_history`, stages 1, 2a, 2b, and 2c.

### Offending code

The four parallel stages follow this pattern:

```rust
let handles: Vec<_> = workers
    .iter_mut()
    .zip(candidate_commits.chunks(chunk_size))
    .map(|(worker, chunk)| {
        s.spawn(move || {
            // ...
        })
    })
    .collect();
```

The resulting handles are collected using:

```rust
handles.into_iter().map(|h| h.join().unwrap_or_default()).collect()
```

### Concrete failure mode

Rust's `std::thread::Scope::spawn` panics if the operating system cannot create a thread.

This is distinct from a successfully created worker subsequently panicking. The existing `join().unwrap_or_default()` handles the latter, but not the former.

An ordinary operational failure sequence is:

1. A sufficiently large uncached history activates parallel verification.
2. Git batch subprocesses are successfully created.
3. The operating system declines a subsequent Rust worker-thread allocation because of process resource limits or temporary resource pressure.
4. `s.spawn(...)` panics before returning a join handle.
5. The optional acceleration pass terminates verification rather than allowing the canonical sequential verifier to continue.

This contradicts the module's stated design:

> Strictly an acceleration pass

It also falls outside the documented typed CLI failure model.

### Minimal defensive fix

Use fallible scoped-thread creation:

```rust
std::thread::Builder::new()
    .spawn_scoped(s, move || {
        // Existing worker implementation.
    })
```

Collect successful handles with `filter_map` or explicitly handle `Err`.

For example:

```rust
.filter_map(|(worker, chunk)| {
    std::thread::Builder::new()
        .spawn_scoped(s, move || {
            // Existing worker implementation.
        })
        .ok()
})
```

Apply this consistently to all four worker-launch sites. Leave unsuccessfully scheduled objects uncached so the sequential verifier remains responsible for them.

**Regression test:** Introduce a test-only worker-launch abstraction that returns an `io::Error` on a selected launch. Confirm that verification completes with the same result as `GIT_BOLT_SINGLE_THREAD=1`.

---

## P04-02 — Retained probe commits are excluded from the raw commit cache budget

**Severity:** Medium  
**Location:** `src/chain/parallel.rs` — `probe_cold_depth` and `prefetch_cold_history`.

### Offending code

The module defines an aggregate-looking raw commit cache limit:

```rust
const MAX_CACHED_COMMIT_BYTES: usize = 1024 * 1024 * 1024;
```

The initial probe retains complete commit objects:

```rust
probed.push((cur, raw));
```

The subsequent worker stage allocates the entire configured budget independently of those retained bytes:

```rust
let per_worker_budget = MAX_CACHED_COMMIT_BYTES / n_workers;
```

Finally, all successfully parsed probe objects are retained without being charged to that budget:

```rust
for (oid, raw) in probed_commits {
    if let Ok((tree, parents)) =
        parse_commit_tree_and_parents_oid(&raw, fmt)
    {
        commit_meta.insert(
            oid,
            CommitMeta { tree, parents, raw: Some(raw) },
        );
    }
}
```

### Concrete failure mode

The initial probe and worker cache maintain independent byte accounting.

For a successful probe retaining `P` bytes, the code permits approximately:

```text
P + MAX_CACHED_COMMIT_BYTES
```

of retained raw commit payloads, rather than:

```text
MAX_CACHED_COMMIT_BYTES
```

The discrepancy is independent of additional allocations for parent lists, hash tables, parsed Git metadata, and subprocess buffers.

Moreover, early returns from `probe_cold_depth` retain the probe objects without consulting the aggregate byte limit at all.

Consequently, the named limit does not actually bound the collection of raw commit bytes that this acceleration pass retains.

### Minimal defensive fix

Track retained probe bytes with checked arithmetic while probing. Stop prefetching and return the already-budgeted entries if retaining another object would exceed the limit.

Deduct retained probe bytes before dividing the remaining budget among workers:

```rust
let probed_bytes = probed_commits
    .iter()
    .fold(0usize, |n, (_, raw)| n.saturating_add(raw.len()));

let remaining_budget =
    MAX_CACHED_COMMIT_BYTES.saturating_sub(probed_bytes);

let per_worker_budget = remaining_budget / n_workers;
```

The calculation above must accompany the probe-side enforcement; deducting the probe bytes afterward alone does not bound the probe.

Document separately that this is a **retained raw commit payload budget**, not a total process RSS limit.

**Regression test:** Parameterize the cache budget in unit tests and assert that the total retained raw payload length never exceeds the configured budget on probe-only, parallel, and early-return paths.

---

## P04-03 — Same-profile digest expectation disagreements receive inconsistent error classifications

**Severity:** Medium  
**Location:** `src/hooks/inspect.rs` — `inspect_revision_links`.

### Offending code

Legacy H1 disagreement:

```rust
let want_h1 = agree(pin_h1, expected_legacy_h1.copied(), |a, b| {
    format!(
        "conflicting legacy BLAKE3 expectations: \
         ref/anchor pins blake3:{}, --expect requests blake3:{}",
        to_hex(a),
        to_hex(b)
    )
})
.map_err(BoltError::policy)?;
```

Canonical b31 disagreement:

```rust
let want_b31 = agree(pin_b31, expected_b31.copied(), |a, b| {
    format!(
        "conflicting b3 expectations: ref/anchor pins b3:{}, \
         --expect requests b3:{}",
        a.to_crockford(),
        b.to_crockford()
    )
})
.map_err(BoltError::policy)?;
```

By contrast, `src/anchor.rs`, `TagAnchors::combine`, classifies a disagreement between two same-profile commit digest statements using:

```rust
let commit = agree(name_commit, body_commit, |a, b| {
    // ...
})
.map_err(BoltError::stated_digest)?;
```

### Concrete failure mode

Consider an ordinary release verification workflow in which a user supplies a previously recorded expected digest but selects a different release tag:

1. The selected release ref carries a syntactically valid canonical b31 digest.
2. The supplied expected digest is also a syntactically valid canonical b31 digest.
3. The two values differ.
4. `agree` determines that the expectations cannot both be satisfied.
5. `inspect_revision_links` returns `BoltError::policy`, corresponding to exit `1`.

A same-profile disagreement between the tag's name and body is instead classified as `BoltError::stated_digest`, corresponding to exit `2`.

Under the exit-code contract supplied in the request, these are inconsistent classifications of incompatible stated digest values. Neither case involves an invalid encoding or an unsupported profile.

### Minimal defensive fix

If the supplied contract is normative, change both expectation-reconciliation conversions to:

```rust
.map_err(BoltError::stated_digest)?;
```

Continue to use policy errors for invalid encodings, unsupported profiles, malformed claims, and missing prerequisites.

There is one specification decision to confirm before merging: if `SPEC.md` explicitly defines conflicting caller-supplied expectations as invocation-policy errors, retain exit `1` and document that distinction instead. The complete specification was not supplied here.

**Regression tests:**

| Condition | Expected exit under supplied contract |
|---|---:|
| Matching canonical expectation and ref pin | `0` |
| Differing valid canonical expectation and ref pin | `2` |
| Differing valid H1 expectation and ref pin | `2` |
| Malformed expectation | `1` |
| Unsupported version nibble | `1` |

---

## P04-04 — `fsck` can incorrectly report that no BLAKE3 commitments were verified

**Severity:** Low  
**Location:** `src/hooks/inspect.rs` — `fsck_repo`.

### Offending code

```rust
let carrying_commits = session.verified_carrying_commits();

if carrying_commits == 0 {
    Ok(format!(
        "git-bolt fsck: {checked} ref(s) checked \
         (0 carrying tips, 0 carrying commits — \
         no BLAKE3 commitments verified)."
    ))
}
```

### Concrete failure mode

Git-bolt explicitly supports zero-mutation anchors on ordinary repositories. Such repositories need not contain any carrying commit headers.

Consider:

1. A repository contains exclusively ordinary Git commits.
2. A release is accompanied by a valid BLAKE3 anchor tag.
3. `fsck` successfully checks the anchored ref.
4. No commit in the repository contains a carrying header.
5. `session.verified_carrying_commits()` returns zero.

The resulting summary states:

```text
no BLAKE3 commitments verified
```

That conclusion does not follow from the counter. A verified external anchor and a verified carrying commit are different categories.

The counter establishes the absence of verified **carrying commits**, not the absence of all verified BLAKE3 commitments.

### Minimal defensive fix

The smallest correction requires no new state:

```rust
if carrying_commits == 0 {
    Ok(format!(
        "git-bolt fsck: {checked} ref(s) checked \
         (0 carrying tips, 0 carrying commits)."
    ))
}
```

Alternatively:

```text
no carrying commit headers verified
```

If a more informative summary is desired, track successfully verified external anchors independently from carrying commits.

**Regression test:** Run `fsck` against a plain repository with a successfully verified external anchor and assert that the summary does not claim that no BLAKE3 commitments were verified.

---

## P04-05 — Trailer paragraph recognition differs from Git for whitespace-only separator lines

**Severity:** Low  
**Location:** `src/anchor.rs` — `trailing_trailer_paragraph`.

### Offending code

Both paragraph-scanning loops determine whether a line is blank using an exact emptiness check after removing a possible carriage return:

```rust
let line = signed[line_start..end]
    .strip_suffix(b"\r")
    .unwrap_or(&signed[line_start..end]);

if !line.is_empty() {
    break;
}
```

And:

```rust
let line = signed[line_start..start]
    .strip_suffix(b"\r")
    .unwrap_or(&signed[line_start..start]);

if line.is_empty() {
    let after_blank = start.saturating_add(1).min(end);
    return &signed[after_blank..end];
}
```

### Concrete failure mode

Git's trailer paragraph handling recognizes whitespace-only lines as blank separators. The supplied parser recognizes a zero-length line, including one made empty by removing a terminal `\r`, but not a line containing spaces or tabs.

A release message produced by an external editor can contain:

1. An earlier documentation paragraph quoting a `Bolt-Tree:` example.
2. A paragraph separator containing trailing spaces.
3. A final paragraph containing the actual release trailers.

The supplied helper treats the whitespace-only separator as a non-empty line. The earlier documentation paragraph can consequently be included in the selected trailer paragraph, producing a false malformed- or duplicate-trailer diagnostic.

This is particularly relevant because the function explicitly describes its result as a Git trailer block and the release intends to avoid false failures caused by prose examples.

### Minimal defensive fix

Define paragraph-separator semantics once, independently from strict digest-line parsing:

```rust
fn is_blank_paragraph_line(line: &[u8]) -> bool {
    line.iter().all(|b| matches!(*b, b' ' | b'\t' | b'\r'))
}
```

Use the shared predicate in both backward-scanning loops.

Do **not** trim actual digest values or relax the trailer prefixes.

The exact accepted whitespace byte set should be made normative in `SPEC.md`. If the protocol intentionally defines a byte-empty separator rather than Git-compatible blank-line behavior, document that distinction and retain the current implementation.

**Regression test:** Repeat the existing prose-quoting test with LF, CRLF, spaces-only, and tabs-only paragraph separators.

---

## File-by-file assessment

| File | Functional assessment |
|---|---|
| `src/anchor.rs` | Trailer paragraph interoperability requires clarification. Existing tests cover current and frozen encodings, legacy hex, duplicate trailers, non-UTF-8 tagger metadata, and prose separation, but not whitespace-only paragraph boundaries. |
| `src/hooks/inspect.rs` | Digest-disagreement classification needs reconciliation with the stated exit-code contract. The `fsck` summary conflates carrying commits with all BLAKE3 commitments. |
| `src/chain/parallel.rs` | The optional acceleration pass needs fallible worker scheduling and unified retained-commit byte accounting. |

## Recommended release-gate tests

These are functional and reliability tests for the reviewed partition.

| Test | Required result |
|---|---|
| Sequential versus parallel verification of valid SHA-1 histories | Identical canonical digests and reports |
| Sequential versus parallel verification of valid SHA-256 histories | Identical canonical digests and reports |
| Worker-launch resource failure | Sequential fallback without panic |
| Reduced test-only retained-commit budget | Aggregate retained payload stays within budget |
| Same-profile expectation reconciliation | Consistent typed exit classification |
| Plain repository with valid anchor tags | Accurate `fsck` summary |
| LF and CRLF trailer paragraphs | Identical parsed anchors |
| Whitespace-only paragraph separators | Behavior matches documented normative grammar |
| Frozen v0 and canonical v1 golden fixtures | Existing published values remain unchanged |

## Overall verdict

**`FIX_FIRST`**

P04-01 and P04-02 are the clearest implementation-level reliability defects established directly by the supplied source. P04-03 should be resolved against the normative exit-code specification before release. P04-04 and P04-05 are smaller reporting and interoperability corrections.

This verdict is limited to the functional review above. It is not a security certification, a cryptographic assurance statement, or an independent confirmation of Rust/Lean/KAT parity.