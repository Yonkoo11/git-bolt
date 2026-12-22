# git-bolt 6.0.0 — Migration Bridge review

**Verdict: FIX_FIRST**

The supplied Rust files establish a reasonably clear separation between canonical `b31`, frozen `H3`, and historical `H1`. In particular, using distinct digest types and dispatching through `CommitDigestPin` and `TreeDigestPin` is a sound migration design.

However, the implementation has observable compatibility inconsistencies, reporting defects, and significant performance regressions in the frozen verification path.

I can review functional correctness, interoperability, specification consistency, and maintainability, but not conduct vulnerability discovery or provide security-exploit reproducers. Accordingly, this is a **bounded, static correctness review**, not a security certification.

I have not compiled or executed the repository. Line references correspond to the supplied source listings.

## 1. Executive summary

| ID | Severity | Finding | Confidence |
|---|---|---|---|
| F01 | MEDIUM | Frozen H3 batch verification defeats shared-session complexity guarantees | Confirmed |
| F02 | MEDIUM | Frozen verifier retains the entire history's raw commit bodies in memory | Confirmed |
| F03 | MEDIUM | Genuine root commits listed as shallow grafts receive inconsistent verification treatment | Confirmed |
| F04 | MEDIUM | Per-tip commit counts depend on session cache history | Confirmed |
| F05 | LOW | Canonical `b31` error diagnostics emit the wrong user-facing digest prefix | Confirmed |
| F06 | LOW | Missing canonical measurements are misleadingly attributed exclusively to shallow history | Confirmed |
| F07 | LOW | Public API documentation contradicts the Migration Bridge wire format | Confirmed |
| F08 | LOW | Frozen verifier exposes a permanently false shallow-boundary result field | Confirmed |

There are also unresolved compatibility questions concerning strict verification of frozen-only commits, stock Git compatibility object formats, and migration behavior. These cannot be settled from the supplied partition.

---

# 2. Detailed findings

## F01 — MEDIUM — Frozen H3 batch verification defeats shared-session complexity guarantees

**Locations**

- `src/anchor.rs:706–719`
- `src/anchor.rs:956–1008`
- `src/chain/verify.rs:254–267`
- `src/chain/verify.rs:690–705`
- `src/chain/legacy_v3.rs:134–143`

### Evidence

The batch verifier explicitly promises:

```rust
/// Verify tags matching `filter` (`All`, `Anchored`, or `DigestBoundOnly`) using a shared
/// `VerifySession` (O(tags + commits)), optionally capturing disagreeing raw object bytes into
```

But frozen commit verification invokes:

```rust
let frozen = verify_commit_v3_frozen(
    repo, &ctx, &commit_oid, opts.allow_shallow
)
```

Every invocation constructs independent verification state:

```rust
let mut cache = DigestCache::memory_only();
let mut stack: Vec<(GitOid, bool)> = vec![(*tip, false)];
let mut visited = HashSet::new();
let mut active = HashSet::new();
let mut order: Vec<GitOid> = Vec::new();
```

Frozen tree verification similarly creates its own cache.

The shared `VerifySession` does not eliminate repeated frozen-history computation.

### User-visible consequence

A repository with many legitimate 5.0/5.1 release tags sharing substantial ancestry can experience dramatically slower verification after upgrading to the Migration Bridge.

For a linear history of \(N\) commits with a frozen tag on each commit, the frozen verifier can perform approximately:

\[
1+2+\cdots+N=\frac{N(N+1)}{2}
\]

commit visits, independently of the modern shared session.

The advertised linear batch-verification complexity therefore does not hold for frozen anchors.

### Regression test

Create a normal linear repository with frozen release anchors at successive revisions. Instrument commit-object reads during batch verification and compare them with equivalent canonical `b31` anchors.

Assert that repeated frozen verification reuses previously completed frozen computations.

### Minimal root-cause fix

Introduce a separate, session-scoped, **memory-only frozen verification cache**.

Keep its typed digest measurements and verification state separate from the canonical `b31` Frontier.

At minimum, share:

- Frozen commit computations.
- Frozen tree computations.
- Completed ancestry traversal state.

Do not persist frozen computations into the modern Frontier merely to obtain reuse.

---

## F02 — MEDIUM — Frozen verifier retains the entire history's raw commit bodies in memory

**Locations**

- `src/chain/legacy_v3.rs:137–143`
- `src/chain/legacy_v3.rs:157–174`
- `src/chain/legacy_v3.rs:183–186`
- `src/chain/verify/walk.rs:15–49`

### Evidence

The frozen verifier allocates:

```rust
let mut raw_map: HashMap<GitOid, Vec<u8>> = HashMap::new();
```

It retains every visited raw commit:

```rust
let parsed = parse_historical(raw.clone(), repo.object_format)?;
```

```rust
raw_map.insert(oid, raw);
```

Only after the entire graph traversal finishes does it begin consuming those raw bodies:

```rust
for oid in order {
    let (tree_oid, parents, recs, legacy_map) =
        parsed_parents_map.remove(&oid).expect("post-order entry present");
    let raw = raw_map.remove(&oid).expect("raw commit present");
```

By contrast, the modern walker explicitly implements a retained-body budget:

```rust
// Bound retained bodies across *all* pending frames. Re-read and compare the
// exact object on the way back up if a deep history would exceed the budget.
```

### User-visible consequence

Frozen verification has peak raw-body storage proportional to the entire reachable history's aggregate commit-body size.

For illustration:

| History | Average commit body | Raw body storage alone |
|---|---:|---:|
| 100,000 commits | 1 KiB | ~98 MiB |
| 500,000 commits | 2 KiB | ~977 MiB |
| 1,000,000 commits | 2 KiB | ~1.91 GiB |

These figures exclude parsed records, parent vectors, maps, tree caches, and allocator overhead.

The discrepancy is particularly relevant for repositories with signed commits and long-running project histories.

### Regression test

Measure peak resident memory while verifying equivalent frozen and canonical release anchors on an ordinary large repository.

The frozen verifier should not require retaining every historical commit body simultaneously.

### Minimal root-cause fix

Reuse the bounded pending-body abstraction from the modern walker.

A meaningful simplification would be to extract the existing `Body` implementation into a shared internal module and use it in both traversal engines.

Preserve frozen canonicalization independently; share only traversal and bounded-storage machinery.

---

## F03 — MEDIUM — Genuine root commits listed as shallow grafts receive inconsistent treatment

**Locations**

- `src/chain/verify/walk.rs:90–97`
- `src/chain/verify/walk.rs:168–173`
- `src/chain/verify/walk.rs:306`
- `src/chain/verify.rs:508–517`
- `src/chain/legacy_v3.rs:163–167`

### Evidence

The modern walker records a shallow graft in ancestry coverage regardless of whether it actually cuts any parent edges:

```rust
if graft {
    if info.is_some() {
        merged_grafts.get_or_insert_with(BTreeSet::new).insert(oid);
    }
    if !parents.is_empty() {
        blocked = Some(oid);
    }
}
```

A genuine root has zero parents. Its canonical measurement can therefore still be computed:

```rust
if let Some(i) = &mut info
    && let Some(tree) = i.links.tree_digest()
    && b31_parents.len() == parents.len()
{
    i.links.digest = Some(
        ctx.hash_commit_b31(
            &build_canonical_commit_b31(&tree, &b31_parents, &raw)
        )
    );
}
```

Nevertheless, the dedicated canonical commit API rejects any reported graft:

```rust
if report.shallow_boundary_hit() {
    return Err(ChainError::shallow_boundary(...));
}
```

Meanwhile, the frozen implementation distinguishes a genuine root from a truncated commit:

```rust
if is_graft && !parsed.parents.is_empty() {
    return Err(ChainError::shallow_boundary(...));
}
```

### User-visible consequence

When Git's shallow metadata includes a genuine parentless root, the APIs disagree about whether the complete history is available.

This is a meaningful interoperability edge case because Git's shallow metadata and the actual presence of omitted parent edges are not identical concepts.

### Regression test

Exercise both digest profiles using a valid parentless root that is present in Git's shallow metadata.

Compare:

- The reported ancestry coverage.
- The canonical commit measurement API.
- The frozen commit measurement API.
- Verification of a legitimate release anchor.

The expected behavior should be specified consistently.

### Minimal root-cause fix

Define two separate concepts:

1. A commit is listed in the repository's shallow metadata.
2. Traversal actually omitted one or more parent edges.

Apply the chosen full-history verification policy consistently across all APIs.

If the project intentionally rejects every shallow-marked repository regardless of available history, document that policy and apply it uniformly instead.

---

## F04 — MEDIUM — Per-tip commit counts depend on session cache history

**Locations**

- `src/chain/verify.rs:93–106`
- `src/chain/verify.rs:228–234`
- `src/chain/verify.rs:427–433`
- `src/chain/verify/walk.rs:216–223`
- `src/chain/verify/walk.rs:266–279`

### Evidence

A complete cache hit receives synthetic counts:

```rust
let counts = if scratch.done.is_empty() {
    if info.status == CommitmentStatus::Verified {
        (1, 0)
    } else {
        (0, 1)
    }
} else {
    (scratch.carrying_commits, scratch.plain_commits)
};
```

During traversal, the counters are incremented only for commits completed in the current scratch state:

```rust
if !scratch.done.contains_key(&oid) {
    if i.status == CommitmentStatus::Verified {
        scratch.carrying_commits += 1;
    } else {
        scratch.plain_commits += 1;
    }
}
```

Previously memoized commits are skipped.

### Concrete example

Consider a normal three-commit history containing only plain commits:

```text
A ── B ── C
```

The reported `plain_commits` for `C` can differ depending on inspection order:

| Operation | Reported `plain_commits` |
|---|---:|
| Inspect `C` in a fresh session | 3 |
| Inspect `C` again in the same session | 1 |
| Inspect `B`, then inspect `C` | 1 |

The reachable history of `C` has not changed.

### Why this matters

The public report presents these as ordinary commit counts:

```rust
pub carrying_commits: usize,
pub plain_commits: usize,
```

There is no field-level documentation identifying them as newly performed work, cache misses, or traversal-local statistics.

Moreover, the complete-cache-hit case reports one, so the values are not literally counts of newly processed commits either.

### Minimal root-cause fix

Decide which semantics the public API promises.

**Option A — Per-tip reachable counts**

Implement exact unique-commit counts, accounting for shared ancestry in merges.

**Option B — Work statistics**

Rename and document the fields as work performed during this inspection, and report zero newly processed commits for complete cache hits.

Option B is substantially simpler and avoids imposing additional graph-accounting costs on the shared walker.

Do not attempt to implement exact unique ancestry counts merely by summing parent counts; that double-counts merge ancestry.

---

## F05 — LOW — Canonical `b31` error diagnostics emit the wrong user-facing prefix

**Locations**

- `src/anchor.rs:697–702`
- `src/anchor.rs:770–776`
- `src/anchor.rs:856–860`

### Evidence

The Migration Bridge requires:

```text
b3:<52-crockford>
```

for both frozen and canonical formats, with the trailing nibble selecting the interpretation.

However, the canonical mismatch diagnostic emits:

```rust
"tag {:?} Bolt-Commit: expected b31:{}, got b31:{}"
```

The publisher-anchor helpers also emit:

```rust
format!("b31:{}", b31.to_crockford())
```

and:

```rust
format!("b31:{}", exp_b31.to_crockford())
```

This contradicts the successful output implementation:

```rust
(Some(CommitDigestPin::B31(d)), _) =>
    format!("commit:b3:{}", d.to_crockford()),
```

### User-visible consequence

A user copying a digest directly from an error message obtains a representation different from the documented trailer format.

This is particularly confusing during migration because users may infer that `b31:` is a new accepted textual algorithm token.

### Minimal root-cause fix

Replace handwritten user-facing `b31:` formatting with the existing typed display implementation.

For example, consistently use:

```rust
CommitDigestPin::B31(actual).display()
```

or the corresponding tree-pin display helper.

Retain `b31` as the internal profile identifier where useful, but not as an alternative wire-format prefix.

### Regression test

Ensure all public digest-emitting diagnostics use:

- `b3:` for canonical `b31`.
- `b3:` for frozen `H3`.
- `blake3:` for historical `H1`.

---

## F06 — LOW — Missing canonical measurements are misleadingly attributed exclusively to shallow history

**Location**

`src/chain/verify.rs:677–681`

### Evidence

The ref verification path reports:

```rust
cannot verify full-history pin b3:{} (shallow history)
```

whenever the canonical measurement is unavailable.

However, the dedicated measurement function elsewhere in the same file already acknowledges another possible reason:

```rust
b31 unavailable for {} (shallow history or ambiguous gitlink context)
```

And the walker explicitly represents:

```rust
SelectedTreeMap::Ambiguous => TreeCoverage::Ambiguous,
```

### User-visible consequence

A user receiving the first diagnostic may unnecessarily fetch additional history even when the unavailable measurement is unrelated to shallow cloning.

This introduces avoidable operational confusion, particularly in repositories with submodules.

### Minimal root-cause fix

Use a common canonical-measurement error constructor.

Prefer distinguishing known unavailable-measurement causes. At minimum, avoid asserting a specific cause that has not been established.

For example:

```text
Cannot verify full-history pin: canonical b31 measurement unavailable
(shallow history or ambiguous gitlink context).
```

---

## F07 — LOW — Public API documentation contradicts the Migration Bridge wire format

**Location**

Multiple locations in `src/anchor.rs` and `src/chain/verify.rs`.

These are not merely cosmetic comments. They appear on public APIs that external engineers may use when implementing interoperable tooling.

### A. Incorrect digest-bound name

`src/anchor.rs:30`

```rust
/// Validate a tag name or digest-bound tag prefix (`<prefix>` in `<prefix>+b31-<52-crockford>`).
```

`src/anchor.rs:162–163`

```rust
/// and format `<prefix>+b31-<52-crockford>` using canonical `b31`.
```

Actual implementation:

```rust
let tag = format!("{prefix}+b3-{}", b31.to_crockford());
```

**Correction:** Document `+b3-`, not `+b31-`.

### B. Incorrect `digest_name` behavior

`src/anchor.rs:72–73`

```rust
/// Append `+blake3-<64-hex>` to the tag name (false keeps plain `<name>`).
pub digest_name: bool,
```

Actual implementation:

```rust
let tag_name = if opts.digest_name {
    format!("{name}+b3-{dig_s}")
} else {
    name.to_owned()
};
```

**Correction:** Document canonical `+b3-<52>` with version nibble 1.

### C. Incomplete filter documentation

`src/anchor.rs:91–94`

```rust
/// Verify every tag carrying `+blake3-`, `Bolt-Tree:`, or `Bolt-Commit:` (skip plain tags).
Anchored,
/// Verify only tags carrying a `+blake3-<64-hex>` suffix in their refname.
DigestBoundOnly,
```

The implementation uses typed pin extraction, rather than exclusively checking historical hexadecimal suffixes.

**Correction:** Explicitly list both current/frozen `+b3-` and historical `+blake3-`.

### D. Incorrect canonical-profile documentation

`src/chain/verify.rs:655–658`

```rust
/// Verify a ref's commit target in `session`, enforcing either a canonical v5 H3 pin
```

The implementation actually dispatches among all three profiles:

```rust
CommitDigestPin::B31(...)
CommitDigestPin::H3(...)
CommitDigestPin::LegacyH1(...)
```

**Correction:** Describe canonical `b31` as the default, frozen `H3` as read-only compatibility, and historical `H1` as legacy compatibility.

### Minimal root-cause fix

Adopt one terminology table for public documentation:

| Internal profile | User-facing digest | Refname suffix | Write policy |
|---|---|---|---|
| `B31` | `b3:<52>` ending `1`/`h` | `+b3-<52>` | Canonical |
| `H3` | `b3:<52>` ending `0`/`g` | `+b3-<52>` | Read-only |
| `LegacyH1` | `blake3:<64-hex>` | `+blake3-<64-hex>` | Read-only |

Use this terminology consistently in Rustdoc, CLI help, diagnostics, and migration documentation.

---

## F08 — LOW — Frozen verifier exposes a permanently false shallow-boundary result field

**Locations**

- `src/chain/legacy_v3.rs:121–129`
- `src/chain/legacy_v3.rs:143`
- `src/chain/legacy_v3.rs:163–167`
- `src/chain/legacy_v3.rs:237–238`

### Evidence

The public result contains:

```rust
pub shallow_boundary_hit: bool,
```

But the implementation initializes:

```rust
let shallow_hit = false;
```

The variable is immutable.

When a shallow boundary actually truncates ancestry, the function returns an error:

```rust
if is_graft && !parsed.parents.is_empty() {
    let _ = shallow_hit;
    return Err(ChainError::shallow_boundary(...));
}
```

Successful verification subsequently returns:

```rust
Ok(FrozenV3Result {
    digest,
    tree,
    shallow_boundary_hit: shallow_hit,
    has_v3_records,
    verified
})
```

Consequently:

```rust
result.shallow_boundary_hit == false
```

is an invariant of every successful result.

The statement:

```rust
let _ = shallow_hit;
```

has no meaningful effect.

### Minimal root-cause fix

If frozen verification requires complete ancestry, remove the field and document that incomplete ancestry produces a typed error.

If maintaining source compatibility is necessary, document and deprecate the field rather than presenting it as meaningful coverage information.

Do not introduce partial frozen measurements solely to justify retaining an unused field.

---

# 3. Compatibility questions that remain unresolved

The following are important release-qualification questions, but the supplied files do not provide enough evidence to classify them as confirmed defects.

## 3.1 Strict verification of frozen-only 5.x commits

**Relevant locations**

- `src/anchor.rs:687–706`
- `src/chain/verify/walk.rs:346–360`
- `src/chain/legacy_v3.rs:207–234`

The anchor verification path performs:

```rust
if require_carrying {
    let _ = report.require_verified().map_err(BoltError::policy)?;
}
```

before dispatching to the frozen verifier.

The frozen verifier independently computes:

```rust
let verified = current_ok && !recs.is_empty();
```

Whether an authentic 5.x-only carrying commit is recognized by the initial inspection depends on parsing and link-classification behavior that is not supplied.

A release compatibility test should explicitly establish the expected result for:

| Fixture | Expected behavior requiring specification |
|---|---|
| Plain commit with canonical anchor | Normal verification |
| Frozen-only 5.0 carrying commit | Normal and strict verification |
| Frozen-only 5.1 carrying commit | Normal and strict verification |
| Historical H1 carrying commit | Normal and strict verification |
| Canonical b31 carrying commit | Normal and strict verification |
| Legitimately migrated release history | Preservation of documented compatibility |

**Required additional sources:** `src/chain/parse.rs`, `src/chain/links.rs`, and the strict-verification specification.

## 3.2 Stock Git `extensions.compatObjectFormat`

The supplied code is aware of primary object formats:

```rust
ObjectFormat
GitOid
ensure_oid_matches_repo(...)
```

That is necessary but insufficient evidence of compatibility with Git's dual-object-format machinery.

The object-store adapters, Git command wrappers, OID translation implementation, and canonicalization routines are not present.

The compatibility matrix should include the following configurations where supported by the installed stock Git version:

| Primary format | Compatibility format |
|---|---|
| SHA-1 | None |
| SHA-256 | None |
| SHA-1 | SHA-256 |
| SHA-256 | SHA-1 |

Each supported configuration should exercise ordinary operations involving:

- Commit, tree, and blob reads.
- Annotated and signed release tags.
- Lightweight digest-bound tags.
- Merge commits.
- Submodules.
- Frozen release-anchor verification.
- Canonical anchor creation and read-back.

I cannot certify dual-format interoperability from this partition.

## 3.3 Version-nibble encoding and decoding

The anchor code delegates the essential wire-format logic:

```rust
decode_b3_commit_pin(...)
decode_b3_tree_pin(...)
to_crockford_32(...)
```

The supplied test does establish an intended distinction between version-0 and version-1 encodings, but it does not include the encoding implementation itself.

The following remain unverified:

- Exact bit packing of the final character.
- Preservation of all 256 digest bits.
- Canonical Crockford alphabet handling.
- Treatment of other version nibble values.
- Consistency between tree and commit decoders.
- Compatibility with independently generated known-answer vectors.

**Required additional sources:** `src/base32.rs`, `src/hex.rs`, canonical digest types, `SPEC.md`, and `vectors/b31-kats.json`.

## 3.4 Migration, persistent cache, WAL, and checksums

No implementation of the migration command or persistent storage format was supplied.

Accordingly, no conclusion can be drawn about:

- Migration correctness or preservation of existing release metadata.
- Migration idempotence.
- Interrupted migration recovery.
- Notebook v2 compatibility.
- Frontier persistence.
- WAL replay.
- Checksums.
- Persistent cache format transitions.

The presence of typed `Fact` construction in `verify.rs` is not sufficient to establish correctness of persistent serialization or recovery.

These areas should be marked **not reviewed**, rather than implicitly passed.

---

# 4. Positive implementation observations

Several architectural decisions are worth preserving.

### Typed digest profiles

The use of:

```rust
CommitDigestPin::B31
CommitDigestPin::H3
CommitDigestPin::LegacyH1
```

and corresponding tree-pin variants makes profile dispatch explicit.

This is preferable to passing an untyped 32-byte digest through every verification function and recovering its intended profile from surrounding context.

### Read-only frozen verification isolation

A dedicated frozen verifier helps preserve historical canonicalization semantics without unnecessarily coupling them to future canonical-profile changes.

The performance findings above should be addressed while retaining that separation.

### Shared modern traversal

The modern walker handles historical measurement, coverage inspection, and complete inspection through:

```rust
enum Demand {
    Historical,
    Coverage,
    Full,
}
```

This is a useful consolidation of graph traversal machinery.

### Explicit distinction between asserted and independently checked submodules

The public coverage type distinguishes:

```rust
legacy_gitlinks
asserted_blake3_gitlinks
verified_submodules
```

That distinction should remain visible throughout user-facing reporting.

### Typed verification outcomes

The separation of:

```rust
CommitmentStatus
ChainError
StoreError
BoltError
```

provides a reasonable foundation for distinguishing verification results, incomplete operations, and operational errors. Consistent documentation and diagnostic formatting would make that distinction more useful to downstream callers.

---

# 5. Recommended release gate

Before declaring the Migration Bridge ready, I would require at least the following functional regression coverage:

| Test | Release criterion |
|---|---|
| Frozen batch verification | Shared ancestry is not repeatedly recomputed for every tag |
| Frozen large-history verification | Bounded retained raw-body storage |
| Genuine shallow-marked root | Consistent documented behavior across profiles and APIs |
| Repeated session inspection | Stable, documented count semantics |
| Canonical diagnostic formatting | No unintended `b31:` or `+b31-` public wire representation |
| Frozen-only carrying commits | Explicitly documented strict-verification behavior |
| Stock Git object formats | Passing integration matrix for supported configurations |
| Independently generated known-answer vectors | Exact byte-for-byte agreement for each supported profile |
| Migration fixtures | Demonstrated preservation and repeatability of supported migrations |

---

# 6. Final verdict

**FIX_FIRST**

The Migration Bridge's typed profile separation is promising, but the frozen verification implementation currently has substantial scalability differences from the modern verification engine. Public reporting and digest-format inconsistencies also undermine the stated goal of making the transition transparent to existing users.

The supplied partition is insufficient to establish full specification conformance, migration correctness, or security readiness.

## Final findings, sorted by severity

1. **MEDIUM — F01:** Frozen H3 batch verification defeats shared-session complexity guarantees.
2. **MEDIUM — F02:** Frozen verification retains the entire reachable history's raw commit bodies.
3. **MEDIUM — F03:** Genuine shallow-marked roots receive inconsistent verification treatment.
4. **MEDIUM — F04:** Public per-tip commit counts depend on session cache history.
5. **LOW — F05:** Canonical mismatch diagnostics emit the unintended `b31:` prefix.
6. **LOW — F06:** Missing canonical measurements are misleadingly attributed exclusively to shallow history.
7. **LOW — F07:** Public API documentation contradicts the Migration Bridge wire format.
8. **LOW — F08:** Frozen verification exposes a shallow-boundary result field that is permanently false.

**Release recommendation: FIX_FIRST — resolve the confirmed correctness and compatibility findings, complete the missing interoperability coverage, and obtain a separate security review before release.**