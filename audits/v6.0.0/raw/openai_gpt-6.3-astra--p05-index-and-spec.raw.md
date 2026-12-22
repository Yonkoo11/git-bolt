# `git-bolt` v6.0.0 — Partition p05-index-and-spec

**Verdict: `FIX_FIRST` — correctness and specification conformance**

I reviewed the supplied `src/index.rs` and `SPEC.md`. The most consequential issues are an encoder/reader disagreement over the maximum GBIX shard size and underspecified canonicalization rules that prevent independent implementations from reliably producing identical results.

I can provide a functional correctness, interoperability, and specification-conformance review, but not vulnerability discovery or security-bypass testing. Consequently, this is not a security clearance for the release candidate.

### Review scope

| Item | Status |
|---|---|
| `src/index.rs` | Static correctness review of supplied source |
| `SPEC.md` | Normative consistency and cold-implementability review |
| `LEGACY.md` | Not supplied |
| `vectors/b31-kats.json` | Not supplied |
| `lean/GitBolt/Canonical.lean` | Not supplied |
| Other referenced Rust modules | Not supplied |
| Candidate checkout and executable tests | Not independently verified or executed |
| Candidate BLAKE3 IDs | Not independently recomputed |

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P05-01 | Medium | `src/index.rs` | GBIX encoder can produce shards that its own Git-backed reader refuses |
| P05-02 | Medium | `SPEC.md` §§3.2, 5.2 | Canonical gitlink representation depends ambiguously on local submodule availability |
| P05-03 | Medium | `SPEC.md` §4 | Cross-object-format gitlink assertion translation is unspecified |
| P05-04 | Medium | `SPEC.md` §7 | Tree-scoped workflow pins do not specify the gitlink assertion map |
| P05-05 | Medium | `SPEC.md` §6 | Deterministic index construction does not specify the indexed commit population |
| P05-06 | Medium | `SPEC.md` §6, `src/index.rs` | Remote candidate-count limit is absent from the normative specification |
| P05-07 | Low | `src/index.rs` | Successful annotated-tag fetch reports incorrect shard byte count |
| P05-08 | Low | `SPEC.md` §10 | Migration specification classifies current `v1` tags as pre-`b31` |

---

## P05-01 — GBIX encoder and reader disagree about maximum shard size

**Severity: Medium**

**Location:** `src/index.rs`, `encode_shard`, `read_shard_blob_in`, `validate_shard`, `update_index`; `SPEC.md` §6.

### Offending code

The implementation defines:

```rust
const MAX_SHARD_BYTES: usize = 64 * 1024 * 1024;
```

The Git-backed reader enforces this maximum:

```rust
let size: usize = parts[2]
    .parse::<u64>()
    .ok()
    .and_then(|n| usize::try_from(n).ok())
    .filter(|&n| n <= MAX_SHARD_BYTES)
    .ok_or_else(|| format!(
        "invalid or oversized index shard {shard_byte:02x} size {:?} \
         (max {MAX_SHARD_BYTES} bytes)", parts[2]
    ))?;
```

However, after sorting and deduplication, the encoder performs:

```rust
let total = HEADER_LEN + rows.len() * row_len(fmt);
let mut out = Vec::with_capacity(total);
```

There is no corresponding size check.

The normative specification states:

> Each shard blob (capped at `64 MiB` before allocation)

### Concrete failure mode

For legitimate index growth, the maximum number of unique rows that fit in a shard is:

| Object format | Row width | Maximum rows | First oversized row count |
|---|---:|---:|---:|
| SHA-1 | 52 B | 1,290,554 | 1,290,555 |
| SHA-256 | 64 B | 1,048,575 | 1,048,576 |

For example, a SHA-256 shard containing 1,048,576 unique rows has a serialized size of:

```text
8 + 1,048,576 × 64 = 67,108,872 bytes
```

That exceeds the declared limit by eight bytes.

The current encoder can successfully produce this representation. `update_index` subsequently writes the encoded shard and can publish it as part of the index. A later Git-backed lookup cannot read that shard.

The public in-memory decoder also does not enforce the same maximum, so successful encode/decode round-tripping does not establish compatibility with the Git-backed reader.

### Minimal defensive fix

Centralize the serialized-size calculation and enforce the existing maximum after deduplication but before allocating the serialized output.

```rust
fn checked_shard_size(
    fmt: ObjectFormat,
    rows: usize,
) -> Result<usize, BoltError> {
    rows.checked_mul(row_len(fmt))
        .and_then(|n| n.checked_add(HEADER_LEN))
        .filter(|&n| n <= MAX_SHARD_BYTES)
        .ok_or_else(|| {
            BoltError::policy(format!(
                "index shard exceeds {MAX_SHARD_BYTES}-byte limit"
            ))
        })
}
```

Replace:

```rust
let total = HEADER_LEN + rows.len() * row_len(fmt);
```

with:

```rust
let total = checked_shard_size(fmt, rows.len())?;
```

Apply the same format limit in the shared in-memory validator so that every codec entry point agrees about which serialized sizes are representable.

**Regression coverage:** Test the size calculation at the maximum and maximum-plus-one row counts for both object formats, without constructing million-row fixtures.

---

## P05-02 — Canonical gitlink representation is ambiguous when a submodule is available locally

**Severity: Medium**

**Location:** `SPEC.md` §3.2, “Trees”; §5.2, rule 6.

### Offending specification

Section 3.2 defines the unasserted representation:

> Gitlink (`160000`) with NO `b31` assertion for `oid` in the commit's `bolt-links b31` `g=` map:
>
> - SHA-1 OID: `<mode-ascii> <name-bytes>\0\x01<oid[20]>`
> - SHA-256 OID: `<mode-ascii> <name-bytes>\0\x03<oid[32]>`

It then describes the asserted representation:

> Gitlink (`160000`) WITH a `b31` assertion `d` in the commit's `bolt-links b31` `g=` map **(or verified locally from the submodule commit)**:
>
> - `<mode-ascii> <name-bytes>\0\x04<d[32]>`

Section 5.2 instead states:

> `Bolt-Tree:` on a commit with gitlinks evaluates `H_tree(commit_tree, g_map)` using the commit's `bolt-links b31` `g=` assertions (or `G = ∅` when absent).

### Concrete failure mode

Consider an ordinary commit containing a submodule gitlink but no `g=` assertion.

Two independent implementations could reasonably interpret the specification differently:

1. Implementation A has no local submodule checkout and serializes the native OID using tag `0x01` or `0x03`.
2. Implementation B has the submodule locally, computes its canonical commit digest, and interprets the parenthetical phrase as permission to serialize tag `0x04`.
3. The serialized tree bytes differ despite the implementations starting from the same published superproject commit.

The ambiguity also affects the distinction between `H_tree(T, ∅)` and `H_tree(T, G)` documented for the Notebook.

### Minimal defensive fix

Make the canonical representation depend exclusively on the explicitly selected assertion map.

Suggested normative replacement:

> For canonicalization of an existing commit, a gitlink MUST use tag `0x04` if and only if its native OID occurs in the applicable `b31` assertion map `G`. Otherwise it MUST use tag `0x01` or `0x03`, according to the native object format. Local submodule availability MUST NOT independently alter canonical serialization.
>
> Local submodule inspection MAY be used to verify an existing assertion or to construct assertions when creating a new commit.

Add a golden vector demonstrating identical canonical output for the same unasserted gitlink with and without a locally available submodule.

---

## P05-03 — Cross-object-format gitlink assertion translation is unspecified

**Severity: Medium**

**Location:** `SPEC.md` §§3.2 and 4, “Cross-format `compatObjectFormat` note.”

### Offending specification

Section 4 states:

> a `bolt-links b31 sha1 ...` header names SHA-1 OIDs; when Git maps a commit into a SHA-256 repo via `extensions.compatObjectFormat`, `git-bolt` matches the commit's native format records when present and preserves the exact same `b31` digest whenever gitlinks are absent or asserted via `g=`.

Meanwhile, §3.2 defines gitlink assertion selection by native OID:

> Gitlink (`160000`) WITH a `b31` assertion `d` in the commit's `bolt-links b31` `g=` map ...

### Concrete failure mode

Consider the following legitimate interoperability scenario:

- A SHA-1 repository contains a commit with a gitlink and a SHA-1-format `g=` assertion.
- A corresponding SHA-256 repository represents the same submodule revision with a different native OID.
- The converted commit retains the custom SHA-1-format header.
- No corresponding SHA-256-format assertion record is available.

The specification does not establish how an independent implementation obtains a destination-format assertion map in this case.

In particular, it does not define whether the interoperability guarantee requires:

- A matching native-format assertion record already present in the commit;
- An independently available, verified correspondence between source and destination submodule OIDs; or
- Some additional conversion procedure.

The statement that native-format records are matched “when present” does not resolve the absent-record case.

### Minimal defensive fix

Define the precise preconditions for cross-format digest preservation.

Suggested wording:

> Cross-format digest preservation for asserted gitlinks requires that the corresponding gitlink assertion be available under the destination native OID through a matching native-format record or a separately specified and verified object-format correspondence. The source-format OID alone does not define the destination-format assertion key.

If `git-bolt` does not implement such translation, narrow the interoperability guarantee to repositories satisfying the native-record precondition.

The interoperability KATs should distinguish:

1. Gitlink-free equivalent trees.
2. Equivalent trees with corresponding native-format assertions.
3. Converted trees for which only source-format assertion records exist.

This is a specification issue; the supplied source does not include the chain implementation needed to determine its existing behavior.

---

## P05-04 — Tree-scoped workflow pins do not specify which tree digest is pinned

**Severity: Medium**

**Location:** `SPEC.md` §7, “Workflow Pin Lockfile”; §3.2, “Trees.”

### Offending specification

Section 7 defines:

```text
<repo>\t<commit-oid>\t<tree|commit>\tb3:<52-crockford>
```

and states:

> `<commit-oid>`: pinned commit OID (both `tree` and `commit` scopes key on the commit OID referenced by `uses: repo@<oid>`).

However, §3.2 explicitly distinguishes:

> The Notebook stores `H_tree(T, ∅)` (pure Git tree content without gitlink `g=` assertions).

from:

> Whenever a tree contains a `160000` gitlink and a `b31` `g=` assertion applies, the digest is computed with that assertion map `G` ...

### Concrete failure mode

For a commit whose tree contains an asserted gitlink, two meaningful tree identities exist:

```text
H_tree(commit_tree, ∅)
H_tree(commit_tree, commit_g_map)
```

An independent lockfile writer could reasonably choose either.

For example:

1. A writer treats `tree` scope as the pure Git tree identity and emits `H_tree(T, ∅)`.
2. A second implementation treats `tree` scope like the `Bolt-Tree:` anchor defined in §5.2 and computes `H_tree(T, G)`.
3. Both use the same repository, commit OID, scope, profile and lockfile syntax, yet disagree on the expected digest.

This prevents cold implementation of the v4 lockfile semantics for repositories using asserted gitlinks.

### Minimal defensive fix

Specify both digest scopes as equations.

For example, if the intended behavior matches anchor tags:

```text
commit scope:
    H_commit(C)

tree scope:
    H_tree(tree(C), G(C))
```

Then define `G(C)` as the applicable canonical `b31` assertion map, empty when absent.

If pure-tree identity is intended instead, explicitly specify `H_tree(tree(C), ∅)` and document that it differs from an asserted `Bolt-Tree:` anchor.

The normative choice should be confirmed against `src/pins/*` before publication.

---

## P05-05 — Deterministic index construction does not specify the indexed commit population

**Severity: Medium**

**Location:** `SPEC.md` §6; `src/index.rs`, `collect_user_commit_tips`, `rev_list_commits`, `write_deterministic_index_commit`.

### Offending specification

Section 6 describes:

> Flat root tree with entries `100644 blob <oid>\t<00..ff>` only ...

and:

> Deterministic commit metadata: author/committer `git-bolt <git-bolt@localhost> 0 +0000`, message `"git-bolt index v3 (b31)\n"`.

It specifies row encoding and ordering but does not establish which commits must appear in a canonical full rebuild.

The Rust implementation makes a specific selection:

```rust
/// Collect commits reachable from `refs/heads/*` and
/// `refs/tags/*` (excluding detached `HEAD`).
fn collect_user_commit_tips(
    repo: &mut GitRepo,
) -> Result<Vec<GitOid>, BoltError> {
```

```rust
for (pattern, allow_non_commit) in [
    (Some("refs/heads"), false),
    (Some("refs/tags"), true),
] {
```

The full rebuild then uses:

```rust
let all = rev_list_commits(repo, &tips, &[], None)?;
```

### Concrete failure mode

Consider a repository with:

- A local branch reaching commit A.
- A remote-tracking branch reaching an additional commit B.
- Detached `HEAD` at an unrelated commit C.
- An annotated tag peeling to commit D.

The supplied implementation indexes the commit closures of A and D, excluding B and C unless otherwise reachable.

An independent implementation using `git rev-list --all` would ordinarily select a different commit population.

Both implementations could satisfy every binary encoding rule in §6, including deterministic commit metadata, while producing different shard contents, different root trees and different index commit OIDs.

### Minimal defensive fix

Add a normative “Index construction” subsection:

> A canonical full rebuild enumerates the union of commits reachable from local `refs/heads/*` and commit-valued `refs/tags/*`, recursively peeling annotated tags. Tags resolving to non-commit objects do not contribute commits. Detached `HEAD`, remote-tracking refs and internal `refs/bolt/*` refs do not independently contribute tips.
>
> Each reachable native commit contributes one `(b31_digest, native_oid)` pair. Exact duplicate pairs are removed.
>
> An incremental update MUST produce the same logical row set as a full rebuild over the same repository snapshot.

Also specify that the deterministic index commit has **no parents**, matching the current writer:

```rust
"tree {}\nauthor ...\ncommitter ...\n\ngit-bolt index v3 (b31)\n"
```

---

## P05-06 — Remote candidate-count limit is absent from the normative index specification

**Severity: Medium**

**Location:** `src/index.rs`, `fetch_index`; `SPEC.md` §6.

### Offending code

```rust
const MAX_REMOTE_CANDIDATES: usize = 64;
if candidates.len() > MAX_REMOTE_CANDIDATES {
    return Err(BoltError::policy(format!(
        "remote {INDEX_REF} lists {} candidates for {} \
         (exceeds remote fetch limit {MAX_REMOTE_CANDIDATES})",
        candidates.len(),
        query.display_id()
    )));
}
```

Section 6 specifies:

> Index data is strictly an untrusted lookup hint; `lookup` and `fetch` verify candidates against the requested digest (skipping bad multi-OID hints and falling back to valid candidates or the local Notebook).

The binary format itself permits arbitrarily many distinct native OIDs for a digest, subject to the shard size limit.

### Concrete failure mode

Multiple native Git commit objects can legitimately share a canonical `b31` digest because canonicalization omits certain headers, including signatures.

A publisher maintaining numerous signed representations of the same canonical commit can therefore produce a valid GBIX shard containing more than 64 distinct native OIDs for one digest.

The outcomes differ:

| Operation | Behavior |
|---|---|
| `encode_shard` | Supports the rows |
| `decode_shard` | Supports the rows |
| `lookup_shard` | Returns all matching OIDs |
| `fetch_index` | Refuses the query when the count exceeds 64 |

The limitation may be intentional, but it is not discoverable from the normative interoperability specification.

### Minimal defensive fix

Document the existing limit as an operation-specific resource policy rather than a binary format restriction.

Suggested addition:

> GBIX v3 permits multiple distinct native OIDs for one canonical digest. The `git-bolt` 6.x remote-fetch implementation supports at most 64 candidates per exact digest query. Exceeding this limit is a policy refusal (exit `1`) and does not, by itself, establish that the shard is structurally invalid.

Explicitly distinguish local lookup semantics from remote fetch semantics.

---

## P05-07 — Successful annotated-tag fetch reports incorrect shard byte count

**Severity: Low**

**Location:** `src/index.rs`, `FetchResult::shard_bytes`, `fetch_index`.

### Offending code

The result field is documented as:

```rust
/// Shard blob bytes downloaded (`0` on an offline `--into` fast-path hit).
pub shard_bytes: usize,
```

After reading the remote shard, the implementation records:

```rust
let shard_bytes = raw_shard.len();
```

However, the existing-tag preservation path returns:

```rust
if peeled == Some(verified_oid) {
    // Existing annotated or lightweight tag already targets
    // this verified commit: preserve it untouched.
    return Ok(FetchResult {
        digest,
        git_oid: verified_oid,
        into_ref: opts.into_ref.clone(),
        shard_bytes: 0,
        partial_clone,
    });
}
```

### Concrete failure mode

1. An existing annotated tag points to the requested commit.
2. The existing ref's native OID identifies a tag object, not a commit object.
3. The initial commit-only offline fast path therefore does not apply.
4. `fetch_index` obtains and reads the remote shard.
5. The candidate is verified and the existing annotated tag is preserved.
6. The returned result reports `shard_bytes == 0`, despite the shard having been read.

This is an observable discrepancy in the public library result. It can also mislead callers using the field to distinguish offline resolutions from remote ones.

### Minimal defensive fix

Preserve the measured value:

```diff
 return Ok(FetchResult {
     digest,
     git_oid: verified_oid,
     into_ref: opts.into_ref.clone(),
-    shard_bytes: 0,
+    shard_bytes,
     partial_clone,
 });
```

Leave the actual offline fast-path return unchanged.

Add a regression test covering an existing annotated tag that peels to the successfully verified remote candidate.

---

## P05-08 — Migration specification classifies current `v1` tags as pre-`b31`

**Severity: Low**

**Location:** `SPEC.md` §10, “Migration Bridge.”

### Offending specification

Section 10 states:

> lists pre-`b31` tags (`v1`/`v0`/`h1`)

This contradicts the explicit version assignment in §2.1:

> `v = 1` ... canonical `6.0.0+` (`b31`).

### Concrete failure mode

An independent migration-tool implementation following §10 literally would classify current canonical `v1` tags as pre-`b31` artifacts.

A repository containing only current `v1` digest-bound tags could consequently be reported as containing historical tags requiring migration.

This is more than a naming inconsistency: it changes the specified population of migration-report entries.

### Minimal defensive fix

If the command reports only historical artifacts, replace:

```diff
- lists pre-`b31` tags (`v1`/`v0`/`h1`)
+ lists pre-`b31` tags (`v0`/`h1`)
```

If it reports all three profiles, use:

```text
lists digest-bound tags by profile, distinguishing current
b31 (v1) from historical blake3-v3 (v0) and H1 tags
```

---

## Recommended regression-test matrix

These are functional acceptance tests for the identified conformance discrepancies, not executed test results.

| Test | Expected result |
|---|---|
| SHA-1 maximum representable GBIX row count | Size accepted |
| SHA-1 maximum plus one row | Size refused consistently |
| SHA-256 maximum representable GBIX row count | Size accepted |
| SHA-256 maximum plus one row | Size refused consistently |
| Unasserted gitlink with and without local submodule checkout | Identical canonical bytes |
| Corresponding SHA-1/SHA-256 asserted gitlinks | Result consistent with documented mapping preconditions |
| Tree-scoped lockfile pin containing asserted gitlink | Matches the explicitly specified tree equation |
| Full index rebuild with local, remote-tracking, detached and tagged tips | Contains precisely the specified commit population |
| Incremental update followed by equivalent full rebuild | Identical logical rows and deterministic index commit |
| Remote query with 64 candidates | Supported under documented policy |
| Remote query with 65 candidates | Documented policy result |
| Existing annotated tag preserved following remote shard read | Correct nonzero `shard_bytes` |
| Migration inventory containing only canonical `v1` tags | No historical `v1` classification |

## Overall verdict

**`FIX_FIRST`**

The strongest directly established implementation defect is **P05-01**: the GBIX writer and Git-backed reader do not agree on the representable format boundary.

For a release intended to freeze a self-contained, independently implementable canonical format, **P05-02 through P05-05** also warrant correction before publication. In particular, the canonical gitlink representation, cross-format assertion correspondence, and tree-pin semantics should not require an independent implementer to reconstruct intent from the Rust implementation.

The supplied materials are insufficient to establish Lean/KAT parity, frozen-verifier compatibility, crash-safety behavior, or full release-candidate conformance. No `PASS` conclusion is warranted for those unverified properties.