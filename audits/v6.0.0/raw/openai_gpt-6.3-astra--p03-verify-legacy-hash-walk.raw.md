# Partition p03-verify-legacy-hash-walk

**Verdict: FIX_FIRST — functional correctness and specification conformance.**

I can review the supplied implementation for functional correctness, API behavior, resource accounting, and specification conformance. I can’t conduct targeted vulnerability discovery or develop security-bypass triggers against the release candidate.

This is a static source review of the four supplied files, not an executed test suite or a security certification of commit `6287c845680ca3a85563d9118d48251deb2eac78`.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P03-01 | Medium | `src/chain/hash.rs` | Structurally invalid trees are classified as stated-digest disagreements |
| P03-02 | Medium | `src/chain/legacy_v3.rs` | Frozen verifier does not implement its advertised bounded-RAM behavior |
| P03-03 | Low | `src/chain/verify.rs` | Per-tip commit counts change according to session cache state |
| P03-04 | Low | `src/chain/verify.rs` | Current-profile submodule API incorrectly identifies itself as frozen H3/v3 |

---

## P03-01 — Medium — Invalid tree structure classified as digest disagreement

**Location:** `src/chain/hash.rs`, `load_tree_frame()`

```rust
let entries = parse_git_tree_oid(&raw, repo.object_format)
    .map_err(ChainError::mismatch)?;
```

```rust
validate_sorted_unique(
    entries.iter().map(|e| (e.name.as_slice(), e.is_dir)),
    entries.len()
).map_err(ChainError::mismatch)?;
```

The accompanying comment explicitly confirms that this classification is intentional:

```rust
// Unconditionally pre-validate sort order and uniqueness (including in coverage-only trials)
// so malformed trees always surface `Mismatch` before resolving children.
```

The classification propagates through `src/chain/verify.rs`, `chain_err_to_status()`:

```rust
ChainErrorKind::Mismatch | ChainErrorKind::NotACommit =>
    Ok(CommitmentStatus::DigestMismatch { message: e.message }),
```

And subsequently through `verify_ref_commit_in_session()`:

```rust
if e.kind == ChainErrorKind::Mismatch {
    BoltError::stated_digest(format!("ref {safe_ref}: {}", e.message))
}
```

### Concrete failure mode

1. A verification operation encounters a structurally invalid Git tree, such as one whose entries violate the required ordering.
2. `validate_sorted_unique()` rejects the tree.
3. `load_tree_frame()` converts this structural validation error into `ChainErrorKind::Mismatch`.
4. The verification layer reports `CommitmentStatus::DigestMismatch`.
5. The ref-verification layer classifies the error as a stated-digest disagreement.

No comparison between a stated BLAKE3 digest and a computed BLAKE3 digest is required for this outcome.

This contradicts the supplied exit-code contract:

- **Exit 1:** invalid input or policy failure.
- **Exit 2:** stated-digest or Notebook disagreement.

The operation rejects the invalid tree, but reports the wrong reason and potentially the wrong exit code.

### Minimal defensive fix

Classify structural parsing and ordering failures as malformed input:

```rust
let entries = parse_git_tree_oid(&raw, repo.object_format)
    .map_err(ChainError::malformed)?;

validate_sorted_unique(
    entries.iter().map(|e| (e.name.as_slice(), e.is_dir)),
    entries.len(),
)
.map_err(ChainError::malformed)?;
```

Update the accompanying comment to describe the structural validation rather than promise `Mismatch`.

Apply the same error taxonomy consistently to structural validation elsewhere in `hash.rs`, including tag parsing:

```rust
let (next, decl_kind) =
    parse_tag_target_oid(&raw, repo.object_format)
        .map_err(ChainError::mismatch)?;
```

Reserve `Mismatch` for actual disagreement with a measurement or commitment where that classification is specified.

---

## P03-02 — Medium — Frozen v3 verifier does not enforce bounded RAM

**Location:** `src/chain/legacy_v3.rs`, `verify_commit_v3_frozen()`

```rust
let mut visited = HashSet::new();
let mut active = HashSet::new();
let mut order: Vec<GitOid> = Vec::new();

let mut meta_map: HashMap<
    GitOid,
    (
        GitOid,
        Vec<GitOid>,
        Vec<FrozenV3Record>,
        BTreeMap<GitOid, B3Digest>
    )
> = HashMap::new();
```

The first traversal retains metadata for every visited commit:

```rust
meta_map.insert(
    oid,
    (parsed.tree, parents.clone(), recs, legacy_map)
);
```

The measurement pass allocates additional history-wide collections:

```rust
let mut digests: HashMap<
    GitOid,
    (H3Digest, H3Digest, bool, bool)
> = HashMap::with_capacity(order.len());

let mut tree_digests: HashMap<GitOid, H3Digest> =
    HashMap::with_capacity(order.len());

let mut all_recs: Vec<(GitOid, Vec<FrozenV3Record>)> =
    Vec::with_capacity(order.len());

let mut observed_claims: HashMap<GitOid, H3Digest> =
    HashMap::new();
```

### Concrete failure mode

When verifying progressively larger ordinary repository histories, the frozen verifier retains progressively larger amounts of graph metadata.

At the transition between the traversal and measurement phases, it simultaneously holds:

- The visited commit set.
- The complete post-order list.
- Parsed per-commit metadata.
- Allocated commit-digest table capacity.
- Allocated tree-digest table capacity.
- Allocated reconciliation-record capacity.

The shown implementation contains no explicit aggregate metadata budget.

By contrast, the current-profile walker in `src/chain/verify/walk.rs` makes a deliberate attempt to bound retained commit bodies:

```rust
let mut room = MAX_METADATA_OBJECT_BYTES;
```

```rust
if let Some(left) = room.checked_sub(raw.capacity()) {
    *room = left;
    Self::Saved(raw)
} else {
    Self::Reload(hash_with_context_key(Self::CONTEXT, &raw))
}
```

The frozen implementation is memory-only, but **memory-only is not equivalent to bounded-memory**.

Its retained graph state scales with the number of commits, parent relationships, and parsed assertions. That does not satisfy the advertised bounded-RAM property if that property means a fixed aggregate working-memory ceiling.

### Minimal defensive fix

Introduce an explicit frozen-verifier metadata budget covering the retained graph collections, not merely individual Git object bodies.

At minimum:

1. Account for retained commit metadata and nested parent/assertion collections.
2. Use checked arithmetic for aggregate accounting.
3. Use fallible collection reservations where practical.
4. Return a typed incomplete/policy error when the documented budget cannot accommodate verification.
5. Preserve the memory-only requirement rather than introducing persistent temporary verification state.

If the intended guarantee is instead merely bounded individual-object size with history-proportional metadata, revise the release specification to state that accurately.

---

## P03-03 — Low — Per-tip commit counts depend on session cache state

**Location:** `src/chain/verify.rs`, `inspect_tip()`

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

Related location: `src/chain/verify/walk.rs`, `Pending::finish()`:

```rust
if !scratch.done.contains_key(&oid) {
    if i.status == CommitmentStatus::Verified {
        scratch.carrying_commits += 1;
    } else {
        scratch.plain_commits += 1;
    }
}
```

These values are exposed directly in the public report:

```rust
pub carrying_commits: usize,
pub plain_commits: usize,
```

### Concrete failure mode

Consider a repository containing two ordinary commits:

```text
A ← B
```

Neither commit carries a commitment, and all required objects are available.

Using a single newly created `VerifySession`:

1. Inspect `B`.
2. Both `A` and `B` are processed.
3. The resulting counts are ordinarily:

   ```text
   carrying_commits = 0
   plain_commits    = 2
   ```

4. Inspect `B` again using the same session.
5. The cached result satisfies the traversal without adding entries to `scratch.done`.
6. `inspect_tip()` substitutes the synthetic count:

   ```text
   carrying_commits = 0
   plain_commits    = 1
   ```

The repository, target OID, ancestry, and verification result have not changed.

The counts therefore describe neither a stable reachable-history total nor a strict count of newly performed verification work. A completely cached inspection would perform zero new commit measurements, not one.

### Minimal defensive fix

Define one consistent contract for the two public counters.

If they represent **work performed by this inspection**, remove the synthetic fallback:

```rust
let counts = (
    scratch.carrying_commits,
    scratch.plain_commits,
);
```

Document that a cached inspection may report zero newly processed commits.

If they represent **reachable-history totals**, preserve or reconstruct those totals independently of cache warmth. In that case, handle shared merge ancestry without double-counting.

The first option is the smaller implementation change, provided it matches the intended public API.

---

## P03-04 — Low — Current-profile submodule API incorrectly identifies itself as H3/v3

**Location:** `src/chain/verify.rs`, `verify_link_submodules_oid()`

```rust
/// Verify the submodules asserted in the H3 interpretation of the specified commit.
pub fn verify_link_submodules_oid(
```

Its error text likewise refers to v3:

```rust
TreeCoverage::NotMeasured | TreeCoverage::Ambiguous =>
    Err(ChainError::incomplete(
        "ambiguous v3 submodule context"
    )),
```

However, this function calls:

```rust
*submodules = verify_submodules_for_commit(
    repo,
    ctx,
    commit,
    *submodules,
    allow_shallow,
    true
)?;
```

The `true` argument selects the current-profile records:

```rust
let selected = if use_links {
    select_tree_map(&records, parsed.tree)
} else {
    SelectedTreeMap::None
};
```

And ultimately performs a `b31` measurement:

```rust
match verify_commit_b31_with_pin(
    &mut sub_repo,
    ctx,
    &gitlink_oid,
    allow_shallow
) {
```

### Concrete failure mode

A library integrator consulting the public function documentation is told that the function verifies the H3 interpretation of a commit.

The implementation instead operates on current-profile link records and invokes the `b31` verifier.

In the Migration Bridge release, H3 and `b31` are explicitly different, independently meaningful digest profiles. The documentation therefore advertises a materially different operation from the one implemented.

Additionally, a `TreeCoverage::NotMeasured` result is reported as an ambiguous v3 context even though no ambiguity need exist.

This is an API-conformance defect, not evidence that the underlying implementation computes a frozen digest as a current digest.

### Minimal defensive fix

Correct the public contract:

```rust
/// Verify checked-out submodules asserted by the selected
/// canonical `b31` bolt-links record.
```

Distinguish the two unavailable-coverage conditions:

```rust
TreeCoverage::NotMeasured => Err(
    ChainError::incomplete("b31 submodule context was not measured")
),
TreeCoverage::Ambiguous => Err(
    ChainError::incomplete("ambiguous b31 submodule context")
),
```

Also correct the adjacent public `SubmoduleCoverage` documentation:

```rust
/// Gitlink entries encoded with `0x02 || sub_b3` via superproject
/// `bolt-gitlink` header ...
pub asserted_blake3_gitlinks: usize,
```

That field is shared with the `b31` interpretation, whose asserted gitlinks use `0x04`, not exclusively historical `0x02`.

---

## File-by-file review coverage

| File | Functional review result |
|---|---|
| `src/chain/legacy_v3.rs` | P03-02: aggregate retained-memory contract |
| `src/chain/hash.rs` | P03-01: structural validation error classification |
| `src/chain/verify/walk.rs` | P03-03: scratch-local accounting contributes to inconsistent public counts |
| `src/chain/verify.rs` | P03-01, P03-03, P03-04: error propagation, reporting consistency, profile-specific API contract |

## Verification limitations

The supplied partition does not include several dependencies necessary to independently establish end-to-end specification conformance:

- `SPEC.md` and `LEGACY.md`
- `src/canonical.rs`
- `src/chain/links.rs`
- `src/chain/parse.rs`
- `src/chain/cache.rs`
- `src/chain/parallel.rs`
- `src/error.rs`
- `lean/GitBolt/Canonical.lean`
- `vectors/b31-kats.json`

Consequently, this review cannot certify Rust/Lean/KAT equivalence, exact CLI exit-code propagation beyond the shown mappings, complete resource behavior of the underlying cache, or the supplied candidate's two published digest values.

## Recommended release disposition

**FIX_FIRST**

Before signing off on functional conformance:

1. **Correct the malformed-input versus digest-disagreement classification.**
2. **Implement or accurately qualify the frozen verifier's bounded-memory guarantee.**
3. Define deterministic semantics for verification-report counters.
4. Correct the public distinction between `b31` and frozen H3 submodule verification.

The first two findings concern explicit release properties rather than cosmetic implementation preferences. The remaining two concern observable library behavior during the migration period.