# git-bolt 6.0.0 — Migration Bridge review

**Partition:** Rust source, `src/hooks/events.rs` and `src/main.rs`  
**Review method:** Static source inspection; no compilation or runtime tests performed.  
**Verdict: `FIX_FIRST` — functional and specification conformance.**

I can review functional correctness, CLI compatibility, migration behavior, and consistency with the format requirements you supplied. I can’t conduct a vulnerability hunt or provide security-bypass reproducers. Consequently, this is not a security clearance for the release.

There are several concrete user-visible defects in the supplied files. The most important are inconsistent public digest syntax, incomplete migration reporting, and inconsistent CLI dispatch for the new `--strict-b31` option.

The underlying canonicalization, Base32 codec, chain verification, Notebook implementation, and Git object access implementations are not included. Their correctness cannot be established from these callers alone.

Line references below are counted against the pasted source; function names and quoted expressions provide additional anchors.

---

# Findings

## 1. MEDIUM — `verify` help advertises a `b31:` syntax inconsistent with the Migration Bridge

**Location:** `src/main.rs:66–68, 792–837, 854–857`  
**Functions:** `subcommand_help`, `cmd_verify_history`  
**Confidence:** High

The general verification help advertises:

```text
--expect <b31:52|b3:52|blake3:64>
```

The invalid-positional-argument usage diagnostic repeats that syntax.

However, `cmd_verify_history` explicitly handles `blake3:` and otherwise strips only `b3:`:

```rust
let payload = raw.strip_prefix("b3:").unwrap_or(raw);
```

The canonical and frozen formats are then distinguished by `decode_b3_commit_pin`.

The dedicated history help already describes the intended syntax correctly:

```text
--expect <b3:52|blake3:64>
```

This contradicts the stated Migration Bridge requirement that the canonical format retain the `b3:` user-facing prefix.

**User-visible consequence:** An engineer following the general help receives different instructions from an engineer following the history-specific help.

**Reproducer:**

```sh
git bolt help verify
git bolt help verify history
git bolt help check
```

Compare their descriptions of `--expect`.

**Minimal fix:** Remove `b31:52` from the general help and usage diagnostic. Use one shared syntax constant so these descriptions cannot drift again.

```text
--expect <b3:52|blake3:64>
```

Add a short explanation:

```text
b3: accepts canonical b31 (v1) and frozen Dec 20 (v0)
digests; the final Crockford character identifies the version.
```

Do not introduce a new public `b31:` prefix merely to accommodate the erroneous help text.

---

## 2. MEDIUM — The `verify` compatibility dispatcher omits `--strict-b31`

**Location:** `src/main.rs:628–679, 838–848`  
**Functions:** `cmd_verify_all`, `cmd_verify_history`  
**Confidence:** High

The compatibility dispatcher recognizes history-specific options:

```rust
"--expect" | "--strict" | "--strict-v3" | "--verify-submodules" | "--all-refs" => {
```

But it omits `--strict-b31`.

The actual history parser supports the replacement:

```rust
"--strict-b31" => {
    strict_b31 = true;
    strict = true;
}
```

Consequently, the behavior of the compatibility command depends on argument ordering.

**Reproducer:**

```sh
git bolt verify --strict-b31 HEAD
git bolt verify HEAD --strict-b31
git bolt verify history --strict-b31 HEAD
```

The first invocation reaches the unknown-option branch in `cmd_verify_all`. The second reaches the history parser through the positional revision, and the third explicitly selects it.

This is an incomplete CLI migration from `--strict-v3` to `--strict-b31`.

**Minimal fix:**

```rust
"--expect"
| "--strict"
| "--strict-b31"
| "--strict-v3"
| "--verify-submodules"
| "--all-refs" => {
```

Retain `--strict-v3` in the dispatcher so users continue receiving the intentional migration diagnostic.

**Regression test:** Exercise both argument orders for every history option supported by the compatibility dispatcher.

---

## 3. MEDIUM — `migrate` promises pre-b31 tag reporting but implements no such reporting

**Location:** `src/main.rs:91–93, 1314–1395`  
**Functions:** `subcommand_help`, `cmd_migrate`  
**Confidence:** High

The migration help promises to:

> report any `.bolt/pins.lock` (v2/v3), `refs/bolt/index` (v2), or pre-b31 tags to upgrade before moving to git-bolt 7.0.0+.

The implementation performs:

1. Legacy Notebook loading.
2. Blob/tree observation merging.
3. Optional repository scanning.
4. Lockfile prefix inspection.
5. Index-ref presence inspection.
6. Legacy commit-count reporting.

There is no explicit pre-b31 tag inventory or tag-upgrade report in `cmd_migrate`.

The scan result is used only for aggregate object counts:

```rust
let scan = scan_repo_to_path(&mut repo, &target_path, true, false)?;
```

```rust
scan.commits_checked,
scan.trees_checked,
scan.blobs_checked,
scan.added
```

Nothing in the displayed migration reporting communicates which legacy tags need attention.

**User-visible consequence:** Someone using `migrate` as their documented 7.0 readiness checklist does not receive the promised tag inventory.

**Reproducer:** Run migration on a fixture repository containing a known frozen-v0 digest-bound tag and a canonical-v1 digest-bound tag. Inspect the migration summary for a profile-specific inventory.

**Minimal fix:** Add a read-only tag inventory to migration reporting, using the existing profile-aware tag parsing APIs rather than duplicating the digest decoder.

A useful summary would be:

```text
tags: 12 canonical b31, 3 frozen v3, 1 legacy h1
action: review 4 pre-b31 tags before upgrading to 7.0
```

If tag inventory is outside the intended scope of 6.0.0, remove the promise from the help text.

Existing signed tags should not be automatically rewritten merely to upgrade their digest representation.

---

## 4. MEDIUM — Migration cannot distinguish a missing explicit source directory from an empty Notebook

**Location:** `src/main.rs:1333–1342, 1356–1358`  
**Function:** `cmd_migrate`  
**Confidence:** High

The implementation uses:

```rust
let (legacy_nb, legacy_v2_files) = if legacy_path.exists() {
    Notebook::load_pre_b31_dir(&legacy_path)?
} else {
    (Notebook::default(), 0)
};
```

It later reports:

```rust
println!(
    "git-bolt migrate: no pre-b31 Notebook records found at {}",
    legacy_path.display()
);
```

An explicitly supplied nonexistent directory is consequently treated like a valid but empty source directory.

These are materially different migration outcomes:

- The user has no previous Notebook.
- The user supplied the wrong source path.
- The specified source exists but contains no records.

**Reproducer:**

```sh
git bolt migrate \
    --from ./nonexistent-legacy-notebook \
    --notebook ./new-notebook \
    --no-repo
```

The source-level behavior is to construct an empty Notebook and report no records found.

**Minimal fix:** Distinguish explicit source selection from default discovery.

```rust
let explicit_source = from_dir.is_some();
```

Use fallible metadata inspection and return a clear error when an explicitly selected source does not exist.

An absent automatically discovered default Notebook can reasonably remain a successful no-op.

**Expected diagnostic:**

```text
git-bolt: error: specified legacy Notebook directory does not exist: ...
```

---

## 5. MEDIUM — Migration reports index presence, not the promised index format version

**Location:** `src/main.rs:91–93, 1381–1386`  
**Function:** `cmd_migrate`  
**Confidence:** High

The help advertises reporting of the old v2 lookup index.

The implementation asks Git only whether the index ref resolves:

```rust
repo.run_output(["rev-parse", "--verify", "--quiet", INDEX_REF])
```

The resolved identifier is then discarded:

```rust
let _ = idx_oid;
```

The diagnostic is conditional:

```text
note: refs/bolt/index present; if built before 6.0.0,
run `git bolt index update --rebuild` for GBIX v3 (b31)
```

This is not an outright false assertion that the index is obsolete. However, it does not fulfill the documented format-specific inventory.

A freshly rebuilt GBIX v3 index receives the same migration note as a pre-b31 index.

**Reproducer:**

```sh
git bolt index update --rebuild
git bolt migrate .
```

Observe that the migration command still produces the generic index-version note when the index ref exists.

**Minimal fix:** Expose a read-only index-format inspection function and report the actual classification:

```text
index: GBIX v3 (b31), current
```

or:

```text
index: GBIX v2, rebuild recommended
```

An unrecognized or unreadable index should have its own diagnostic rather than being categorized by repository age.

---

## 6. MEDIUM — Explicit migration repository paths are incorrectly assumed to be worktree roots

**Location:** `src/main.rs:1364–1380`  
**Function:** `cmd_migrate`  
**Confidence:** High for the path-selection defect; runtime applicability depends on `GitRepo::open`.

After opening the repository:

```rust
let mut repo =
    GitRepo::open(repo_opt.as_deref()).map_err(BoltError::policy)?;
```

the implementation calculates the lockfile root from the supplied argument:

```rust
let root = repo_opt.clone().unwrap_or_else(repo_worktree_root);
```

That is not necessarily the worktree root of the repository just opened.

Other commands correctly obtain the root from the opened repository:

```rust
let root = repo.work_tree().unwrap_or_else(|| PathBuf::from("."));
```

If repository discovery accepts a path inside a worktree, migration can scan the repository successfully while looking for `.bolt/pins.lock` beneath the wrong directory.

**Functional fixture:**

```text
project/
├── .git/
├── .bolt/
│   └── pins.lock
└── src/
```

Compare migration reporting for:

```sh
git bolt migrate project
git bolt migrate project/src
```

If both paths resolve to the same repository, their lockfile inventory should agree.

**Minimal fix:** Obtain the root from the already-opened `repo`, rather than treating the user-supplied path as the root.

```rust
if let Some(root) = repo.work_tree() {
    let lock_path = root.join(DEFAULT_LOCKFILE_REL);
    // Inspect the lockfile.
}
```

Define separate behavior for bare repositories, which do not have an ordinary checked-out worktree.

---

## 7. LOW — Migration lockfile diagnostics recognize only two literal LF-terminated header strings

**Location:** `src/main.rs:1373–1380`  
**Function:** `cmd_migrate`  
**Confidence:** High for the implementation behavior; specification compliance depends on the lockfile grammar.

Migration identifies old lockfiles using:

```rust
text.starts_with("# git-bolt-pins-v3\n")
    || text.starts_with("# git-bolt-pins-v2\n")
```

This is an independent format detector, separate from the imported production lockfile parser:

```rust
parse_lockfile
```

It also has a redundant negative condition:

```rust
!text.starts_with("# git-bolt-pins-v4\n")
```

A string beginning with the complete v2 or v3 header cannot simultaneously begin with the complete v4 header.

The more important issue is that migration reporting can diverge from the actual lockfile parser's accepted input grammar.

**Minimal fix:** Centralize lockfile version recognition in the pins module.

For example:

```rust
enum LockfileVersion {
    V2,
    V3,
    V4,
}
```

Use the same header parser for ordinary lockfile operations and version inventory.

Whether CRLF or other representations must be recognized should be determined by the actual lockfile specification, which was not supplied.

---

## 8. LOW — Hook diagnostics still describe current observations as `v3`

**Location:** `src/hooks/events.rs:238–247`  
**Function:** `verify_single_ref_located`  
**Confidence:** High that the wording is inconsistent; the reported record semantics require confirmation from `VerifySession`.

The diagnostic currently selects:

```rust
let why = if links.current {
    "current v3 record has incomplete coverage"
} else {
    "copied v3 observations do not fully cover this tip"
};
```

Meanwhile, the history CLI describes current records as b31:

```rust
"current b31 record has incomplete coverage (shallow ancestry or ambiguous context)"
```

The migration bridge specifically distinguishes:

- Frozen Dec 20 v3 / H3 / version nibble 0.
- Current b31 / version nibble 1.

Using `current v3 record` in the hook is therefore confusing during the precise release where those concepts need to be distinguished.

**Minimal fix:** If these links are current b31 records, use:

```rust
let why = if links.current {
    "current b31 record has incomplete coverage"
} else {
    "copied b31 observations do not fully cover this tip"
};
```

If `v3` denotes an independent record schema rather than a digest profile, make that distinction explicit:

```text
current observation record has incomplete coverage
```

Do not mechanically change unrelated Notebook or index format version numbers: GBNB v3 and GBIX v3 are distinct version namespaces.

---

## 9. LOW — `tag --verify` and `verify tag` have different shallow-history defaults

**Location:** `src/main.rs:755–790, 1569–1577`  
**Functions:** `cmd_verify_tag`, `cmd_tag`  
**Confidence:** High

For `verify tag`, the default is:

```rust
let mut no_shallow = false;
```

followed by:

```rust
allow_shallow: !no_shallow,
```

For `tag --verify`, the corresponding options contain:

```rust
allow_shallow: false
```

The two commands use the same underlying verifier but construct different options.

Furthermore, only `verify tag` provides `--no-shallow` as an explicit user-facing selection.

This may be intentional, but the help does not explain the distinction.

**Functional check:** Compare the two commands on the same annotated anchor tag in a shallow repository.

```sh
git bolt verify tag release
git bolt tag --verify release
```

**Minimal fix:** Decide whether these are aliases or intentionally distinct interfaces.

- If aliases, share the same option construction and defaults.
- If intentionally distinct, explain the shallow-history behavior in both help descriptions.

A shared `VerifyTagOpts` constructor would reduce future drift.

---

## 10. LOW — The `notebook compact` argument parser does not use the shared path-option parser

**Location:** `src/main.rs:256–269, 1407–1425`  
**Functions:** `next_value_arg`, `next_path_arg`, `cmd_notebook`  
**Confidence:** High

The CLI already has a shared path parser:

```rust
fn next_path_arg<'a>(
    it: &mut std::slice::Iter<'a, String>,
    flag: &str,
) -> Result<PathBuf, BoltError>
```

Most commands use it.

Notebook compaction instead maintains a separate hardcoded set of option-looking values:

```rust
if matches!(v.as_str(), "--notebook" | "--json" | "-h" | "--help") {
```

The resulting argument grammar differs from `scan`, `fetch`, `migrate`, and `evidence`.

For example, the treatment of an unrecognized option immediately following `--notebook` depends on the command being invoked.

**Minimal fix:** Retain the duplicate-option check but replace the bespoke value handling with:

```rust
nb_path = Some(next_path_arg(&mut it, "--notebook")?);
```

This is a meaningful simplification because a single implementation then defines path-option behavior across the CLI.

---

# Migration Bridge conformance assessment

## Public format handling

The following routing is visible in the supplied code.

| Surface | Observed implementation | Assessment |
|---|---|---|
| Default `id` profile | `"b31"` | Consistent |
| `id --profile v3` | `verify_commit_v3_frozen` | Consistent at caller level |
| `id --profile h1` | Legacy digest path and hex formatting | Consistent at caller level |
| `id --tree` | `compute_commit_tree_b31_oid` | Consistent at caller level |
| Frozen tree ID | `compute_commit_tree_v3_frozen` | Consistent at caller level |
| `--expect b3:` | `decode_b3_commit_pin` | Profile-aware dispatch present |
| `--expect blake3:` | `decode_lower_hex::<32>` | Legacy dispatch present |
| `--strict-b31` | Dedicated history parser | Compatibility dispatcher incomplete |
| `--strict-v3` | Explicit replacement diagnostic | Good migration behavior |
| Stamping output | `b31.to_crockford()` with `b3:` prefix | Consistent at caller level |
| Tag help | `+b3-<52>` and `b3:<52>` | Consistent |
| General verification help | Advertises `b31:52` | Incorrect |
| Index JSON display | Generic `to_crockford_32` | Requires codec implementation to assess |

The use of distinct `H3Digest` and `B31Digest` types in the history parser is a useful correctness measure. Maintaining separate expectation variables also makes the profile distinction explicit.

I would preserve that structure rather than collapsing all three profiles into untyped `[u8; 32]` values.

## Important distinction: version namespaces

The supplied implementation references several independent kinds of version numbers:

| Version namespace | Meaning |
|---|---|
| Digest nibble 0 | Frozen Dec 20 H3 |
| Digest nibble 1 | Canonical b31 |
| GBNB v3 | Notebook storage format |
| GBIX v3 | Lookup index storage format |
| Pins v4 | Workflow lockfile format |
| git-bolt 6.0.0 | Application release |

These should not be treated as interchangeable.

In particular, a search-and-replace of every occurrence of `v3` with `b31` would itself introduce documentation errors. User-visible diagnostics should identify which namespace they describe.

---

# Functional regression tests recommended before release

## CLI and profile interoperability

| Test | Required result |
|---|---|
| `help verify` versus `help verify history` | Identical public expectation syntax |
| `verify --strict-b31 HEAD` versus `verify HEAD --strict-b31` | Same parser selection |
| `verify history --strict-v3` | Intentional replacement diagnostic |
| `id` versus `id --profile b31` | Identical output |
| Canonical b31 commit ID | 52 characters; terminal `1` or `h` |
| Frozen H3 commit ID | 52 characters; terminal `0` or `g` |
| Canonical b31 tree ID | Expected canonical representation |
| Legacy H1 ID | 64 lowercase hexadecimal characters |
| Index lookup JSON | Same canonical representation as the corresponding `id` output |
| Index fetch human and JSON output | Same digest representation |
| Both tag-verification interfaces | Documented, consistent shallow behavior |

The terminal-character expectations here come from the format definition in your request, not from an independently inspected codec implementation.

## Migration usability

| Test | Required result |
|---|---|
| Missing default legacy Notebook | Clear no-op report |
| Missing explicit `--from` directory | Explicit source-path error |
| Existing empty legacy Notebook | Empty-source report |
| Repository supplied by root path | Correct lockfile inventory |
| Same repository supplied by nested path | Same lockfile inventory, if discovery is supported |
| Legacy v2 lockfile | Upgrade recommendation |
| Legacy v3 lockfile | Upgrade recommendation |
| Current v4 lockfile | No obsolete-format recommendation |
| Existing GBIX v2 index | Specific rebuild recommendation |
| Existing GBIX v3 index | Current-format report |
| Frozen H3 anchor tags | Legacy tag inventory |
| Legacy H1 anchor tags | Legacy tag inventory |
| Canonical b31 anchor tags | Current-format inventory |
| Repeated migration | Stable observation counts and understandable reporting |

---

# Stock Git object-format compatibility

The two supplied files show some positive signs for ordinary SHA-1/SHA-256 interoperability:

- Transaction OIDs are represented by `GitOid`, rather than hardcoded 40-character strings.
- `parse_ref_tx_token` derives an `ObjectFormat`.
- Repository object format is carried independently of BLAKE3 digest profiles.
- Commit parsing receives the repository's object format.
- Most displayed Git identifiers use `GitOid::to_hex()`.

However, **supporting separate SHA-1 and SHA-256 repositories is not the same as supporting Git's `extensions.compatObjectFormat` feature.**

A definitive interoperability assessment requires the missing Git backend and object parsing implementations, particularly:

- `GitRepo::open`
- `GitRepo::rev_parse_oid`
- `GitRepo::read_object_oid`
- `GitRepo::refresh_state`
- `GitRepo::for_each_direct_ref_oid`
- `GitOid::from_hex_auto`
- `parse_commit_oid`
- The tree and parent object readers

I would not claim native compatibility-format support from these two files alone.

A functional compatibility matrix should distinguish:

| Storage format | Compatibility format |
|---|---|
| SHA-1 | None |
| SHA-256 | None |
| SHA-1 | SHA-256 |
| SHA-256 | SHA-1 |

Run ordinary ID generation, history inspection, tag creation, tag verification, Notebook scanning, and migration against each configuration supported by the installed stock Git version.

If a configuration is intentionally unsupported, document that explicitly rather than equating ordinary dual-format support with compatibility-object-format support.

---

# Scope limitations

The following requested assessments cannot be substantiated from the supplied files alone:

| Requested assessment | Necessary implementation not supplied |
|---|---|
| Exact four-bit format encoding | `base32` and `canonical` |
| Frozen-v0 byte-for-byte compatibility | Frozen canonicalization and KATs |
| Digest decoding grammar | `hex` and `base32` |
| Commit and tree canonicalization | `chain` and `canonical` |
| Notebook binary-layout conformance | `notebook` |
| WAL persistence and checksum correctness | `notebook` |
| Actual legacy Notebook conversion | `Notebook::load_pre_b31_dir` |
| Index binary-format compatibility | `index` |
| Anchor-tag representation | `anchor` |
| Stock Git compatibility-object translation | `git` |
| Formal specification conformance | `SPEC.md` |
| Known-answer-vector conformance | `vectors/b31-kats.json` |

In particular, the presence of an appropriately named function such as `verify_commit_v3_frozen` is evidence of intended routing, not proof that its implementation reproduces frozen 5.0/5.1 bytes.

---

# Final verdict

## `FIX_FIRST`

The Migration Bridge has multiple concrete functional and documentation inconsistencies that should be corrected before presenting 6.0.0 as a complete migration release.

The highest-priority release work is to make the advertised digest grammar consistent, finish the `--strict-b31` CLI transition, and make `git bolt migrate` deliver the legacy-format inventory its help promises.

### Numbered findings, sorted by severity

| # | Severity | Finding | Location |
|---:|---|---|---|
| 1 | **MEDIUM** | Incorrect public `b31:` expectation syntax in help and usage | `src/main.rs:66–68, 854–857` |
| 2 | **MEDIUM** | Compatibility dispatcher omits `--strict-b31` | `src/main.rs:645–652` |
| 3 | **MEDIUM** | Migration promises but does not explicitly report pre-b31 tags | `src/main.rs:91–93, 1314–1395` |
| 4 | **MEDIUM** | Missing explicit migration source treated as empty Notebook | `src/main.rs:1333–1342` |
| 5 | **MEDIUM** | Migration reports index presence rather than actual format | `src/main.rs:1381–1386` |
| 6 | **MEDIUM** | Migration assumes explicit repository paths are worktree roots | `src/main.rs:1372–1380` |
| 7 | **LOW** | Independent, literal-only migration lockfile version detector | `src/main.rs:1374–1379` |
| 8 | **LOW** | Hook diagnostics retain ambiguous current-v3 terminology | `src/hooks/events.rs:238–247` |
| 9 | **LOW** | Tag-verification interfaces have different undocumented shallow defaults | `src/main.rs:782–786, 1569–1577` |
| 10 | **LOW** | Notebook compaction duplicates and diverges from shared path parsing | `src/main.rs:1412–1421` |

**Total: 6 MEDIUM, 4 LOW functional/specification findings. Security assurance and underlying binary-format correctness remain unassessed.**

**Release recommendation: `FIX_FIRST`.**