# `git-bolt` v5.0.0 — Partition p03-index-and-spec

**Candidate:** `750d3c44fa62cf21fa926a0093a4907fac3f3917`  
**Files reviewed:** `src/index.rs`, `SPEC.md`  
**Review method:** Static examination of the supplied source; no compilation or runtime testing performed.

I can review functional correctness, portability, format interoperability, and specification conformance. I can’t perform targeted vulnerability discovery or develop verification-bypass triggers against the release candidate. Accordingly, the findings below are limited to non-security correctness and conformance issues.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P03-001 | Medium | `src/index.rs` — `hash_shard_files_batched` | Windows command-line length can prevent valid index builds |
| P03-002 | Medium | `src/index.rs` — `read_index_shards`, `fetch_index` | Fixed tree-list output ceiling contradicts forward-compatible extension handling |
| P03-003 | Low | `src/index.rs` — `load_checkpoint`, `save_checkpoint` | Writer can produce checkpoints that the reader permanently refuses |
| P03-004 | Low | `SPEC.md` — §3.3 | Normative hook input ceiling contradicts the stated v5 behavior |

---

## P03-001 — Medium — Windows command-line length can prevent valid index builds

**Location:** `src/index.rs`, `hash_shard_files_batched`

```rust
let out = repo
    .cmd()
    .args(["hash-object", "-w", "--no-filters", "--"])
    .args(shards.iter().map(|s| shard_dir.join(format!("{s:02x}"))))
    .output()
```

### Concrete failure mode

All pending shard files are supplied to one Git subprocess using their complete filesystem paths.

Windows `CreateProcessW` limits a command line to 32,767 UTF-16 code units, including its terminating null character. The fixed maximum of 256 shards does not guarantee that the resulting command line fits.

For example:

1. The user has a valid Windows temporary directory with a relatively long absolute path.
2. A clean index rebuild produces all 256 shards.
3. Each complete temporary shard pathname occupies approximately 140 UTF-16 code units.
4. The combined pathname arguments alone require approximately 35,840 code units, before separators, quoting, executable path, and fixed arguments.
5. Process creation fails, preventing an otherwise valid index from being published.

This affects both SHA-1 and SHA-256 repositories.

### Minimal defensive fix

Batch the arguments according to their encoded command-line size rather than assuming all 256 paths fit into one invocation.

Alternatively, use Git's `hash-object --stdin-paths` interface with correctly encoded pathnames.

Preserve the existing guarantees:

- `-w` remains enabled.
- `--no-filters` remains enabled.
- Returned OIDs retain their input ordering.
- Each batch's returned OID count is validated before publication.

**Recommended regression test:** Build a 256-shard index on Windows with a long temporary-directory pathname and compare the resulting index commit OID with one produced using a short temporary-directory pathname.

---

## P03-002 — Medium — Fixed tree-list output ceiling contradicts forward-compatible extension handling

**Location:** `src/index.rs`, `MAX_TREE_LIST_BYTES`, `read_index_shards`, `fetch_index`

```rust
const MAX_TREE_LIST_BYTES: usize = 256 * 1024;
```

```rust
let raw = run_bounded_stdout(
    repo.cmd(),
    &["ls-tree", "--full-tree", "-z", &index_commit.to_hex()],
    MAX_TREE_LIST_BYTES,
    "git ls-tree (index)",
)?;
```

The remote scratch-repository helper applies the same limit:

```rust
let run_scratch = |args: &[&str], label: &str| -> Result<Vec<u8>, BoltError> {
    run_bounded_stdout(
        isolated_scratch_git(&repo.real_git, sdir, false),
        args,
        MAX_TREE_LIST_BYTES,
        label,
    )
};
```

**Normative reference:** `SPEC.md`, §6.4:

> non-`<00..ff>` root entries are ignored by v2 readers as a forward-compatibility extension point.

### Concrete failure mode

The 256 KiB limit comfortably accommodates all 256 canonical v2 shard entries. However, the specification does not impose the same size restriction on forward-compatible extension entries.

A future index producer could retain the existing v2 shard layout while introducing additional optional metadata entries. Once the complete tree listing exceeds 256 KiB, the current reader rejects the listing before `parse_index_tree_ex` can apply its extension-ignore behavior.

Consequently:

- A valid set of v2 shards can become inaccessible solely because of unrelated extension metadata.
- Local and remote readers do not provide the full extension compatibility described by §6.4.
- The effective wire-format restriction is undocumented.

### Minimal defensive fix

Replace whole-output collection for `git ls-tree -z` with incremental NUL-delimited record processing.

Retain only:

- The recognized shard map.
- The extension-presence flag.
- The parser's current record state.

Continue processing the entire root listing and check subprocess completion before returning the result.

For the scratch `rev-list --objects --missing=print` operation, similarly consume output incrementally rather than applying a tree-list-specific aggregate limit.

**Recommended regression test:** Use a forward-compatible index fixture whose canonical shards are unchanged but whose optional metadata brings the complete listing above 256 KiB. Confirm that v2 lookup results remain identical.

---

## P03-003 — Low — Writer can produce checkpoints that the reader permanently refuses

**Location:** `src/index.rs`, `MAX_CHECKPOINT_BYTES`, `load_checkpoint`, `save_checkpoint`

```rust
const MAX_CHECKPOINT_BYTES: u64 = 16 * 1024 * 1024;
```

The reader enforces the ceiling:

```rust
let raw = read_bounded_regular_bytes_opt(
    &checkpoint_path(repo),
    MAX_CHECKPOINT_BYTES,
    "index checkpoint",
).ok()??;
```

The writer has no corresponding limit:

```rust
let mut buf = format!(
    "{CHECKPOINT_HEADER}\ncommit={}\n",
    cp.index_commit.to_hex()
);
for tip in &cp.tips {
    buf.push_str("tip=");
    buf.push_str(&tip.to_hex());
    buf.push('\n');
}
```

### Concrete failure mode

A checkpoint tip occupies the following number of bytes:

| Repository format | Bytes per `tip=` record |
|---|---:|
| SHA-1 | 45 |
| SHA-256 | 69 |

For example, a SHA-256 repository with 250,000 distinct tips produces approximately 17,250,000 bytes of tip records alone, exceeding the 16 MiB reader ceiling.

The resulting behavior is:

1. `index update` successfully constructs and publishes the index.
2. `save_checkpoint` writes the complete checkpoint.
3. A subsequent update calls `load_checkpoint`.
4. The reader rejects the checkpoint because it exceeds its fixed ceiling.
5. The rejected checkpoint is treated as absent.
6. The update performs a full rebuild and writes another checkpoint that will again be rejected.

This produces a permanent loss of incremental update behavior for sufficiently large repositories, even when the reachable commit set has not changed.

The resulting index may still be correct; the defect is the persistent incompatibility between the checkpoint producer and consumer.

### Minimal defensive fix

Use a streaming checkpoint parser with per-record framing validation instead of an aggregate checkpoint-size ceiling.

Each checkpoint record already has a fixed expected representation determined by the repository object format. Validate:

- The exact checkpoint header.
- The exact `commit=` record width.
- Each `tip=` record's prefix and expected OID width.
- OID parsing using the repository's native object format.

This preserves the ability to reject invalid checkpoint records without imposing an arbitrary maximum number of repository tips.

**Recommended regression test:** Round-trip checkpoints exceeding 16 MiB in both object formats and verify that a subsequent unchanged update returns:

```rust
incremental: true
updated: false
```

---

## P03-004 — Low — Normative hook input ceiling contradicts the stated v5 behavior

**Location:** `SPEC.md`, §3.3, `reference-transaction` hook and `bolt.missing` policy

```text
In the `prepared` phase, Git passes lines of the form
`<old_id> <new_id> <refname>` separated by exact ASCII spaces
(`0x20`) on stdin (capped at 64 MiB) ...
```

The specification's introduction also states:

> Canonical encodings, verification outcomes, coverage reporting, and explicitly stated operational caps are normative.

### Concrete failure mode

The supplied v5.0.0 release description explicitly states that the arbitrary hook stdin ceiling has been removed.

The supplied specification nevertheless retains the 64 MiB ceiling and explicitly classifies operational caps as normative.

As a result, an independent implementation following the published specification and an implementation following the described v5 behavior can disagree about whether a large, otherwise valid reference transaction is supported.

This is a specification-conformance discrepancy. The hook implementation itself is outside the supplied partition, so its actual behavior cannot be independently confirmed here.

### Minimal defensive fix

If the described v5 behavior is authoritative, replace:

```text
on stdin (capped at 64 MiB)
```

with:

```text
on stdin. The total transaction input size is not subject to an
aggregate implementation-defined repository-scale ceiling.
Each record MUST satisfy the framing and object-format requirements
below.
```

If the 64 MiB ceiling is intentionally retained for this particular operation, instead correct the release description and document that exception explicitly.

---

## Review disposition

**Functional and specification-conformance result: four findings — two Medium, two Low.**

The Windows subprocess argument construction and forward-compatible extension handling are the most significant release-portability issues identified within this review's scope. The checkpoint asymmetry also deserves correction given v5.0.0's stated objective of removing arbitrary repository-scale ceilings.

This is not a security clearance or a `PASS` determination for the requested defensive-integrity properties. The supplied partition also does not contain the implementations of `decode_crockford_prefix`, `VerifySession`, `inspect_revision_links`, `Notebook::find_commits_by_b3_range`, or `scrubbed_git_cmd`, so their behavior cannot be established from these two files alone.