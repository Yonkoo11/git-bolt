# git-bolt 6.0.0 — Notebook and WAL review

**Verdict: `FIX_FIRST` — functional correctness and interoperability review.**

I can review ordinary software correctness, format compatibility, reporting behavior, documentation, and test coverage. I can’t perform the requested vulnerability hunt or provide security-bypass reproducers. Consequently, this is not a security certification or a complete release audit.

## 1. Scope and limitations

| Artifact | Available | Review status |
|---|---|---|
| `src/notebook.rs` | Yes | Static review |
| `src/notebook/wal.rs` | Yes | Static review |
| `src/notebook/continuity.rs` | No | Not assessed |
| `src/fsutil.rs` | No | Not assessed |
| Migration command implementation | No | Not assessed |
| Base32 encoder/decoder | No | Not assessed |
| Git object-format handling | No | Not assessed |
| `SPEC.md` | No | Conformance not assessed |
| `vectors/b31-kats.json` | No | KAT compatibility not assessed |

No compilation or runtime testing was performed. Line references below are counted from the supplied excerpts.

## 2. Findings

### 1. MEDIUM — Fast status counting omits legitimate legacy-overlay entries

**Location:** `src/notebook.rs:375–416, 710–772, 834–900`

The file enumeration helper explicitly excludes a legacy TSV shard whenever its binary twin exists:

```rust
for (stem, p) in legacy_tsv {
    if !nb_stems.contains(&stem) {
        files.push(p);
    }
}
```

However, `count_entries_header_fast()` relies on that enumeration to determine whether legacy TSV data exists:

```rust
if files.iter().any(|f| f.extension().and_then(|e| e.to_str()) == Some("tsv")) {
    return Self::count_entries_at(path);
}
```

Meanwhile, `load_dir()` independently enumerates **both** TSV and binary shards and combines their logical entries.

These functions therefore implement different definitions of the Notebook's logical entry count.

**Ordinary functional example:**

- `ab.tsv` contains two distinct blob observations.
- `ab.nb` contains one of those observations.
- Neither file contains a disagreement.
- No other shards or WAL exist.

Expected results:

| Operation | Logical count |
|---|---:|
| `load_dir().len()` | 2 |
| `count_entries_at()` | 2 |
| `count_entries_header_fast()` | 1 |

This is particularly relevant during a migration period when legacy overlays and new binary shards legitimately coexist.

**Minimal fix:** Determine whether *any* legacy TSV shard exists using an enumeration that includes binary twins. Fall back to logical counting whenever such a shard exists.

**Regression test:** Assert that the fast count and full logical count agree for mixed-format directories containing partially overlapping and disjoint observations.

---

### 2. MEDIUM — `ScanReport.total_entries` does not consistently represent the logical Notebook size

**Location:** `src/notebook.rs:587–597, 2139–2189, 2282–2303, 2487–2516`

The sharded merge path loads legacy observations into a separate `legacy_overlay`:

```rust
let legacy_overlay = if !path_absent(&legacy_path) {
    match Self::load(&legacy_path) {
        Ok(l) => Some(l),
        ...
    }
} else {
    None
};
```

The reported persisted count, however, is calculated from the binary/WAL-backed `nb`:

```rust
let before = nb.len();
```

and:

```rust
total_persisted += if read_only { before } else { nb.len() };
```

Unobserved entries that exist only in the legacy overlay do not contribute to this count.

The separate untouched-shard counting pass also excludes the prefixes already handled by `prepare_merge_with_oids()`, so it does not recover those missing contributions.

**Ordinary functional example:**

A legacy shard contains 100 distinct blob observations. A scan encounters one of them and no other entries in that shard.

The logical Notebook contains 100 observations, but the touched-shard calculation can contribute:

- `0` during a read-only scan;
- `1` during a writable scan that promotes the observed entry.

The resulting report can substantially understate the Notebook's contents despite an otherwise successful scan.

**Minimal fix:** Calculate touched-shard cardinality using the union of the canonical/WAL-backed entries and the legacy overlay, counting each OID once.

Document whether `total_entries` means:

- logical persisted entries;
- physical binary entries;
- or entries observed during this scan.

The existing field name and surrounding APIs support the first interpretation.

**Regression test:** Compare `ScanReport.total_entries` against `Notebook::count_entries_at()` after successful scans of mixed-format Notebooks, with and without `read_only`.

---

### 3. LOW — The migration reader's shard count includes the WAL

**Location:** `src/notebook.rs:1795–1844`

The migration reader initializes:

```rust
let mut legacy_v2_shards = 0usize;
```

It increments this counter for retired GBNB v2 shards:

```rust
legacy_v2_shards += 1;
```

It also increments the same counter when processing a retired GBWF v1 WAL.

The returned statistic therefore does not exclusively represent v2 shards.

| Legacy contents | Actual v2 shards | Returned counter |
|---|---:|---:|
| One v2 shard | 1 | 1 |
| One v1 WAL | 0 | 1 |
| Two v2 shards and one v1 WAL | 2 | 3 |

Whether this produces incorrect user-facing migration output depends on the missing migration command implementation.

**Minimal fix:** Return explicitly named statistics rather than an ambiguous tuple:

```rust
struct LegacyNotebookStats {
    v2_shards: usize,
    has_v1_wal: bool,
}
```

Alternatively, if the intended statistic is the total number of retired-format files, rename it accordingly and document that definition.

---

### 4. LOW — Public format documentation contradicts the implemented GBNB version

**Location:** `src/notebook.rs:34–42, 710–715, 1369–1371, 1422–1425, 1700–1701, 1899–1900, 1979–1982`

The actual constants are unambiguous:

```rust
const BIN_VERSION: u8 = 3;
const RETIRED_BIN_VERSION_V2: u8 = 2;
const BIN_PROFILE_ID: &[u8; 4] = b"b31\0";
const BIN_HEADER_LEN: usize = 32;
const BIN_TRAILER_LEN: usize = 32;
```

Multiple comments and public API documents describe the previous format instead.

| Location | Existing documentation | Implemented behavior |
|---|---|---|
| 710–715 | `24-byte header` | 32-byte header |
| 1369–1371 | `GBNB v2` | GBNB v3 |
| 1422–1425 | `pure-binary v2` | GBNB v3 |
| 1700–1701 | `Parse pure-binary GBNB v2 bytes` | Ordinary parser expects v3 |
| 1899–1900 | `Encode ... GBNB v2 bytes` | Encoder emits v3 |
| 1979–1982 | `persist ... GBNB v2` | Writer emits v3 |

This is more than cosmetic for a migration release. Engineers consulting generated Rust API documentation could implement the wrong on-disk format or misunderstand which compatibility reader to use.

**Minimal fix:** Update the public documentation to distinguish:

- GBNB v3, the current `b31` Notebook format;
- GBNB v2, the retired pre-`b31` binary format;
- legacy TSV v1;
- GBWF v2, the current WAL format;
- GBWF v1, the retired WAL format.

Keep storage-format version numbers explicitly separate from digest-profile version numbers.

---

### 5. LOW — Range-lookup memory complexity is documented incorrectly

**Location:** `src/notebook.rs:1605–1619, 1669–1685`

The documentation claims:

> directly without constructing a `BTreeMap` (O(1) memory per shard)

The implementation reads the entire shard:

```rust
let Some(raw) = read_regular_bytes_opt(&file, "notebook")
    .map_err(BoltError::own_files)? else {
    continue;
};
```

It also retains matching entries in `found`.

The accurate complexity for the binary-shard path is:

- **Auxiliary parsing state:** O(1).
- **Resident shard buffer:** O(S), where S is the current shard's byte length.
- **Result storage:** O(M), where M is the number of returned matches.
- **Overall memory:** O(S + M), excluding the separate WAL and legacy parsing paths.

The optimization of avoiding a per-entry map remains meaningful; the stated memory guarantee is simply stronger than the implementation provides.

**Minimal fix:** Correct the documentation to describe a zero-map scan with one buffered shard at a time. Implement streaming separately if bounded-memory scanning is an actual release requirement.

---

### 6. LOW — WAL result deduplication has unnecessarily quadratic behavior

**Location:** `src/notebook.rs:1678–1684`

The range lookup merges pending WAL results using:

```rust
for pair in wal::find_commits_in_wal(path, fmt, lo, hi)? {
    if !found.contains(&pair) {
        found.push(pair);
    }
}
```

`Vec::contains()` performs a linear search for each WAL result.

For S pre-existing shard matches and W WAL matches, this requires up to O(SW + W²) pair comparisons.

This is unlikely to matter for ordinary exact-digest lookups, but broad range queries can perform substantially more work than necessary.

**Minimal fix:** Use a set for membership while retaining the vector for output ordering, or sort and deduplicate the combined results if their ordering contract permits it.

## 3. Implemented storage-format summary

The following is the storage layout directly visible in the supplied source. It is **not** an independent determination of `SPEC.md` conformance.

### Current Notebook format — GBNB v3

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | ASCII `GBNB` |
| 4 | 1 | Version `0x03` |
| 5 | 3 | Zero flags |
| 8 | 4 | `b31\0` |
| 12 | 4 | Zero reserved bytes |
| 16 | 8 | SHA-1 row count, little-endian |
| 24 | 8 | SHA-256 row count, little-endian |
| 32 | Variable | SHA-1 rows, then SHA-256 rows |
| End − 32 | 32 | BLAKE3 checksum |

### Current WAL format — GBWF v2

**Location:** `src/notebook/wal.rs:21–30, 32–75`

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | ASCII `GBWF` |
| 4 | 1 | Version `0x02` |
| 5 | 3 | Zero flags |
| 8 | 4 | SHA-1 row count, little-endian |
| 12 | 4 | SHA-256 row count, little-endian |
| 16 | Variable | SHA-1 rows, then SHA-256 rows |
| End − 32 | 32 | BLAKE3 frame checksum |

### Shared record representation

| Object | Kind byte |
|---|---:|
| Blob | `0x01` |
| Tree | `0x02` |
| Canonical commit | `0x03` |
| Legacy H1 commit | `0x04` |

SHA-1 records occupy 53 bytes; SHA-256 records occupy 65 bytes.

The user-facing 52-character encoding and its trailing format nibble are separate from these binary row representations. The supplied files do not contain enough of the encoder, decoder, or digest computation implementation to establish end-to-end profile compatibility.

## 4. Recommended functional release tests

| Test | Expected result |
|---|---|
| Binary-only Notebook round trip | Identical logical entries and deterministic encoding |
| Mixed SHA-1/SHA-256 Notebook | Both sections survive round trip |
| Legacy TSV-only Notebook | Logical count agrees across reporting APIs |
| Partially overlapping TSV and binary shards | Each distinct OID counted once |
| Disjoint TSV and binary twins | Both sets contribute to logical totals |
| Mixed-format read-only scan | Persisted count unchanged |
| Mixed-format writable scan | Promoted observations do not change logical cardinality |
| WAL-only legacy migration | WAL statistic distinguished from shard statistic |
| Mixed-format compaction | Logical count identical before and after |
| Broad range lookup | Deduplicated results with documented ordering |

## Final verdict

**`FIX_FIRST`**

The primary confirmed functional defect is that different reporting paths calculate different logical Notebook sizes during supported legacy-overlay coexistence. That is especially undesirable in a release whose central purpose is migration.

### Findings ranked by severity

1. **MEDIUM** — Fast status counting omits legacy entries when binary twins exist.
2. **MEDIUM** — `ScanReport.total_entries` undercounts mixed-format Notebooks.
3. **LOW** — Migration statistics conflate retired binary shards with the retired WAL.
4. **LOW** — Public storage-format documentation incorrectly describes GBNB v2 and its header size.
5. **LOW** — Range-lookup memory complexity is overstated.
6. **LOW** — WAL result deduplication performs unnecessary quadratic work.

The first two findings should be resolved before release. The remaining findings are suitable for the same cleanup cycle. This verdict is limited to the functional review above; security, end-to-end migration safety, stock Git dual-object-format compatibility, and normative specification conformance remain unassessed.