# Independent audit — `git-bolt 6.0.0` Migration Bridge

**Partition:** `p01` — normative specification and known-answer tests only  
**Files reviewed:** `SPEC.md` (161 lines), `vectors/b31-kats.json` (81 lines)  
**Review scope:** Specification completeness, deterministic serialization, interoperability, migration semantics, functional correctness, and conformance-test coverage.

## Executive assessment

**No. An engineer who has never seen the Rust implementation cannot implement a byte-for-byte compatible, fully conformant `git-bolt 6.0.0` from these two files alone.**

The engineer could implement a substantial portion of the new digest format. They could probably produce matching results for ordinary repositories containing conventional commits, blobs, and trees without submodules. They could also implement the basic binary encodings for several storage formats.

They could not independently reproduce the complete behavior of the Migration Bridge.

The distinction is important: **the encoding specification is substantially better defined than the verification protocol, and the verification protocol is substantially better defined than the persistence and migration protocols.**

This is a specification-conformance review, not an implementation vulnerability assessment or security certification. No Rust source was supplied, and I have not executed the Python reference implementation or independently recomputed the BLAKE3 outputs.

### Completeness scorecard

| Component | Independently implementable? | Assessment |
|---|---|---|
| Versioned Crockford Base32 | Yes | Strong |
| BLAKE3 domain separation | Yes, with minor conventions | Strong |
| Blob canonicalization | Yes | Strong |
| Ordinary tree canonicalization | Mostly | Missing malformed-input rules |
| Gitlink tree canonicalization | No | Missing resolution semantics |
| Ordinary commit canonicalization | Mostly | Several boundary conditions unspecified |
| `mergetag` omission | Yes, for well-formed commits | Useful KAT |
| `bolt-links b31` serialization | Mostly | Missing record-level validation semantics |
| SHA-1/SHA-256 compatibility | No | Missing cross-format resolution contract |
| Digest-bound tags | Partially | Incomplete grammar |
| Anchor tag trailers | Partially | Incomplete paragraph and validation semantics |
| GBIX v3 binary rows | Mostly | Missing ordering and lookup details |
| GBIX v3 index construction | No | Missing deterministic construction rules |
| Pins lockfile v4 | Partially | Missing normalization and upgrade semantics |
| GBNB v3 binary encoding | Mostly | Missing shard and consistency rules |
| GBWF v2 WAL | Partially | Missing operational semantics |
| GBFR v7 frontier | No | Binary format essentially absent |
| Legacy H1/H3 verification | No | Required external specifications absent |
| Migration | No | Missing source formats and merge policy |
| Exit-code compatibility | No | Missing error classification and precedence |

---

# 1. What the specification gets right

Before detailing deficiencies, several important design decisions are specified clearly enough to preserve.

### 1.1 The version nibble construction is internally coherent

`SPEC.md:36–45`:

> Pack `val = (int.from_bytes(d, "big") << 4) | v` (260 bits).

This defines a straightforward, reversible encoding with no ambiguity about digest byte order or symbol emission order.

The final symbol represents:

```text
alphabet_index = ((digest[31] & 1) << 4) | version
```

Consequently:

| Digest LSB | Version | Alphabet index | Final character |
|---:|---:|---:|---|
| 0 | 0 | 0 | `0` |
| 1 | 0 | 16 | `g` |
| 0 | 1 | 1 | `1` |
| 1 | 1 | 17 | `h` |

These assignments agree with the stated design.

The lexicographic ordering property also follows from the specified alphabet, big-endian packing, and fixed-width representation.

**Recommendation:** Preserve this construction. The main remaining issue is distinguishing syntactic decoding from profile acceptance, discussed below.

### 1.2 The new commit domain is explicitly separated

`SPEC.md:27`:

> Commit (`b31`): `"git-bolt 2026-12-21 commit b31"`

The commit context is explicitly named and distinct from the documented blob and tree contexts.

This is sufficient to implement the primitive given a standard BLAKE3 implementation.

### 1.3 The `mergetag` rule is considerably simpler than embedded-tag normalization

`SPEC.md:76`:

> `mergetag` or `mergetag ...` *(omitted completely — zero embedded-tag parsing, zero signature-armor heuristics, exact parity with Git `extensions.compatObjectFormat`!)*

For a well-formed header block, complete omission is a clear canonicalization operation.

The KAT usefully demonstrates the intended equivalence among:

- A commit without a `mergetag`.
- A SHA-1 commit containing a `mergetag`.
- A SHA-256 compatibility representation containing additional omitted headers.

The KAT does not, however, establish complete interoperability with stock Git.

### 1.4 The main binary formats have reasonably clear field widths

The following layouts are inferable directly from the specification:

| Format | Header | SHA-1 row | SHA-256 row | Checksum |
|---|---:|---:|---:|---:|
| GBIX v3 | 8 | 52 | 64 | None specified |
| GBNB v3 | 32 | 53 | 65 | 32 |
| GBWF v2 | 16 | 53 | 65 | 32 |

Notebook and WAL count fields explicitly specify little-endian encoding.

The major problems here concern the rules surrounding these layouts, rather than the basic arithmetic.

---

# 2. Findings — CRITICAL

Here, **CRITICAL means that an entire required subsystem cannot be independently implemented, or that the specification does not determine a unique canonical result for a supported object.** These are specification blockers, not claims of demonstrated implementation defects.

## F01 — The Migration Bridge requires legacy specifications that are not supplied

**Severity: CRITICAL**  
**Location:** `SPEC.md:4, 41, 94, 99–101, 134, 159–161`

> Historical formats (`git-bolt-blake3-v1` / `H1` and frozen Dec 20 `git-bolt-blake3-v3` / `H3` / `v0`) live in [`LEGACY.md`](LEGACY.md) and are strictly read-only in `6.x` (planned for removal in `7.0.0`).

And:

> `git-bolt 6.0.0` writes `b31` (`b3` version `1`) exclusively while reading frozen `5.0`/`5.1` `v3` (`b3` version `0`), legacy `H1` (`blake3:`), `GBNB` v2, `GBWF` v1, and `# git-bolt-pins-v2`/`v3` strictly read-only.

`LEGACY.md` is not included.

The supplied specification does not define:

- H1 commit canonicalization.
- H3 commit canonicalization.
- Legacy gitlink resolution.
- Legacy domain-separation contexts.
- Legacy commit-header grammars.
- Legacy tag validation.
- GBNB v2 layout and checksum.
- GBWF v1 layout and checksum.
- Legacy TSV Notebook interpretation.
- Legacy GBIX v2 recognition and validation.
- Complete pins-v2 and pins-v3 grammars.

The version nibble identifies which legacy verifier is needed. It does not define that verifier.

The KATs for `zero_v0`, `ones_v0`, and `ramp_v0` test only versioned text encoding. They do not test a single legacy object digest.

**Concrete fix:**

Make `LEGACY.md` a delivered, version-pinned normative dependency. Include independent legacy KATs covering every legacy format that 6.x promises to read.

Alternatively, explicitly divide the specification into:

1. `b31` core conformance.
2. `6.x` legacy-reader conformance.
3. `6.x` migration conformance.

Do not describe a core-only implementation as a conformant Migration Bridge.

---

## F02 — `H_tree(T,G)` is context-dependent, but persistent tree identity is not defined accordingly

**Severity: CRITICAL**  
**Location:** `SPEC.md:58–65, 109, 130, 142–145, 160`

> gitlink (`160000`) with no `b31` assertion in the commit's `bolt-links b31` `g=` map:

> gitlink (`160000`) with a verified `b31` assertion `d` in the commit's `bolt-links b31` `g=` map:

> `H_tree(T, G) = derive_key("git-bolt 2026-11-28 directory", concat(entries))`.

The specification explicitly defines tree hashing as a function of two inputs:

```text
H_tree(tree, gitlink_assertion_map)
```

However, Notebook tree records contain only:

```text
oid || kind || digest
```

The same native Git tree may be referenced by multiple commits with different gitlink assertion maps. The specification supplies no persistent identity for the map used to calculate a tree digest.

Nor does it explain what `G` means when hashing a standalone tree for:

- `Bolt-Tree:`.
- A `tree` lockfile pin.
- Notebook insertion.
- Index-related operations.
- Migration of existing tree records.

This is not merely a missing rejection rule. The specification does not determine a unique answer to a basic conformance question: **what is the persistent digest of a Git tree containing gitlinks?**

**Concrete fix:**

Normatively distinguish:

```text
IntrinsicTreeDigest(T)
ResolvedTreeDigest(T, G)
```

Define which operation is used by each consumer, and specify whether contextual tree results are persistent, transient, or stored under a separately defined contextual identity.

Include KATs for the same native tree under each supported resolution context.

---

## F03 — The meaning of a “verified `b31` assertion” is undefined

**Severity: CRITICAL**  
**Location:** `SPEC.md:61–64, 84–94`

> gitlink (`160000`) with a verified `b31` assertion `d` in the commit's `bolt-links b31` `g=` map:

The word **verified** is doing essential normative work, but no verification algorithm is provided.

The specification does not establish:

- How the corresponding submodule repository is located.
- Whether the asserted commit must be locally available.
- Whether an external repository participates in verification.
- Whether verification is recursive.
- Whether a previously recorded Notebook digest is sufficient.
- Whether an assertion can be represented before it has been independently checked.
- How unavailable objects are classified.
- Which result is emitted when assertion verification cannot be completed.

The supplied `gitlink_tree_b31` KAT starts with an already provided `target_hex`. It exercises serialization after resolution, not resolution itself.

**Concrete fix:**

Specify a separate normative gitlink-resolution operation with explicit inputs, outputs, dependencies, and failure classifications.

Define exactly which result permits use of tag byte `0x04`.

Add end-to-end resolution fixtures, not merely canonical tree-byte fixtures.

---

## F04 — Cross-object-format compatibility is a design goal, not a complete protocol

**Severity: CRITICAL**  
**Location:** `SPEC.md:9–10, 58–62, 71–72, 88–94`

> Matches stock Git `extensions.compatObjectFormat = sha256|sha1` seamlessly, including signed commits and signed `mergetag` merges.

And:

> All native OIDs share one object format (`sha1` 40 lowercase hex or `sha256` 64 lowercase hex).

The specification does not explain how an implementation reconciles the following three identities:

1. The repository's storage object format.
2. The compatibility object format.
3. The object format declared by an embedded `bolt-links` record.

An independent implementation needs to know which object representation supplies:

- The raw commit bytes.
- The tree OID.
- Parent OIDs.
- The OIDs used to validate `t=`, `p=`, and `g=`.
- The object identities stored in the Notebook.
- Lookup index rows.

Furthermore, the unasserted gitlink encoding deliberately differs between formats:

```text
SHA-1:   0x01 || 20-byte OID
SHA-256: 0x03 || 32-byte OID
```

Consequently, unconditional cross-format equality of tree digests is not established by §3.2.

This may be intentional. If so, the interoperability guarantee must state its limits.

**Concrete fix:**

Add a normative compatibility chapter defining:

- Storage versus compatibility object identity.
- Permitted conversion operations.
- The object representation used at every verification stage.
- Treatment of embedded OID-bearing headers.
- Expected digest-equivalence conditions.
- Explicit exceptions involving unresolved gitlinks.

Supply real Git-generated fixtures in both conversion directions.

The existing synthetic commit KAT does not replace these fixtures.

---

## F05 — Migration lacks a normative merge and completion protocol

**Severity: CRITICAL**  
**Location:** `SPEC.md:138, 159–160`

> `git bolt migrate [<repo>...]` reads `<data_dir>/git-bolt/notebook/` without modifying it, merges blob/tree digests into `notebook/b31/`, scans listed repositories into `notebook/b31/`, and prints reminders for `# git-bolt-pins-v2`/`v3` and `refs/bolt/index` v2.

This defines the intended outcome at a very high level, not an implementable migration protocol.

Missing decisions include:

- Which source files are discovered.
- Whether legacy WAL contents participate.
- Whether legacy TSV contents participate.
- The relationship between source shard and source WAL records.
- Which legacy tree records are semantically reusable.
- What constitutes a matching destination record.
- How duplicate source records are handled.
- How disagreements between source and destination are reported.
- Whether migration is all-or-nothing or incrementally committed.
- What subsequent invocation does after an incomplete migration.
- Whether repository scanning occurs before or after importing records.
- What happens when one named repository cannot be scanned.
- What exact outcome constitutes successful migration.

The source directory is also the parent of the destination directory. The instruction to leave it untouched should be expressed in terms of protected legacy files, not the directory's complete filesystem state.

**Concrete fix:**

Provide a migration state machine with explicit source discovery, validation, conversion, merge, destination publication, restart, completion, and reporting rules.

Add a normative compatibility table for each legacy record kind. Do not rely merely on the words “blob/tree digests” to establish that an existing record can be reused unchanged.

---

# 3. Findings — HIGH

## F06 — Native Git object validation is not specified

**Severity: HIGH**  
**Location:** `SPEC.md:18, 49–68, 155`

> proof of a Git hash collision (two distinct verified byte strings with one Git OID)

> Parse Git tree entries (`<mode> <name>\0<oid-bytes>`) in raw Git order.

The specification assumes the existence of verified native Git objects without defining the substrate that provides them.

An independent implementation needs normative rules for:

- Git object type.
- Native object format.
- Object payload versus Git object framing.
- Storage representation versus logical object contents.
- Native OID verification.
- Missing objects.
- Unsupported native object types.
- Replacement objects and other repository-local history transformations.
- Incomplete object databases.

This also affects what qualifies as the “verified byte strings” referenced by exit `4`.

**Concrete fix:**

Define a normative native-object interface, including the exact representation of a verified object and its error outcomes.

Reference a pinned Git object-format specification where possible, rather than relying on unspecified behavior of whichever Git installation is available.

---

## F07 — Git tree parsing does not define its accepted language

**Severity: HIGH**  
**Location:** `SPEC.md:53–57`

> Parse Git tree entries (`<mode> <name>\0<oid-bytes>`) in raw Git order.

> `<mode-ascii> <name-bytes>\0<tag-byte><target-bytes>`

> subtree (`040000`)

The specification does not settle whether the mode is copied from the native tree or emitted in a canonical spelling.

In particular, Git commonly represents directory modes in native tree bytes as `40000`, whereas documentation frequently displays the mode as `040000`.

These produce different canonical byte strings if copied literally.

Other unspecified decisions:

- Exact permitted mode values.
- Leading-zero treatment.
- Permitted filename bytes.
- Empty entry names.
- Slash-containing names.
- Duplicate names.
- Native tree ordering validation.
- Truncated entry handling.
- Unexpected trailing bytes.
- Mode/object-type consistency.
- Empty tree treatment.

**Concrete fix:**

Publish a complete mode table:

| Semantic type | Accepted native spelling | Canonical emitted spelling |
|---|---|---|
| Regular file | Explicitly defined | Explicitly defined |
| Executable | Explicitly defined | Explicitly defined |
| Symlink | Explicitly defined | Explicitly defined |
| Directory | Explicitly defined | Explicitly defined |
| Gitlink | Explicitly defined | Explicitly defined |

State separately which Git tree validity requirements are enforced and whether accepted native mode bytes are preserved or normalized.

Add a mixed-mode tree KAT containing a real directory entry.

---

## F08 — Commit preconditions and native header extraction are incomplete

**Severity: HIGH**  
**Location:** `SPEC.md:68–80`

> Given raw commit bytes `raw`, split at the first `\n\n` into `(header_bytes, body_bytes)` (recording whether `\n\n` was present).

> For each native `parent` in order: `parent <H_parent_lower_hex>\n`

The specification describes canonical output but does not fully define how native tree and parent identities are extracted.

Missing decisions include:

- Required number of `tree` headers.
- Required position of the tree header.
- Whether parent headers must be contiguous.
- Whether duplicate parents are accepted.
- Whether parent order is preserved with multiplicity.
- Accepted native OID lengths and spelling.
- Whether native Git structural validity is a precondition.
- Missing tree handling.
- Malformed author and committer handling.
- Treatment of embedded NULs.

The omission rules alone do not define a native commit parser.

**Concrete fix:**

Add a normative `ParseNativeCommit` stage preceding canonicalization.

Its output should be defined explicitly:

```text
tree_oid
parent_oids[]
header_blocks[]
separator_present
body_bytes
```

Specify the accepted native grammar and the classification for invalid native commits.

---

## F09 — Commit newline and header-block boundary behavior remains underspecified

**Severity: HIGH**  
**Location:** `SPEC.md:68, 73–80`

> Group `header_bytes` lines into header blocks (a non-space-leading line plus all immediately following lines beginning with ASCII space `0x20`).

> Each remaining non-empty header block verbatim (each line followed by `\n`)

The phrase “verbatim” must be reconciled with always emitting a newline.

Missing boundary conditions include:

- No final newline.
- No header/body separator.
- Empty body following a separator.
- A lone terminal newline without a separator.
- An initial continuation line.
- An empty initial header.
- CRLF handling.
- A line containing only spaces.
- Tab-leading lines.
- Non-UTF-8 headers and bodies.
- Whether bytes immediately preceding LF are preserved without interpretation.

The KAT covers a conventional LF-terminated commit with a nonempty body.

**Concrete fix:**

Specify canonicalization as byte-level operations, independently of any text library's line-splitting behavior.

Provide a matrix of raw commit inputs and expected canonical bytes covering separator presence, final-line termination, continuation lines, empty bodies, and CRLF.

---

## F10 — `bolt-links` records have no complete cardinality or correspondence rules

**Severity: HIGH**  
**Location:** `SPEC.md:86–94`

> Single header line (no continuation lines, no trailing spaces, no CRLF):

> `bolt-links b31 <sha1|sha256> t=<tree-oid>:<b3-v1> [p=<parent-oid>:<b3-v1> ...] [g=<sub-oid>:<b3-v1> ...]`

> `p=` pairs precede `g=` pairs; `g=` pairs are strictly sorted ascending by native OID.

The grammar suggests a record, but it does not fully specify the relationship between that record and its enclosing commit.

Unspecified:

- Whether a commit may contain multiple `b31` records.
- Whether a commit is required to contain a record.
- Whether `t=` must correspond to the native tree.
- Whether `p=` must cover every native parent.
- Whether `p=` ordering must equal Git parent ordering.
- Whether duplicate native parents require duplicate `p=` fields.
- Whether identical duplicate `p=` fields are permitted independently of native multiplicity.
- Whether every `g=` must refer to a gitlink reachable from the tree.
- Whether `g=` coverage is optional, complete, or policy-dependent.
- Whether the same gitlink OID in multiple paths requires one or multiple assertions.

**Concrete fix:**

Define distinct operations for:

1. Parsing one syntactically valid record.
2. Selecting records from a commit.
3. Validating record correspondence with native objects.
4. Validating stated digests.

Add normative cardinality and ordering requirements for each field.

---

## F11 — Unknown algorithms and legacy records lack a complete dispatch contract

**Severity: HIGH**  
**Location:** `SPEC.md:78, 94`

> `bolt-links`, `bolt-links ...`, `bolt-links\t...`, or `bolt-links\r...` (all tokens, including unknown future algorithms!)

> Frozen `bolt-links blake3-v3 ...` lines are skipped by the `b31` record parser and verified only by the read-only `5.1.0` verifier in `6.x`.

There are at least three distinct operations here:

- Canonical commit-header omission.
- Record recognition.
- Record verification.

Only the first has a reasonably complete rule.

The KAT establishes that one future algorithm header is omitted from canonicalization. It does not establish the verification behavior of unknown algorithms or mixed-profile commits.

**Concrete fix:**

Provide a dispatch table with rows for:

- Recognized `b31` records.
- Recognized frozen `blake3-v3` records.
- Unknown algorithm records.
- Header-family lines that are not valid records.
- Multiple records of the same profile.
- Multiple supported profiles.

For each, specify canonicalization, parsing, verification, and exit-code behavior separately.

---

## F12 — Digest-bound tag grammar is incomplete

**Severity: HIGH**  
**Location:** `SPEC.md:98–103`

> `<prefix>+b3-<52-crockford>` (plus read-only legacy `<prefix>+blake3-<64-hex>`).

> Walk operators (`^`, `~`, `..`, `:`, `@{`), uppercase prefixes, and conflicting pins on one refname fail closed.

The specification does not define `<prefix>`.

For example, independent implementations cannot know whether:

- The prefix must be nonempty.
- Slash-separated tag namespaces are permitted.
- “Uppercase prefixes” means the human tag prefix, the digest introducer, or both.
- Non-ASCII prefix bytes are permitted.
- A digest marker must occur exactly once.
- Repeated identical pins are permitted.
- Legacy and current markers may coexist.
- A digest must terminate the entire refname.
- Full `refs/tags/...` names and shorthand names are accepted by the same grammar.

The relationship between revision-expression rejection and ordinary Git refname validation is also unspecified.

**Concrete fix:**

Supply a complete byte-level grammar for the tag name and a separate grammar for accepted command-line reference arguments.

Define the parser's output as an explicit profile plus digest, not just 32 digest bytes.

Provide positive and negative tag fixtures.

---

## F13 — Anchor trailer paragraph parsing is not deterministic enough

**Severity: HIGH**  
**Location:** `SPEC.md:105–110`

> Truncate body bytes at the first line beginning with `-----BEGIN ` (signature armor).

> Inspect **strictly the trailing non-empty paragraph** (Git trailer block) before signature armor, stripping optional trailing `\r`.

“Trailing non-empty paragraph” and “Git trailer block” are not necessarily identical concepts.

Missing decisions:

- What constitutes an empty line.
- Whether whitespace-only lines separate paragraphs.
- Whether CR is stripped before paragraph detection or after.
- Whether lines must be valid Git trailers.
- Whether unrelated trailer keys are permitted.
- Whether prose within the final paragraph is permitted.
- Whether trailer keys are case-sensitive.
- Exact whitespace around `:`.
- Continuation-line semantics.
- Trailing whitespace handling.
- Duplicate identical trailer handling.
- Classification of malformed recognized trailers.
- Absence of a terminal newline.

**Concrete fix:**

Specify a byte-level paragraph-selection algorithm followed by an exact trailer grammar.

If compatibility with Git's trailer machinery is intended, identify the specific behavior and configuration-independent subset required.

Include raw annotated-tag fixtures with expected selected paragraphs and parsed trailers.

---

## F14 — Pin composition and verification scope are not fully defined

**Severity: HIGH**  
**Location:** `SPEC.md:108–112`

> Supported trailers (at most one of each):

> When both a digest-bound tag name and `Bolt-Commit:` trailer are present, their profile and digest MUST match.

This describes only one pairing of possible assertions.

Missing semantics include:

- Whether tree and commit trailers may use different profiles.
- Whether a tag name pin and tree-only trailer may use different profiles.
- Whether the two trailers are independently verified.
- How `Bolt-Tree:` obtains its tree-resolution context.
- Which tag target types are supported.
- Annotated tags pointing to additional annotated tags.
- Lightweight tag behavior.
- Distinction between verifying a digest and verifying a tag signature.
- Required behavior when no supported assertion is present.

`SPEC.md:111` additionally says:

> Signed tag header `tag <inner>` MUST match the bare refname under `refs/tags/`.

It does not say whether the same requirement applies to unsigned annotated tags or precisely how signed status is determined.

**Concrete fix:**

Add a pin-composition matrix keyed by tag type, target type, pin sources, and profiles.

State separately which operations constitute digest verification, tag identity validation, and signature verification.

---

## F15 — WAL framing is defined, but WAL semantics are absent

**Severity: HIGH**  
**Location:** `SPEC.md:147–151`

> Concatenation of frames:

The remaining lines define the frame header, rows, and checksum.

Nothing defines how frames form a persistent Notebook state.

Missing requirements include:

- Whether rows must be sorted within frames.
- Whether duplicate rows are permitted.
- Whether later frames supersede earlier rows.
- How frame rows interact with shard rows.
- Whether zero-row frames are legal.
- How incomplete frames are classified.
- How unknown versions are classified.
- How checksum disagreement is classified.
- What constitutes a completely committed operation.
- When WAL data is incorporated into shards.
- Whether replay is idempotent.
- What state readers observe during maintenance.

Two implementations could produce identical WAL bytes while disagreeing completely about the resulting Notebook contents.

**Concrete fix:**

Specify a normative logical replay operation and a persistence lifecycle, including valid initial state, frame acceptance, record combination, completion, and error classification.

Add independent single-frame and multi-frame WAL fixtures with expected resulting logical records.

---

## F16 — GBNB shard selection and uniqueness are unspecified

**Severity: HIGH**  
**Location:** `SPEC.md:140–145`

> Binary shard (`<00..ff>.nb`, `GBNB` v3)

> Sorted unique SHA-1 rows (`53 B`): `oid[20] || kind(1) || digest[32]`

Unlike GBIX, the Notebook section never says what determines the shard filename.

Possible independent interpretations include:

- First byte of the native OID.
- First byte of the digest.
- A derived shard assignment.

The existing Notebook KAT makes this omission especially visible:

```text
oid starts with:    11
digest starts with: ab
```

The KAT does not state the expected filename.

“Sorted unique” is also incomplete. Does it mean unique by:

- Entire serialized row?
- Native OID?
- Native OID and kind?

The distinction determines the logical Notebook data model.

**Concrete fix:**

Define:

```text
shard_selector(record)
record_identity(record)
record_sort_key(record)
```

Specify whether files containing no records are permitted and whether the two OID-width sections are independent namespaces.

Add a `shard` or `filename` field to each Notebook KAT.

---

## F17 — Notebook kind `4` is unexplained relative to the read-only legacy promise

**Severity: HIGH**  
**Location:** `SPEC.md:144, 159–160`

> where `kind ∈ {1=blob, 2=tree, 3=commit, 4=legacy_h1_commit}`.

And:

> `git-bolt 6.0.0` writes `b31` (`b3` version `1`) exclusively

Kind `4` is explicitly permitted in the new GBNB v3 format, but its lifecycle is not defined.

It is unclear whether:

- A 6.x writer can emit kind `4`.
- Kind `4` is accepted only when reading.
- Migration creates kind `4`.
- Kind `4` and kind `3` may coexist for the same native OID.
- A kind `4` digest is actually an H1 digest.

These statements are not necessarily contradictory, but the specification does not reconcile them.

**Concrete fix:**

Provide a Notebook record-kind matrix specifying digest profile, reader support, writer support, migration eligibility, and identity semantics.

If kind `4` is not part of the new writable format, mark it explicitly as reserved or read-only.

---

## F18 — GBFR v7 is not a binary specification

**Severity: HIGH**  
**Location:** `SPEC.md:153–155`

> Repository-local cache under `.git/bolt-frontier/manifest` uses magic `b"GBFR\0\0\0\x07"` and context `"git-bolt verified frontier v7 b31"` (page context `"git-bolt frontier page v7 b31"`).

This supplies eight magic bytes and two contexts.

It does not supply:

- Manifest layout.
- Page layout.
- Field widths.
- Byte order.
- Page naming.
- Record encoding.
- Digest input boundaries.
- Object-format representation.
- Repository identity representation.
- Cache invalidation metadata.
- Generation identifiers.
- Manifest/page correspondence.

A byte-compatible frontier implementation is impossible from this text.

**Concrete fix:**

Either publish a complete GBFR v7 specification and fixtures, or make frontier caching explicitly optional and implementation-private.

The latter is a meaningful simplification if the cache is not intended to be interoperable.

---

## F19 — Exit codes are categories, not a deterministic error contract

**Severity: HIGH**  
**Location:** `SPEC.md:13–18`

> `1` — policy refusal, missing pin, unsupported format version, or usage error

> `2` — a stated digest or local Notebook record disagrees with the bytes

> `3` — one of `git-bolt`'s own files is damaged or unreadable

> `4` — proof of a Git hash collision (two distinct verified byte strings with one Git OID)

Missing classifications include:

- Invalid native Git objects.
- Missing native Git objects.
- Invalid `bolt-links` syntax.
- Unsupported object formats.
- Invalid annotated-tag structure.
- Invalid lockfile syntax.
- Unreadable repository files.
- Unsupported Notebook versions.
- Invalid index shards.
- Unavailable external dependencies.
- Multiple simultaneous failures.
- Aggregate verification of multiple repositories.

The specification also does not establish whether `refs/bolt/index`, `.bolt/pins.lock`, and frontier files all count as “git-bolt's own files” for exit `3`.

**Concrete fix:**

Publish a normative error-classification table and an aggregation rule.

Specify the exact evidence required for exit `4`, distinguishing it from ordinary disagreement and invalid native object data.

---

# 4. Findings — MEDIUM

## F20 — Syntactic version decoding and profile acceptance are conflated

**Severity: MEDIUM**  
**Location:** `SPEC.md:36–43`; `vectors/b31-kats.json:43–48`

> Given a 32-byte digest `d` (big-endian unsigned 256-bit integer) and a 4-bit format version `v ∈ {0..15}`:

> `v ∈ {2..15}`: reserved; conformant `6.x` implementations MUST fail closed with exit `1`.

The KAT includes:

```json
{
  "name": "ramp_v15",
  "version": 15,
  "b3": "0ca2adj7b1mqn2wwnpzczr7h089j8da6axm7k2mvnjywxqzg049f"
}
```

The literal is consistent with packing a version nibble of `15`.

This is **not necessarily a contradictory KAT**, because a generic codec can represent reserved versions while a 6.x verifier rejects them.

However, the KAT does not distinguish those two expectations.

**Concrete fix:**

Define three separate operations:

```text
EncodeVersionedDigest(digest, version)
DecodeVersionedDigest(text)
RequireSupportedProfile(version, operation)
```

Add machine-readable expected outcomes:

```json
{
  "version": 15,
  "codec_valid": true,
  "verify_6x_exit": 1,
  "write_6x_allowed": false
}
```

Include both possible final-symbol families for reserved versions.

---

## F21 — The meaning of “read-only” must be defined by operation

**Severity: MEDIUM**  
**Location:** `SPEC.md:4, 41, 94, 101, 134, 159`

> `v = 0` ... read-only in `6.x`

The specification uses “read-only” for profiles, binary formats, lockfile versions, and migration sources.

Those are related but distinct policies.

For example, a codec may be capable of serializing a v0 digest for diagnostics or tests even if normal commands must never create new v0 pins.

**Concrete fix:**

Define a profile capability table:

| Operation | H1 | H3/v0 | b31/v1 | Reserved |
|---|---|---|---|---|
| Parse | Defined | Defined | Defined | Defined |
| Verify | Defined | Defined | Defined | Defined |
| Create new pin | Defined | Defined | Defined | Defined |
| Create new commit record | Defined | Defined | Defined | Defined |
| Import existing record | Defined | Defined | Defined | Defined |
| Emit during migration | Defined | Defined | Defined | Defined |

The intended values should be normative, not inferred.

---

## F22 — Prefix lookup semantics stop at the mathematical range property

**Severity: MEDIUM**  
**Location:** `SPEC.md:45, 123`

> prefix lookups of length `2..=51` map cleanly to `[lo, hi]` ranges on the raw 32-byte digest (unaffected by `v`).

The mathematical property is sound.

The operational API is unspecified:

- Raw prefix versus `b3:`-prefixed input.
- Accepted prefix lengths in actual commands.
- Full 52-character lookup behavior.
- Whether prefix lookup is b31-only.
- Empty results.
- Multiple matching digests.
- Multiple OIDs for one digest.
- Ordering of returned candidates.
- Exit codes for ambiguity.

**Concrete fix:**

Define the lookup grammar and result model, including the distinction between a full versioned identifier and an incomplete digest prefix.

Add prefix-range KATs at lengths 2, 3, 50, and 51, plus candidate-selection fixtures.

---

## F23 — GBIX row uniqueness is ambiguous

**Severity: MEDIUM**  
**Location:** `SPEC.md:119–123`

> 1 or more strictly ascending, unique rows of fixed width `32 + oid_len`

> `digest[32] || native_oid[oid_len]`

The most natural interpretation is lexicographic ordering of complete serialized rows. But the specification should say so explicitly.

It does not settle whether multiple native OIDs may share a digest.

This matters particularly because commit canonicalization deliberately omits several classes of native headers.

Additional missing validation rules:

- Whether `oid_len` must match repository storage format.
- Exact rejection of trailing partial rows.
- Whether a valid index can have an empty root.
- Whether shards may be omitted.
- How mixed-width shard sets are handled.

**Concrete fix:**

Define comparison using unsigned bytewise lexicographic order over the selected row key.

State explicitly whether digest-to-OID relationships are one-to-one or one-to-many, and add a multirow KAT demonstrating the intended behavior.

---

## F24 — The GBIX index commit is not actually specified byte-for-byte

**Severity: MEDIUM**  
**Location:** `SPEC.md:116`

> Deterministic commit metadata: author/committer `git-bolt <git-bolt@localhost> 0 +0000`, message `"git-bolt index v3 (b31)\n"`.

Deterministic author, committer, and message are insufficient to determine the native Git commit.

Still unspecified:

- Whether the index commit has parents.
- Parent identity and ordering, if any.
- Exact raw header order.
- Additional permitted headers.
- Whether commit encoding headers are permitted.
- Whether signatures are permitted.
- How empty index state is represented.
- Whether rebuilding identical contents must reproduce the same index commit OID.

**Concrete fix:**

Specify the complete raw index commit template, including parent policy:

```text
tree <native-tree-oid>
author git-bolt <git-bolt@localhost> 0 +0000
committer git-bolt <git-bolt@localhost> 0 +0000

git-bolt index v3 (b31)
```

If this parentless representation is not intended, publish the actual intended template instead.

Supply complete SHA-1 and SHA-256 index repository fixtures.

---

## F25 — The untrusted-index contract does not define lookup and fetch outcomes

**Severity: MEDIUM**  
**Location:** `SPEC.md:123`

> Index data is strictly an untrusted lookup hint; `lookup` and `fetch` verify candidates against the requested digest.

This clearly states that index contents are not verification results.

It does not define:

- Candidate discovery order.
- Whether every candidate must be considered.
- The result when some candidates are unavailable.
- The result when an indexed candidate does not verify.
- Whether an invalid shard invalidates the entire index.
- What happens when the index is absent.
- Whether lookup has a non-index fallback.
- What fetch is allowed to report as successful.

**Concrete fix:**

Define the candidate-selection and result-classification contract independently of index serialization.

Include conformance fixtures for empty, unique, ambiguous, unavailable, and invalid candidate sets.

---

## F26 — Lockfile repository normalization is underspecified

**Severity: MEDIUM**  
**Location:** `SPEC.md:132`

> `repo`: normalized lowercase GitHub `owner/repo` slug, or URL with lowercased scheme and host.

This does not uniquely determine canonical repository strings.

Missing normalization decisions include:

- Accepted schemes.
- Repository URL versus Git transport syntax.
- SCP-style Git remote syntax.
- Trailing slash.
- `.git` suffix.
- Default port normalization.
- Explicit port preservation.
- Percent encoding.
- User information.
- Query and fragment handling.
- Internationalized hostnames.
- IPv6 host representation.
- Path case preservation.
- Whether GitHub HTTPS URLs and GitHub slugs represent the same repository.

**Concrete fix:**

Publish a deterministic normalization algorithm with a closed list of accepted input classes and a table of input-to-canonical-output examples.

State whether normalization is applied when parsing existing lockfiles, writing new ones, or both.

---

## F27 — Lockfile grammar and sorting do not establish a unique canonical file

**Severity: MEDIUM**  
**Location:** `SPEC.md:127–134`

> Body rows (4 tab-separated columns, sorted lexicographically by `(repo, oid)`):

Missing requirements include:

- Character encoding.
- Line ending.
- Terminal newline.
- Empty files and header-only files.
- Blank lines.
- Comments.
- Byte-order marks.
- OID lengths and lowercase requirements.
- Duplicate `(repo, oid)` rows.
- Whether one OID can carry both tree and commit pins.
- Sort order for equal primary keys.
- Whether readers reject noncanonical ordering.
- Exact treatment of whitespace and extra columns.

The supplied KAT demonstrates a single LF-terminated row, but one example does not define a complete grammar.

**Concrete fix:**

Write a normative lockfile grammar with explicit canonical writer rules and accepted reader rules.

Define the identity and ordering key independently.

Add mixed-repository, mixed-OID-width, multirow, empty, and invalid lockfile fixtures.

---

## F28 — The lockfile upgrade algorithm is not specified

**Severity: MEDIUM**  
**Location:** `SPEC.md:134`

> `git bolt lock` verifies existing pins before upgrading to `# git-bolt-pins-v4`.

This does not explain how a three-column historical lockfile becomes a four-column v4 lockfile.

Missing decisions:

- How pin kind is determined.
- How old pins are associated with current workflow references.
- Whether all existing pins or only retained pins must be verified.
- How removed workflow dependencies are handled.
- How unavailable historical dependencies are handled.
- When a new b31 digest is calculated.
- Whether migration can produce an unchanged lockfile.
- What constitutes a completed upgrade.

The specification also does not define how workflow references are discovered.

**Concrete fix:**

Specify the lockfile upgrade as a transformation from a validated old pin set and a resolved new dependency set to a canonical v4 pin set.

Include complete before-and-after fixtures for both v2 and v3.

---

## F29 — Binary decoder length and validity requirements are incomplete

**Severity: MEDIUM**  
**Location:** `SPEC.md:118–122, 141–151`

Notebook count fields have defined endianness, but the complete validity rules are missing.

For example, the inferred exact GBNB file length is:

```text
32 + 53*n1 + 65*n256 + 32
```

The inferred GBWF frame length is:

```text
16 + 53*n1 + 65*n256 + 32
```

These should be normative equations, not left to inference.

Also specify:

- Whether all reserved and flag bytes must be zero on read.
- Whether zero-row shards and frames are accepted.
- Whether extra trailing bytes are permitted.
- How unsupported profile fields are classified.
- What happens when declared counts cannot be represented by an implementation.
- Whether native OID and digest fields are raw bytes in the natural displayed hexadecimal order.

**Concrete fix:**

Publish offset/width tables and exact-length equations for each binary format.

Define structural validity independently of checksum validity and specify the error category for each.

---

## F30 — Resource and representational limits are absent

**Severity: MEDIUM**  
**Location:** `SPEC.md:53–94, 118–151`

There are no normative or implementation-defined limits for:

- Commit header size.
- Header-block count.
- Parent count.
- Gitlink assertion count.
- Tree entry count.
- Tree depth.
- Repository graph size.
- Lockfile row length.
- Notebook shard size.
- WAL frame size.
- WAL frame count.
- Tag body size.

This means independent implementations may disagree on the supported input domain even when they agree on all valid bytes within their respective limits.

**Concrete fix:**

Define which limits are wire-format limits, which are required interoperability minima, and which may be implementation-defined.

Specify a distinct error classification for resource-limit refusal rather than letting it be confused with a digest disagreement.

---

## F31 — Frontier invalidation and explicit-audit behavior need a functional contract

**Severity: MEDIUM**  
**Location:** `SPEC.md:155`

> It is strictly an acceleration cache invalidated on pack/loose/Notebook changes; explicit audit commands (`fsck`, `check`, `id`, `verify`, `coverage`) read raw objects memory-only.

The phrase “memory-only” is not sufficiently precise.

It could mean:

- No use of the frontier cache.
- No persistent memoization.
- No Notebook writes.
- No Notebook reads.
- No reads from Git's ordinary object database caches.
- No repository metadata modifications.

The specification also does not define the observable equivalence between a cached operation and an uncached operation.

**Concrete fix:**

Provide a command-by-command table for:

```text
Reads raw Git objects
Reads Notebook
Writes Notebook
Reads frontier
Writes frontier
Uses temporary persistent storage
```

Require explicitly that optional acceleration mechanisms do not change the normative result of a supported verification operation.

---

## F32 — Command-level conformance is almost entirely absent

**Severity: MEDIUM**  
**Location:** `SPEC.md:123, 134, 155, 160`

The specification references:

```text
lookup
fetch
lock
fsck
check
id
verify
coverage
migrate
```

But does not define their complete input, output, traversal, or state-modification contracts.

For example, there is no normative definition explaining whether a verification command verifies only a selected commit or an entire reachable history.

If command compatibility is outside the intended scope, that should be stated. Otherwise, these omissions make behavioral conformance impossible.

**Concrete fix:**

Create a separate normative CLI behavior document defining each command's accepted object types, traversal scope, persistent effects, result model, and exit codes.

Exact human-readable diagnostics need not be standardized unless other tools depend upon them.

---

# 5. Findings — LOW

## F33 — “All hashes” is broader than the rest of the specification

**Severity: LOW**  
**Location:** `SPEC.md:22`

> All hashes use BLAKE3 `derive_key(context, data)` producing 32 bytes (256 bits).

Native Git SHA-1 and SHA-256 object identities remain part of the design.

The intended meaning is almost certainly all git-bolt-defined digests and checksums.

**Concrete fix:**

Replace with:

> All git-bolt-defined object digests and checksums use BLAKE3 derive-key mode with a 32-byte output. Native Git object IDs retain their Git-defined hash algorithms and representations.

Also state that context strings are encoded as the exact displayed ASCII bytes, without quotes, terminating NUL, or newline.

---

## F34 — The normative version range conflicts with the planned 7.x transition

**Severity: LOW**  
**Location:** `SPEC.md:3–4, 41–43, 161`

> Status: Normative for `git-bolt` 6.0.0 and later

And:

> `git-bolt 7.0.0` removes all pre-`b31` (`v0` / `H1` / `.tsv`) readers

The durable b31 wire format can remain normative after 6.x, while 6.x legacy-reader requirements cannot.

**Concrete fix:**

Separate:

- The stable b31 digest and serialization profile.
- The 6.x Migration Bridge conformance profile.
- Informational future-version plans.

Do not make planned 7.x behavior part of the normative 6.x verification algorithm.

---

## F35 — Frozen historical profile names are not pinned precisely enough

**Severity: LOW**  
**Location:** `SPEC.md:4, 41, 94, 101`

The specification alternates between:

```text
5.0/5.1
5.1.0
Dec 20
blake3-v3
H3
v0
```

The intended equivalence is understandable, but an independent verifier needs one canonical historical profile definition.

**Concrete fix:**

Assign an immutable profile identifier and pin the exact normative historical document revision and corresponding KAT set.

Use historical release numbers only as informative aliases.

---

## F36 — The local data-directory selection contract is absent

**Severity: LOW**  
**Location:** `SPEC.md:138, 160`

> Default directory: `<data_dir>/git-bolt/notebook/b31`

`<data_dir>` is never defined.

This affects interoperability particularly for migration, where the implementation must discover an already existing historical Notebook.

**Concrete fix:**

Specify platform-specific default-directory discovery, environment overrides, explicit configuration precedence, and the relationship between legacy and current paths.

Alternatively, declare path selection outside core wire-format conformance and define it in the CLI specification.

---

# 6. Known-answer test audit

## 6.1 No demonstrated literal digest contradiction

I do not find an established contradiction between the supplied KAT literals and the stated encoding rules from inspection alone.

I would **not** report `ramp_v15` as a bad encoded digest. Its problem is that the expected verifier behavior is missing.

The following properties are visibly consistent:

| KAT | Observation |
|---|---|
| `zero_v0` | Zero digest and version 0 end in `0` |
| `zero_v1` | Zero digest and version 1 end in `1` |
| `ones_v0` | Odd digest and version 0 end in `g` |
| `ones_v1` | Odd digest and version 1 end in `h` |
| `ramp_v0` | Digest ends in `12`; final symbol `0` |
| `ramp_v1` | Digest ends in `12`; final symbol `1` |
| `ramp_v15` | Digest ends in `12`; final symbol `f` |
| Commit digest | Digest ends in `79`; final symbol `h` |
| Gitlink tree digest | Digest ends in `05`; final symbol `h` |
| GBIX shard | `171` corresponds to hexadecimal `ab` |
| GBIX header | Expresses v3, profile 1, SHA-1 width |
| GBNB header | Expresses v3 and profile `b31\0` |
| Pins v4 | Demonstrates a four-column, LF-terminated row |

The actual BLAKE3 commit digest, tree digest, and Notebook checksum still require independent computation before they can be certified as correct.

### Expected structural lengths

The specification implies the following lengths for the supplied fixture shapes:

| KAT component | Expected bytes |
|---|---:|
| Raw digest | 32 |
| Crockford representation | 52 ASCII bytes |
| Canonical two-parent commit in the supplied fixture | 301 |
| Canonical single asserted gitlink tree | 44 |
| Single-row SHA-1 GBIX shard | 60 |
| Single-row SHA-1 GBNB shard | 117 |
| Equivalent single-row SHA-1 GBWF frame, currently missing | 101 |

These lengths should be included as machine-readable expectations and checked automatically.

---

## 6.2 The KAT suite is much too small for the normative claims

**Severity: HIGH — F37**  
**Location:** `vectors/b31-kats.json:1–81`

There are seven textual encoding cases, one commit canonicalization family, one tree serialization case, and three persistence/text-format examples.

That is a useful starting point. It is not an adequate independent conformance suite for the specified system.

### Missing coverage by subsystem

| Subsystem | Present | Missing |
|---|---|---|
| Base32 | Seven valid encodings | Invalid text and profile acceptance |
| Blob | None | All blob digest KATs |
| Tree | One asserted gitlink | Ordinary entries, directories, empty tree |
| Gitlink | One resolved serialization | Native SHA-1, native SHA-256, resolution context |
| Commit | One two-parent family | Root, single parent, octopus and boundary cases |
| `bolt-links` | Future-header omission | Valid b31 record parsing and correspondence |
| Tags | None | All tag-name and trailer parsing |
| Legacy | Textual v0 only | Actual H1/H3 object verification |
| GBIX | Single SHA-1 row | SHA-256, multirow, full index |
| GBNB | Single SHA-1 commit row | Mixed widths, other kinds, shard selection |
| GBWF | None | Entire format and replay semantics |
| GBFR | None | Entire format |
| Pins | One v4 tree row | Commit pins, normalization, legacy upgrade |
| Migration | None | All migration behavior |
| Exit codes | None | Entire error taxonomy |

---

## F38 — The commit parity KAT is a unit test, not an end-to-end Git interoperability test

**Severity: MEDIUM**  
**Location:** `vectors/b31-kats.json:50–62`

The test supplies:

```json
"tree_hex": "1111...",
"parents_hex": [
  "2222...",
  "3333..."
]
```

These are injected canonical digest inputs.

The raw native commits contain synthetic native OIDs. No actual corresponding tree, parent objects, or independent Git-produced compatibility mapping are supplied.

This is perfectly appropriate for a commit canonicalizer unit test.

It does not establish that an implementation can:

- Read the objects from Git.
- Resolve the correct parent and tree identities.
- Compute the supplied parent and tree digests.
- Traverse a dual-format repository.
- Produce equivalent complete-history results across both storage formats.

**Concrete fix:**

Retain the existing KAT, but classify it explicitly as a canonicalizer unit test.

Add small, self-contained, Git-generated object-graph fixtures with expected native object identities and b31 identities for every object.

---

## F39 — KATs do not encode expected rejection outcomes

**Severity: MEDIUM**  
**Location:** `vectors/b31-kats.json:1–81`

The normative specification emphasizes typed error outcomes, but the JSON has no common representation for them.

A conformant test harness needs to distinguish:

```text
Expected successful syntactic decode
Expected successful verification
Expected unsupported profile
Expected invalid encoding
Expected invalid native structure
Expected digest disagreement
Expected damaged storage format
```

**Concrete fix:**

Define a schema for operation-specific tests, for example:

```json
{
  "name": "reserved_profile",
  "operation": "verify_digest",
  "input": {
    "text": "b3:..."
  },
  "expected": {
    "status": "unsupported_profile",
    "exit": 1
  }
}
```

For storage-format tests, include both the expected logical records and expected serialized bytes.

---

## F40 — The claimed independent KAT provenance is not reproducible from this partition

**Severity: LOW**  
**Location:** `SPEC.md:5`

> Machine-readable independent golden KATs: [`vectors/b31-kats.json`](vectors/b31-kats.json) (generated by `tools/gen_b31_vectors.py` with pure-Python `tools/blake3_ref.py`).

Neither generator nor reference primitive implementation is supplied.

This does not invalidate the vectors. It means the claim of independent generation cannot be evaluated from the supplied material.

**Concrete fix:**

Ship the generator, its reference implementation, reproducible generation instructions, and a check that regeneration yields exactly the committed JSON data.

The reference BLAKE3 primitive should itself be checked against independently published standard BLAKE3 test vectors.

---

# 7. Recommended specification restructuring

The cleanest improvement is not to keep expanding the current 161-line document into one monolithic specification.

Separate protocol layers with different stability and compatibility requirements.

| Document | Normative contents |
|---|---|
| `CORE.md` | Digest primitives, text encoding, profiles, canonical blobs, trees and commits |
| `LINKS.md` | Header grammar, record correspondence, gitlink resolution |
| `GIT-COMPAT.md` | Native Git validity and dual-format identity semantics |
| `PINS.md` | Tag names, trailers, pin composition, lockfile grammar |
| `INDEX.md` | GBIX serialization, construction, lookup semantics |
| `NOTEBOOK.md` | GBNB, GBWF, logical record identity and persistence |
| `LEGACY.md` | Immutable H1/H3 and historical storage formats |
| `MIGRATION.md` | Source discovery, compatibility and migration state machine |
| `CLI.md` | Command behavior, state effects, error classification |
| `CONFORMANCE.md` | Required KATs and conformance profiles |

GBFR could remain implementation-private if independent readers are not expected to consume it.

That would eliminate a substantial specification burden without compromising the interoperability of the actual user-facing formats.

---

# 8. Minimum release acceptance criteria

Before calling the Migration Bridge specification independently implementable, I would require:

- [ ] All historical normative dependencies delivered and version-pinned.
- [ ] Unique semantics for contextual versus persistent tree digests.
- [ ] Complete gitlink assertion-resolution contract.
- [ ] Explicit Git SHA-1/SHA-256 interoperability contract.
- [ ] Complete native object and commit-header parsing rules.
- [ ] Complete `bolt-links` cardinality and correspondence rules.
- [ ] Deterministic tag and lockfile grammars.
- [ ] Explicit binary record identities, shard selection, and ordering.
- [ ] Normative WAL replay and persistence behavior.
- [ ] Normative migration outcome and restart behavior.
- [ ] Complete error classification.
- [ ] Independent positive and negative KATs for every required subsystem.
- [ ] At least one independent implementation passing the published conformance suite without consulting the Rust implementation.

The last requirement is especially valuable. A clean-room implementation is an effective way to identify places where the intended protocol exists only in the original author's assumptions.

---

# 9. Final numbered findings register

Sorted by severity.

| # | Severity | Finding |
|---:|---|---|
| 1 | **CRITICAL** | Required legacy specifications absent |
| 2 | **CRITICAL** | Context-dependent tree hashing lacks a persistent identity model |
| 3 | **CRITICAL** | Verified gitlink assertion semantics undefined |
| 4 | **CRITICAL** | Cross-object-format compatibility protocol incomplete |
| 5 | **CRITICAL** | Migration merge and completion protocol absent |
| 6 | **HIGH** | Native Git object validation unspecified |
| 7 | **HIGH** | Git tree accepted language and mode emission incomplete |
| 8 | **HIGH** | Native commit parsing preconditions incomplete |
| 9 | **HIGH** | Commit newline and block boundaries underspecified |
| 10 | **HIGH** | `bolt-links` correspondence and cardinality incomplete |
| 11 | **HIGH** | Unknown-algorithm and legacy dispatch incomplete |
| 12 | **HIGH** | Digest-bound tag grammar incomplete |
| 13 | **HIGH** | Anchor trailer parsing not deterministic |
| 14 | **HIGH** | Pin composition and verification scope incomplete |
| 15 | **HIGH** | WAL logical replay and persistence semantics absent |
| 16 | **HIGH** | Notebook sharding and uniqueness unspecified |
| 17 | **HIGH** | Legacy Notebook kind lifecycle unexplained |
| 18 | **HIGH** | GBFR binary specification absent |
| 19 | **HIGH** | Exit-code classification incomplete |
| 20 | **HIGH** | KAT suite insufficient for claimed conformance scope |
| 21 | **MEDIUM** | Generic version decoding conflated with profile acceptance |
| 22 | **MEDIUM** | Read-only profile capabilities not defined by operation |
| 23 | **MEDIUM** | Prefix lookup operational semantics incomplete |
| 24 | **MEDIUM** | GBIX ordering and uniqueness ambiguous |
| 25 | **MEDIUM** | GBIX index commit not specified byte-for-byte |
| 26 | **MEDIUM** | Lookup and fetch outcomes incomplete |
| 27 | **MEDIUM** | Repository normalization incomplete |
| 28 | **MEDIUM** | Lockfile grammar and ordering incomplete |
| 29 | **MEDIUM** | Lockfile upgrade transformation absent |
| 30 | **MEDIUM** | Binary decoder validity requirements incomplete |
| 31 | **MEDIUM** | Resource and representational limits unspecified |
| 32 | **MEDIUM** | Frontier invalidation and audit command effects ambiguous |
| 33 | **MEDIUM** | Command-level conformance absent |
| 34 | **MEDIUM** | Commit parity KAT does not establish Git interoperability |
| 35 | **MEDIUM** | KAT rejection and expected-error schema absent |
| 36 | **LOW** | “All hashes” overstates BLAKE3 scope |
| 37 | **LOW** | Normative version range mixes 6.x and 7.x requirements |
| 38 | **LOW** | Historical profile aliases not pinned precisely |
| 39 | **LOW** | Data-directory selection unspecified |
| 40 | **LOW** | Independent KAT provenance not reproducible from supplied files |

**Total: 5 CRITICAL, 15 HIGH, 15 MEDIUM, 5 LOW.**

## Verdict: **BLOCK**

**Block publication of these two files as a complete, independently implementable normative specification for `git-bolt 6.0.0`.**

The version-nibble design is coherent. The new digest format is promising. The basic canonicalization rules are a useful foundation. I found no demonstrated reason to discard the `b31` encoding or redesign the user-facing `b3:` notation.

The blocker is that too much of the advertised Migration Bridge remains an implicit implementation contract.

An engineer can implement the **codec** from these files. They cannot implement the complete **protocol** from these files.