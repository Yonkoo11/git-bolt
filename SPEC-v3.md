# git-bolt v3: what a commit header must say

Development specification · 2026-12-16 · Profile `git-bolt-blake3-v3` · [Example bytes](vectors/v3.json)

This specifies new commit headers, not a release or a change to [the permanent v1 profile](SPEC.md). All requirements below are normative except explanations, examples and the conformance plan.

**A header is evidence about the objects it names. The commit carrying it tells us which of those objects, if any, are its current tree and parents.** Never use the second fact to fill in the first.

Example: a commit names tree `T` and parent `A`. A rebase keeps `T`, changes the parent to `B`, and copies the header. We can still check `T`. We can still check the statement about `A` if we encounter `A`. We have no statement about `B`. Comparing the digest of `A` with the contents of `B` would be a verifier error. The released `bolt-parent blake3 <digest>` has no `A` in it; a new reader cannot recover that missing fact in general.

## 1. Hard requirements

| Direction | Requirement |
|---|---|
| v1 or v2 → v3 | **Read and check all historical artifacts under their original rules**, including in mixed histories. No re-stamping, re-tagging, conversion or new key required. Old invalid evidence must not become valid. |
| v3 → Git | Valid native commits in **both SHA1DC Git and SHA-256 Git**, with or without stamping. No patched Git, server, centralized registry or mandatory signing service. |
| v3 → v3 | **Only new entries when stamping.** One writer across hooks, CLI and library. No dual write, shadow v1 header, positional-only parent, old-format switch or fallback. |
| v3 → v1 or v2 | **Explicit non-goal.** Old tools may ignore, misunderstand or reject v3. Do not choose bytes, add a mode, or impose a test to accommodate them. Breaking old programs deliberately is not the goal either. |

Reading an old object, retaining it as a parent, or transferring it unchanged is not emitting a stamp. Stamping remains opt-in. An ordinary Git commit is valid input, including between two stamped commits.

## 2. What every new stamp has to express

These rules separate the meaning of an observation from its wire encoding (§3).

1. **Every digest has an unambiguous subject.** The complete observation key is `(measurement profile, Git object format, object kind, full native object ID, measurement context)`. The observed value is the full 32-byte BLAKE3 digest. The carrier, branch, parent position, observation count and local checkout are not part of that key.
2. **One snapshot of the direct links.** Record the actual root tree once, then **every actual parent with its own Git ID and canonical commit digest**, in Git order, retaining multiplicity. A root has no parent entries. Record the exact submodule assertions used to measure the tree. The observation for a parent means the same thing when it becomes a second parent or ceases to be a parent.
3. **Two independent comparisons.** Match observations to objects by name and context. Separately compare the recorded tree and ordered parent vector with the carrier's actual links. A partial match is useful. Neither missing nor extra links nor a different order are digest contradictions. Never splice fragments from several records to claim one complete stamp.
4. **No circular self-reference.** Do not put the final Git ID of the containing commit inside itself. Its own header checks outgoing links, not its own author, message, signer, time, review or publication. A child can name that commit once it exists. An independently pinned canonical commit digest can cover the tip itself.
5. **A measurement is reproducible without the original writer.** Use raw stored Git objects, not a checkout, a pretty print, replace refs, inferred parents or a silent lazy fetch. Derive the digest from the actual object graph, not from the claim being tested. Plain commits do not interrupt the recursion. Missing inputs give incomplete coverage, not a fabricated value.

## 3. Header bytes

Use one Git extension header, **one physical line**. This keeps the tree and its submodule context together even in a tool that only knows how to copy, duplicate or drop whole headers. It also records the original parent order without a group ID, per-line indexes or a count.

```text
record = "bolt-links blake3-v3 " F " t=" pair *(" p=" pair) *(" g=" pair) LF
pair   = oid ":" digest
F      = "sha1" / "sha256"
```

Literals are case-sensitive ASCII; `*` means zero or more. One space exactly where shown, no trailing space, wrapping, continuation, tab or CR. All hex is lowercase, fixed width, with leading zeros retained. No abbreviations, revision expressions or absent-parent placeholders.

| Source format `F` | Native OID, left of `:` | BLAKE3, right of `:` |
|---|---:|---:|
| `sha1` (including SHA1DC) | 20 bytes / 40 hex | 32 bytes / 64 hex |
| `sha256` | 32 bytes / 64 hex | 32 bytes / 64 hex |

SHA1DC is a SHA-1 implementation with collision detection, not a third Git object format. Determine the writer's format from **Git storage**, not an abbreviation, display preference or compatibility alias. Parse the native `tree` and `parent` lines in that storage format. Parse a copied record using its **declared source** format. A well-formed `sha1` record copied into a `sha256` commit still names SHA-1 objects; it gives no direct SHA-256 coverage. A 40-hex ID declared `sha256` is malformed. Do not translate, pad, truncate or swap the two 64-hex fields. Refuse unsupported repository formats.

- `t` is a tree. `p` and `g` both name commits: an immediate parent and a submodule target, respectively. A commit observed in both roles must agree under the same profile and format.
- `g` is a finite map `G`, sorted strictly by native OID bytes, one entry per distinct asserted ID. No `g` means the empty map. Every key must occur at least once as a `160000` target in the named tree, including subdirectories. All occurrences use the same assertion. No unrelated links, no conflicting duplicates. Parent order is **not** sorted.
- Write immediately after the complete `committer` block of a valid new commit. Preserve native tree/parent placement. Read only complete top-level headers before the first blank line, never a message, a continuation of another header or an embedded `mergetag`. Preserve unrelated bytes, including non-UTF-8 bytes and final-newline distinctions. Apply the metadata limit (64 MiB as in v2) to the final object; refuse rather than truncate or split a record.
- On `bolt-links`, require a nonempty ASCII graphic algorithm token. For `blake3-v3` enforce this entire grammar; a bad field, unsupported `F` or extra field is malformed, not an unknown algorithm. A different token is unsupported here; keep its payload opaque. The legacy token is meaningful only in its own syntax.

An actual one-parent example, one line:

```text
bolt-links blake3-v3 sha1 t=c6146aedb32e10d481ac7392b6ca5aab2d5575ed:5d4f524a0cc3c211987c265729a05697aae0049ad78176212a6de88db43153b0 p=f6a24a4d68979e722805026913c7aa64d9d8e370:8b7d2c9ccb92ee62a3ce9c4bc781c0792987a41a8f6cf3b31e3e3b7561aab84d
```

With LF, `134 + 108 × (#p + #g)` bytes for SHA-1 or `160 + 132 × (#p + #g)` for SHA-256. A one-parent commit without submodule assertions costs 242 or 292 bytes.

In the [examples](vectors/v3.json), that exact line is in both `188d1b03d…` and `ca45853f4…`. The first has parent `f6a24a4d6…`, the second `a896c1fbd…`. Only the first has a matching parent observation. Both have the same matching tree.

## 4. What is hashed

Both released application generations use **`git-bolt-blake3-v1`**, token **`blake3`**. [The permanent mapping and upgrade rule](https://github.com/servil-software-factory/git-bolt/blob/b659ea51b7b2a9b3a730e6530b8d3bda166589cd/SPEC.md#01-canonicalization-profile-git-bolt-blake3-v1) require **both a different profile and a different algorithm token** for incompatible overlay semantics. This specification assigns `git-bolt-blake3-v3` and `blake3-v3`, respectively. The application version is not how we choose the hash.

**H1** is the unchanged historical calculation. **H3** reuses the three BLAKE3 derive-key contexts and the canonical blob, sorted tree and commit encodings of [§§1–2](https://github.com/servil-software-factory/git-bolt/blob/b659ea51b7b2a9b3a730e6530b8d3bda166589cd/SPEC.md#1-hash-function-and-domain-separation), with these explicit rules:

- `t` measures `Tree3(T,G)`. Encode a gitlink as `02 || asserted digest` when in `G`; otherwise `01 || native SHA-1` or `03 || native SHA-256` (one-byte tags, binary IDs). Use **only that record's** `G` for its tree observation. A different tree never inherits the map merely because it contains some of the same submodules.
- `p` and `g` measure `Commit3(X)`. Replace the actual tree and ordered actual parent IDs of `X` by the actual tree digest and recursively computed `Commit3` values. Keep the original retained metadata, message and separator rules, and canonicalize every top-level `mergetag ` header block:
  1. Unfold the `mergetag ` block into raw embedded tag bytes (strip `"mergetag "` from line 0, strip a single leading space `0x20` from each continuation line, join with `\n`, and append a trailing `\n`).
  2. Split at the first `\n\n` into embedded tag headers and optional body (stripping the appended trailing `\n` from the header block when no `\n\n` separator exists).
  3. In the embedded tag headers, omit any `gpgsig ` or `gpgsig-sha256 ` header block (and its continuation lines); for a single-line `object <hex>` header, if `<hex>` equals a native `parent <hex>` header of `X`, replace it with `object <64-lower-hex-Commit3(parent)>`, otherwise if `<hex>` is a valid lowercase 40-hex or 64-hex Git object ID (e.g., a nested `type tag` target) omit that `object ` line; retain all other embedded tag headers (`type`, `tag`, `tagger`, custom headers) verbatim.
  4. In the embedded tag body (when present), truncate at the first line beginning with one of Git's four signature armor prefixes (`-----BEGIN PGP SIGNATURE-----`, `-----BEGIN PGP MESSAGE-----`, `-----BEGIN SIGNED MESSAGE-----`, `-----BEGIN SSH SIGNATURE-----`, matching `gpg-interface.c` for both LF and CRLF armor). This is a deterministic lexical canonicalization, not cryptographic signature verification.
  5. Re-fold the canonical embedded tag (after stripping a single trailing `\n`) back into a `mergetag ` header block (`"mergetag "` on line 0, `" "` on each subsequent line).
  In addition to the historical exclusions (including old overlays, signet and signature blocks), omit the recognized v3 observation lines from H3. Keep unknown `bolt-links` algorithms and other custom headers as ordinary bytes. An old H1 calculation still retains **all** `bolt-links` lines and raw `mergetag` blocks verbatim. H1 never changes retrospectively.
- To compute `Commit3(X)`, use the unique `G` from well-formed v3 records **on X** matching X's actual format and tree, independently of parent agreement. Do not import evidence from any other carrier. If none matches, use the legacy map of an applicable legacy stamp under its historical rules, otherwise the empty map. Legacy submodule assertions remain H1 assertions; using their original tree encoding does not certify a submodule under H3. Distinct applicable v3 maps make the interpretation ambiguous: report it, do not pick one by order or by which digest passes. No definitive H3 in that case. Keep any unambiguous individual findings.
- Never use an unverified `t` or `p` digest as the computed result. A `g` value is explicitly **an assertion** in the superproject encoding. Checking the superproject verifies its commitment to that value, not the contents of the separate repository. Report native-ID-only, asserted and independently verified submodules separately.

This context matters: [the published SHA-1 vectors](https://github.com/servil-software-factory/git-bolt/blob/b659ea51b7b2a9b3a730e6530b8d3bda166589cd/vectors/v1.json) give the same tree `f5abccaf…` digest `da92f048…` with no assertion and `404bc079…` with one. **These do not disagree.** Two different digests for the same submodule commit under the same profile and format *do* disagree. Never put an overlaid tree measurement into a context-free tree slot.

On a fully checked historical graph with no v3 records and no `mergetag` headers, H3 reproduces H1's numerical values: same leaves, same tree encodings and same ordered parent values all the way up. Do not assume equality once v3 records or `mergetag` headers occur. An ordinary normalized SHA-1/SHA-256 pair — including signed commits and Git `extensions.compatObjectFormat`-converted `mergetag` merges — has identical canonical H3 values despite entirely different native IDs (except where unasserted gitlinks or other changed retained bytes differ).

## 5. Verification and copy behavior

Compare all observations in the requested scope by their keys, regardless of traversal order. Use independently computed objects in that scope and applicable prior evidence, even if the observation is no longer on a current edge. An old name is not an instruction to fetch or traverse arbitrary additional objects. Do not throw away an intact record just because its tree or one parent is inapplicable.

| Input | Required conclusion |
|---|---|
| Same tree, `A` replaced by `B` | Check the tree. Keep the claim about `A`; `B` is uncovered by it, even if their canonical digests happen to agree. |
| New tree, unchanged parents | Keep the parent checks. Do not apply the old tree or its `G` to the new tree. |
| Parents `[A,B]` become `[B,A]`, `[A]` or `[A,B,C]` | Check every shared subject. The original vector no longer describes the current links. Not a parse error. |
| Only author, message, timestamp or signature changes | Links can still match. Retained metadata affects the canonical commit digest; a signature-only change does not. Recheck signatures separately. |
| Missing, detached, foreign or unsupported | No coverage for the missing subject. If the named object isn't in scope, leave it unchecked. A missing **required** object is an explicit incomplete/store result. |
| Same key, same digest | Agreement. Identical copies count once, never as independent witnesses. |
| Same key, different digests | Contradiction, even on an otherwise old record. Report both sources. Fail the affected check; distinguish disagreeing claims, disagreement with recomputation, and disagreement with prior or authenticated evidence. No last-wins, majority vote or silent repair. |
| Malformed known record, wrong object kind, or non-occurring `g` on a checked tree | Report the specific invalidity. Never reinterpret as plain or fall back to a different profile. An unknown profile is unsupported, not verified. |

A malformed `bolt-links` header makes its carrier `malformed`, with no H3 digest, even if another `bolt-links` header on the same commit is well formed.

A **structurally current v3 stamp** requires one record in writer form, exact native format and tree, and the entire ordered parent vector. Extra copied records may be informative but are not writer form. A byte-identical copy of the current record is such an extra record: it counts once as an observation, so the commit has no stamp in writer form. **Verified superproject links** additionally require recomputing the tree with its exact `G` and every parent digest, with no required object or comparison missing. A shallow cutoff is not a root; if it prevents recomputation, report partial coverage. Report ancestry, which commits themselves carry stamps, independent submodule checks and authentication separately. A stamp policy may reject missing current coverage without claiming tampering.

For `A ← B ← C`, a correct parent observation in `C` can check the canonical content of `B` and its history through `A` even when `B` has no stamp or carries an obsolete one. It does not rehabilitate `B`'s stamp. In a merge, an incomplete or unclaimed branch must not suppress checks on another branch.

**The copy guarantee:** with correct original observations and a stable, single-valued measurement for each key, every original pair has the form `(k, D(k))`. Copying, moving, repeating or deleting whole records changes neither half of a surviving pair. No sequence of those operations alone can create a digest contradiction. It can destroy coverage. This does not cover arbitrary edits, incorrect original claims, or legacy positional parent headers. An unauthenticated first copy is not proof of provenance; the guarantee is not detection of every substitution or evidence of malicious intent. An independent H3 pin protects the canonical content, not the literal omitted header. To authenticate the header itself, verify a signature covering its exact bytes.

## 6. Writer transaction

1. Work only on an authorized new candidate. Establish its final actual tree and parent IDs first. Rebuild unpublished stacks parent-first. Do not mutate history on receipt or make a failed verification green by overwriting its evidence.
2. Independently obtain the tree and every parent measurement through the actual graph. For each `g`, verify the exact referenced submodule commit before asserting its digest. Without an assertion the native link remains explicitly weaker. Never silently downgrade a required assertion, skip an unavailable parent, or issue an apparently complete stamp from a shallow shortcut. If required inputs, permissions or checks fail, issue no stamp.
3. Emit exactly one new record. On an authorized regeneration, replace recognized old and new stamps **in the new candidate only**. Do not copy old positional claims into it. Preserve unrelated headers and body bytes. If preserving a foreign extension is incompatible with the new-only form, decline the rewrite rather than delete it. Same names, format, order and measurements give identical record bytes. Rechecking an already correct v3 candidate requires no rewrite.
4. Never carry a signature across a byte change as if it still signed the new payload. Respect `bolt.resign`, Git's signing configuration and actual signing authority; verify and re-sign when authorized, otherwise leave the original intact and report that stamping did not occur. Re-read the final raw object and check its links, signature if required and final Git ID. A stamp alone says nothing about whether that object passed CI or was published.

## 7. Compatibility is an acceptance test, not just a parser

| Historical input | v3 obligation |
|---|---|
| Commit headers | Read `bolt-tree blake3 <tree-oid> <digest>`, ordered `bolt-parent blake3 <digest>` and `bolt-gitlink blake3 <sub-oid> <digest>` in their native widths. Preserve legacy validation, companion tokens, continuation and omission rules, stale/absent/unsupported vs malformed vs mismatch, signed commits and plain ancestry. A changed tree with matching parent count can be stale; a changed count is malformed under the old rule. A positional parent mismatch on a still-applicable stamp remains a failed legacy check, **not** a new named observation about the current parent. |
| Mixed generations | Support old → plain → new and new → old where the old writer produced an object, including merges. Each expectation selects its own profile **throughout its graph**: an old child checks H1 of its parent; a v3 child checks H3. On a carrier with both families, evaluate each separately. It is not v3 writer form. Never use a good result to mask a required failure. A historical artifact's literal H1 evaluation remains available even if an old opaque field resembles a new header. |
| IDs, refs and tags | Keep unversioned old expectations and `blake3-<64 hex>` ref pins on H1, including `+`, `/` and `.` forms. Reproduce the peeled target commitment for lightweight and annotated name-only tags. Preserve direct-ref and pin-agreement checks, tag target types, cycle and 64-layer limits. Never require a v2 trailer on a v1 tag. Tag text, tag signature and peeled commit have different scopes. |
| v2 anchors | Support signed and explicitly unsigned annotated tags, plain names or digest-bound names, plain or stamped targets. Check `Bolt-Tree: blake3:<digest>` and `Bolt-Commit: blake3:<digest>` at their exact scopes. Preserve signed name, armor boundary, duplicate rejection, name/body agreement, tree-only and full-history rules. Verify required signatures with Git on the same immutable tag object. A name pin is not a signature. |
| Durable v2 state | Read `# git-bolt-notebook-v1` flat files and sharded directories, `# git-bolt-policy-v2` including personal layers, and `# git-bolt-pins-v2` lockfiles. Preserve prior observations and cross-kind conflict checks, tree/commit scopes, signed-tag requirements and no-downgrade rules. Compare old entries under H1. Never insert an unverified claim or a different profile into a legacy measurement slot. |
| Installations and other output | Handle existing global/local `hook.bolt-*` registrations, historical hook entry points, `bolt.missing`, `bolt.resign`, `bolt.notebook` and disabled/read-only/stamping modes without enabling mutation or leaving two active writers. Preserve the meaning of old exported IDs, JSON profiles and receipts. Discard or safely recompute disposable `GBC1`/`GBC2` caches, never treat them as authoritative evidence. Any other persisted v1/v2 artifact discovered is in scope, not an exemption. |

The [historical specification](https://github.com/servil-software-factory/git-bolt/blob/b659ea51b7b2a9b3a730e6530b8d3bda166589cd/SPEC.md) remains the reference for those checks. A valid old stamp still counts for a historical strict check on that target; requiring v3 writer form specifically is a different policy. `--no-shallow` is an ancestry requirement, not a demand for a stamp on every ancestor. Old explicit pins are not “try H3, then H1.” Any future external encoding of H3 needs an unambiguous profile discriminator; **do not put H3 under a label that promises H1**. No new tag syntax, policy rollout or ABI change is decided here.

## 8. What would demonstrate conformance

- Freeze real artifacts from **1.0.0, 1.1.0, 1.2.0, 1.2.1, 1.3.0 and 2.0.0**. Require the original canonical bytes, digests and relevant accept/reject outcomes. Include the [SHA-1 corpus](https://github.com/servil-software-factory/git-bolt/blob/b659ea51b7b2a9b3a730e6530b8d3bda166589cd/vectors/v1.json) (14 positive, 11 reject) and [SHA-256 corpus](https://github.com/servil-software-factory/git-bolt/blob/b659ea51b7b2a9b3a730e6530b8d3bda166589cd/vectors/v1-sha256.json) (6 positive, 2 reject), plus old tags, anchors, notebooks, configs and pins. Include historical signatures and negative cases, not only today's parser.
- For both formats require byte-exact new output for root, single parent, ordered and octopus merge, repeated parent where supported, gitlinks and mixed histories. Require identical re-stamping, no legacy entries, no signature loss. Check that stock Git reads exactly the intended links and passes strict object checks.
- Test the §5 table, including independent moves, copies, deletion, order and count changes, context changes, unsupported companions, malformed records, equal-width fields, missing objects and one shallow merge side. Check that one altered digest for the **same** subject fails while a mere change of carrier never manufactures a contradiction. Include a real ordinary rewrite. Verify both reader and writer against independent expected bytes. **No old-reader-on-new-output gate.**

**Example provenance.** Stock Git 2.54.0 and 2.56.0 (both `SHA1_DC` builds) each round-tripped [eight examples](vectors/v3.json) in each object format, checked native links and passed `git fsck --strict`. This includes a same-tree reparent and a reordered merge with the line copied intact: Git accepts them, while the current-link test must distinguish them. `b3sum 1.8.7` measured the hand-specified canonical example bytes. This checks the Git container and reference input, not conformance of an implementation.

**Conformance cases.** [`vectors/v3-conformance.json`](vectors/v3-conformance.json), generated by `tools/gen_v3_conformance_vectors.py`, lists malformed records and verification cases from §§3–5 and 7 in both object formats, with the expected `git bolt check --json` outcome and v3 digest of each.

**Historical artifacts.** [`vectors/history.json`](vectors/history.json), frozen by `tools/freeze_history_vectors.py`, holds commits, tags, a workflow pin lock and a Notebook made by 1.0.0, 1.1.0, 1.2.0, 1.2.1, 1.3.0 and 2.0.0 with their own hooks (SHA-256 repositories from 1.2.0), with each release's own IDs, verification outcomes and verdicts on altered copies.

**Writer output.** [`vectors/v3-writer.json`](vectors/v3-writer.json), frozen by `tools/freeze_writer_vectors.py`, holds candidate commits made by Git in both object formats (root, single parent, merge, octopus merge, repeated parent, gitlinks into two submodules that each hold a commit the other lacks, plain and 2.0.0-stamped parents, amended commits still carrying an old stamp, an already stamped commit, foreign headers, SSH-signed commits stored unsigned, an encoding header without a final newline, a mergetag) and what the writer must emit for each, computed by `tools/gen_v3_conformance_vectors.py`.
