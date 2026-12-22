# git-bolt v6.0.0 — Partition p01-spec-kats-lean

**Candidate:** `6287c845680ca3a85563d9118d48251deb2eac78`  
**Verdict: `FIX_FIRST` — specification and formal-model conformance**

I reviewed all four supplied files for functional correctness, internal consistency, cold implementability, and interoperability. I can report those conformance findings, but not conduct vulnerability discovery or cryptanalytic testing.

The principal release-readiness issue is that **the Lean model does not implement the normative `b31` canonicalization for every represented input**, including an input explicitly covered by the published KATs. There are also unresolved normative choices concerning gitlink serialization, cross-format compatibility, historical-profile dispatch, and recovery semantics.

This is a static review of the supplied artifacts. The Rust implementation, vector generator, historical vectors, and build environment were not supplied. I have not executed Lean or independently recomputed the BLAKE3 outputs. Findings below distinguish demonstrated discrepancies from specification ambiguities.

## Findings summary

| ID | Severity | Location | Defect |
|---|---|---|---|
| P01-01 | High | Lean / SPEC / KAT | Absent-body canonicalization disagrees with published KAT |
| P01-02 | High | SPEC §3.2, §5.2 | Gitlink serialization depends on an undefined local-resolution choice |
| P01-03 | High | SPEC §4 | Cross-format asserted-gitlink compatibility is underspecified |
| P01-04 | Medium | Lean / SPEC §3.3 | Signature-header classification is broader in Lean |
| P01-05 | Medium | SPEC §5.2 / LEGACY | Historical tree-trailer evaluation lacks profile dispatch |
| P01-06 | Medium | SPEC §4 | Parent-claim correspondence is not fully specified |
| P01-07 | Medium | SPEC §8.2 | WAL repair semantics conflate incomplete frames and checksum failures |
| P01-08 | Medium | KAT | Multi-entry tree vector does not represent a single native Git tree |
| P01-09 | Medium | Lean | Header-invariance corollary overstates what is proved |

---

## P01-01 — High — Lean absent-body canonicalization contradicts the published KAT

**Location:** `lean/GitBolt/Canonical.lean` — `canonicalCommitB31`

```lean
  match body with
  | some b => base ++ "\n" ++ b
  | none => base
```

**Conflicting normative text:** `SPEC.md`, §3.3, step 4:

> If `body_opt = None` and (at least one header block was kept OR there was at least one parent): remove the single final `\n` so the canonical output has no extra trailing LF.

**Conflicting vector:** `vectors/b31-kats.json` — `commit_no_body_kat`.

The vector's raw and canonical representations both end in:

```text
2b30303030
```

That is `+0000`, without a terminating LF.

### Concrete failure mode

1. Represent `commit_no_body_kat` using its supplied tree digest, retained author and committer headers, no parents, and `body = none`.
2. `renderHeadersB31` appends `"\n"` to every retained line.
3. `canonicalCommitB31` returns `base` unchanged.
4. The resulting Lean representation ends in `+0000\n`.
5. The specification and published KAT require it to end in `+0000`.

The canonical byte strings differ by one byte.

The earlier historical `canonicalCommit` function contains an explicit scope limitation concerning unterminated header blocks. The new `canonicalCommitB31` function neither implements the new rule nor establishes a corresponding restriction, while its accompanying KAT expressly exercises that case.

### Minimal defensive fix

Implement the conditional final-LF removal in `canonicalCommitB31`, preserving the tree-only exception.

Define explicitly how a terminal empty component from header splitting is represented in the grouped-header model.

Add executable Lean conformance examples covering:

- `commit_no_body_kat`;
- absent body with parents but no retained headers;
- absent body with only the tree;
- present but empty body;
- newline-terminated versus unterminated header bytes.

Re-establish the invariance theorems against the corrected definition.

---

## P01-02 — High — Gitlink serialization has an unresolved local-resolution choice

**Location:** `SPEC.md`, §3.2 — Trees.

The unasserted case says:

> Gitlink (`160000`) with NO `b31` assertion for `oid` in the commit's `bolt-links b31` `g=` map

and assigns tags `0x01` or `0x03`.

The asserted case says:

> Gitlink (`160000`) WITH a `b31` assertion `d` in the commit's `bolt-links b31` `g=` map **(or verified locally from the submodule commit)**

and assigns tag `0x04`.

However, §5.2, rule 6, says:

> `Bolt-Tree:` on a commit with gitlinks evaluates `H_tree(commit_tree, g_map)` using the commit's `bolt-links b31` `g=` assertions (or `G = ∅` when absent).

### Concrete failure mode

Consider an ordinary commit containing a submodule but no `g=` assertion.

Two independent implementations have reasonable readings:

| Implementation | Interpretation | Serialization |
|---|---|---|
| A | Absence of an assertion determines the canonical representation | Native OID with `0x01` or `0x03` |
| B | A locally verified submodule supplies an equivalent assertion | Digest with `0x04` |

Both readings follow wording in §3.2.

The same committed objects can consequently receive different canonical tree representations depending on whether a local submodule checkout is available. Moreover, §5.2 appears to require implementation A's behavior.

This also creates uncertainty about the meaning of `H_tree(T, ∅)` used for Notebook rows.

### Minimal defensive fix

Separate **canonical serialization inputs** from **assertion verification**.

Recommended normative wording, subject to confirmation against the Rust implementation:

> The canonical gitlink representation is determined exclusively by the applicable assertion map `G`. Local submodule availability MUST NOT independently change that map during verification. Local verification may establish whether an assertion is correct. Writers may construct assertions from verified submodules before canonicalization.

Define the same rule explicitly for commit IDs, tree anchors, tree-scope workflow pins, and assertion-free Notebook rows.

---

## P01-03 — High — Cross-format compatibility for asserted gitlinks is not cold-implementable

**Location:** `SPEC.md`, §4 — Cross-format `compatObjectFormat` note.

> `git-bolt` matches the commit's native format records when present and preserves the exact same `b31` digest whenever gitlinks are absent or asserted via `g=`.

The same section defines:

```text
g=<sub-oid>:<b3-v1>
```

and requires native OIDs of a single object format.

### Concrete failure mode

1. A SHA-1 commit has a `bolt-links b31 sha1` record containing asserted gitlinks.
2. The same history is represented in a SHA-256 repository through Git's compatibility machinery.
3. The converted tree contains SHA-256 gitlink OIDs.
4. The original record identifies gitlinks by SHA-1 OIDs.
5. An independent implementation must determine which assertions apply to the converted native entries.

The specification does not define that correspondence.

In particular, "`when present`" leaves unresolved the case where only a non-native record exists.

The resulting compatibility promise is stronger than the specified resolution algorithm.

### Minimal defensive fix

Specify the complete cross-format resolution contract:

- Whether foreign-format records participate in assertion resolution.
- What establishes the correspondence between foreign and native OIDs.
- Which representation is authoritative when both are present.
- The required outcome when correspondence cannot be established.
- The precise preconditions under which cross-format identity is guaranteed.

Alternatively, narrow the compatibility guarantee to the cases actually supported.

Add paired SHA-1/SHA-256 repository-level gitlink vectors exercising that contract. The current mergetag parity vector does not exercise it.

---

## P01-04 — Medium — Lean signature-header classification is broader than §3.3

**Location:** `lean/GitBolt/Canonical.lean` — `isStrippedB31`.

```lean
def isStrippedB31 (h : Header) : Bool :=
  h.name ∈ ["tree", "parent", "mergetag", "bolt-tree", "bolt-parent", "bolt-gitlink",
            "bolt-links", "signet-tree", "signet-parent", "gpgsig"]
    || h.name.startsWith "gpgsig-"
```

**Normative rule:** `SPEC.md`, §3.3:

> `gpgsig `, `gpgsig-sha256 `, or `gpgsig-<[a-z0-9-]+> `

### Concrete failure mode

The normative suffix grammar requires a nonempty sequence belonging to a restricted ASCII character class.

The Lean predicate checks only prefix membership. It does not enforce the nonempty suffix or the stipulated character class.

Additionally, the model classifies grouped headers by `name` without representing the distinction between an exact opening line and a name followed by the required ASCII space.

Consequently, the Lean predicate and normative predicate are not extensionally equivalent over the model's declared input domain.

### Minimal defensive fix

Define a shared formal predicate for the normative signature-name grammar, including the nonempty suffix requirement.

Either:

- represent opening-line separator information in the model; or
- impose an explicit well-formedness precondition restricting modeled headers to those for which name-only classification is equivalent.

Add positive and negative classifier conformance examples. Retain `gpgsig-future` from the existing parity KAT as a positive case.

---

## P01-05 — Medium — Legacy tree-anchor evaluation lacks explicit profile dispatch

**Location:** `SPEC.md`, §5.2, rules 3 and 6; `LEGACY.md`, §§1–2.

Rule 3 supports historical tree trailers:

```text
Bolt-Tree: b3:<52-crockford>
```

including v0, and:

```text
Bolt-Tree: blake3:<64-hex>
```

Rule 6 then states without qualification:

> `Bolt-Tree:` on a commit with gitlinks evaluates `H_tree(commit_tree, g_map)` using the commit's `bolt-links b31` `g=` assertions (or `G = ∅` when absent).

In contrast, `LEGACY.md` states:

> Tree gitlink tag for asserted `blake3-v3` / `bolt-gitlink` digests: `0x02` (32 bytes).

For H1:

> Tree gitlink tag for asserted `bolt-gitlink` digests: `0x02` (32 bytes).

### Concrete failure mode

A historical annotated tag contains a tree trailer referring to a tree with an asserted gitlink.

An implementation following §5.2 literally applies the `b31` assertion-map rule, whereas an implementation following `LEGACY.md` applies the historical serialization rules.

These rules do not describe the same canonical representation.

The distinction matters specifically to the Migration Bridge guarantee that historical artifacts retain their original meaning.

### Minimal defensive fix

Make trailer evaluation explicitly profile-dependent:

| Trailer profile | Required evaluation |
|---|---|
| `b3` v1 | Canonical `b31` rules |
| `b3` v0 | Frozen 5.1.0 verification rules |
| `blake3:` H1 | Historical H1 verification rules |

Scope §5.2 rule 6 explicitly to v1.

Reference immutable historical specifications or sufficiently complete frozen algorithms for the other two cases, rather than relying solely on the contextual descriptions in `LEGACY.md`.

---

## P01-06 — Medium — Parent-claim correspondence is incompletely specified

**Location:** `SPEC.md`, §4 — Commit Header Wire Format.

```text
bolt-links b31 <sha1|sha256> t=<tree-oid>:<b3-v1> [p=<parent-oid>:<b3-v1> ...] [g=<sub-oid>:<b3-v1> ...]
```

The section states:

> `p=` pairs precede `g=` pairs; `g=` pairs are strictly sorted ascending by native OID.

and:

> Verification checks `t` against `H_tree(commit_tree, g_map)`, every `p` against its parent's computed `b31` commit digest ...

### Concrete failure mode

Consider a two-parent merge whose native parent order is `A`, then `B`.

The specification does not determine whether the corresponding `p=` claims:

- must appear in native parent order;
- form an unordered OID-keyed claim map;
- must cover every parent;
- may represent a subset of parents.

It explicitly addresses conflicting duplicate-parent digests, but that does not settle the ordering and coverage questions.

Independent implementations can therefore disagree on whether the same otherwise consistent record conforms.

### Minimal defensive fix

Specify the correspondence between native parent occurrences and `p=` claims, separately defining:

1. Writer requirements.
2. Reader acceptance requirements.
3. Required ordering.
4. Coverage requirements.
5. Duplicate-parent occurrence semantics.
6. Whether uncertainty is a policy error or digest disagreement.

Choose the rules matching the intended reference implementation and add a multi-parent wire-format KAT. The existing `bolt_links_b31_line` contains only one parent claim.

---

## P01-07 — Medium — WAL repair semantics conflate incomplete frames and checksum failures

**Location:** `SPEC.md`, §8.2 — Write-ahead log.

> Any torn final frame or checksum mismatch fails closed with exit `3` until `git bolt doctor --repair` backs up and truncates the torn tail; retired `GBWF` v1 (`ver = 1`) WALs are never wiped and report a `git bolt migrate` hint.

### Concrete failure mode

An interrupted write produces an incomplete final frame. Separately, ordinary storage corruption can produce a complete frame with an invalid checksum.

Those are distinct observable file states.

The specification gives both the same initial failure classification, which is reasonable, but describes only a torn-tail recovery operation. It does not establish whether that operation is authorized for:

- a physically incomplete final frame;
- a complete final frame failing its checksum;
- a checksum-failed non-final frame;
- a structurally unreadable frame sequence.

Independent recovery implementations consequently lack a common preservation contract.

This is a specification issue; the supplied artifacts do not establish what `doctor --repair` actually does.

### Minimal defensive fix

Define an explicit recovery-state table. A conservative contract would distinguish the following outcomes:

| State | Normal operation | Automatic repair |
|---|---|---|
| Complete, checksum-valid frame sequence | Accept | No change |
| Demonstrably incomplete final frame | Exit 3 | Backup and recover validated complete prefix |
| Complete frame with checksum failure | Exit 3 | Preserve original; require separate recovery decision |
| Non-final corruption | Exit 3 | Preserve original; refuse automatic truncation |
| Recognized retired v1 WAL | Migration diagnostic | No mutation |

State the requirement that any permitted destructive recovery follows successful preservation of the original bytes.

---

## P01-08 — Medium — The multi-entry tree KAT is not a realizable single-format Git tree

**Location:** `vectors/b31-kats.json` — `multi_entry_tree_kat.canonical_hex`.

The decoded canonical sequence contains both:

```text
160000 sub-sha1\0    01 <20-byte OID>
160000 sub-sha256\0  03 <32-byte OID>
```

The corresponding hexadecimal fragments include:

```text
7375622d7368613100017777...
```

and:

```text
7375622d73686132353600038888...
```

**Normative rule:** `SPEC.md`, §3.2:

> Parse raw Git tree entries ... (raw binary OID: 20 B for SHA-1, 32 B for SHA-256).

### Concrete failure mode

A native Git tree has one object-format width.

The supplied KAT combines unasserted SHA-1 and SHA-256 gitlink representations in one canonical sequence. Consequently, a conformance harness exercising the normative **raw tree parser followed by canonicalization** cannot construct a single native Git tree corresponding to this vector.

The vector can still be a valid synthetic test of the canonical-entry hashing primitive. Its limitation is that it cannot establish end-to-end native tree conformance.

### Minimal defensive fix

Retain the existing vector if useful, but identify its scope explicitly:

```json
"scope": "synthetic_canonical_entry_stream"
```

Add separate realizable vectors for:

- native SHA-1 multi-entry trees;
- native SHA-256 multi-entry trees;
- corresponding asserted-gitlink trees.

Include the raw Git tree bytes and the resolved child-digest inputs, not just the final canonical byte stream.

---

## P01-09 — Medium — The `bolt-links` invariance corollary overstates its proved scope

**Location:** `lean/GitBolt/Canonical.lean` — `canonical_b31_invariant_under_bolt_links`.

```lean
/-- Corollary: any `bolt-links` header (including unknown future algorithm tokens)
never changes a commit's `b31` digest. -/
```

The theorem concludes:

```lean
canonicalCommitB31 treeB31 parentB31s (a ++ bl :: b) body
  = canonicalCommitB31 treeB31 parentB31s (a ++ b) body
```

### Concrete failure mode

Both sides of the equation use the **same externally supplied** `treeB31` and `parentB31s`.

However, §3.2 defines tree canonicalization using assertion map `G`, and §4 describes `bolt-links b31` records as carrying those assertions.

The theorem establishes header-rendering invariance for fixed resolved digest inputs. It does not establish invariance of the complete process that resolves those inputs.

The distinction is material: the comment describes an end-to-end commit-digest property, while the theorem proves a property of a later serialization stage.

### Minimal defensive fix

Narrow the theorem's documentation to its actual guarantee:

```lean
/-- With resolved tree and parent digests held fixed,
inserting a bolt-links header does not change the
canonical commit serialization. This theorem does not
model assertion resolution. -/
```

Apply the same qualification to the general stripped-header theorem's digest claim.

If end-to-end formal assurance is a release requirement, model assertion resolution separately and state the conditions under which that resolution is invariant.

---

## Additional conformance observations

The following aspects of the supplied material are internally consistent on static inspection and are **not findings**:

- **Versioned Base32:** The stated packing rule explains the v0 terminal characters `0`/`g` and v1 terminal characters `1`/`h`.
- **Reserved-version encoding:** `ramp_v15` can legitimately test the mathematical encoding primitive without implying acceptance of v15 by a 6.x profile-aware reader.
- **Commit context:** `SPEC.md`, the KAT metadata, and the `b31` Lean documentation agree on `"git-bolt 2026-12-21 commit b31"`.
- **Gitlink profile distinction:** `LEGACY.md` documents historical tag `0x02`; the current specification and KAT metadata identify `0x04`.
- **GBIX row widths:** `32 + 20 = 52` and `32 + 32 = 64`.
- **GBNB header width:** The specified fields total 32 bytes, and the declared row widths are arithmetically consistent.
- **GBWF header width:** The specified fields total 16 bytes.
- **Pins v4:** The supplied example uses four tab-separated columns and a v1 terminal character.

These observations establish structural agreement, not independent cryptographic verification of the golden outputs.

## Recommended release conformance gates

| Gate | Required evidence |
|---|---|
| Lean/KAT parity | Executable agreement on the published canonical commit bytes, including the absent-body vector |
| Header classification | Agreement between the normative grammar and the formal classifier's stated domain |
| Gitlink determinism | One normative rule defining canonical assertion-map inputs independently of checkout availability |
| Compatibility | Paired native-format vectors demonstrating the documented asserted-gitlink compatibility guarantee |
| Historical dispatch | Explicit v1/v0/H1 tree-trailer evaluation rules and frozen historical fixtures |
| Wire interoperability | Defined parent correspondence and multi-parent conformance vectors |
| Recovery contract | Distinct normative outcomes for incomplete, checksum-failed, and retired WAL data |
| Tree-vector scope | Separate synthetic serialization vectors and realizable native Git tree vectors |

## Overall verdict

**`FIX_FIRST`**

The strongest demonstrated discrepancy is **P01-01**: the current Lean `b31` definition and the published no-body KAT prescribe different canonical bytes.

The other principal release concern is that §§3.2 and 4 do not yet provide a sufficiently deterministic, self-contained contract for independently implementing asserted gitlink handling across native object formats.

These issues should be resolved before treating `SPEC.md`, `vectors/b31-kats.json`, and `Canonical.lean` as mutually corroborating conformance artifacts for v6.0.0.

This verdict applies to the supplied specification/KAT/Lean partition only. It is not a verdict on runtime security, Rust implementation correctness, or actual filesystem crash safety.