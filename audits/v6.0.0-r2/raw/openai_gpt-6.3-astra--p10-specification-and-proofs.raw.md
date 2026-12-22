I found **two significant problems with the scope of the Lean guarantees**, several ambiguities in the specification, and some concrete differences between the reference implementations and the specification.

The most important finding is that the principal Lean theorem has a conclusion that is true for every hash function of the specified type, independently of whether the serialization of commits is correct. That does not mean the serialization is wrong, or that Lean has accepted an invalid proof.

I reviewed the supplied source statically. I have not run Lean, the Python generator, or the unpublished Rust implementation.

## Summary

| # | Finding | Severity | Confidence |
|---|---|---|---|
| 1 | The collision alternative in the main theorems is unconditionally true | **High** | Certain |
| 2 | The copied-stamp theorem's hypothesis does not describe the actual computation for copied stamps | **High** | Certain |
| 3 | Lean and Python disagree about a wrong stamp when history is missing | **High** | Certain |
| 4 | The specification does not unambiguously distinguish stamp syntax from applicability | **Medium** | High |
| 5 | The syntax of an unknown stamp's name is ambiguous about spaces | **Medium** | High |
| 6 | The stamp writer has no specified behavior for some accepted commits | **Medium** | Certain |
| 7 | Lean and Python omit mandatory object-size limits | **Medium** | Certain |
| 8 | Python accepts chains of more than 64 tag objects | **Medium** | Certain |
| 9 | Python's index generator can abort on a commit it should leave out | **Medium** | Certain |
| 10 | The index requirements cannot all be met for every repository | **Medium** | Certain |
| 11 | The rule for matching annotated tag names is ambiguous for nested tags | **Medium** | High |

I would address findings 1–3 before publishing the present claims in `lean/README.md`.

---

## 1. The collision alternative in the main theorems is unconditionally true

**Where:**

- `lean/GitBolt/Bytes.lean:71–84`, especially `Hash.Collision`
- `lean/GitBolt/Directory.lean:131–136`, `directory_covers_everything`
- `lean/GitBolt/Commit.lean:439–473`, `Commit.same` and `digest_covers_exactly`
- `lean/GitBolt/Repository.lean:292–298`, `same_digest_same_commit`
- `lean/README.md:15,22,29`

**What is wrong:**

The collision proposition is:

```lean
def Hash.Collision (H : Hash) : Prop :=
  ∃ context x y, x ≠ y ∧ H.apply context x = H.apply context y
```

The type of `Hash` requires every output to be exactly 32 bytes.

Fix any one context. There are \(256^{33}\) possible 33-byte inputs, and just \(256^{32}\) possible 32-byte outputs. By the pigeonhole principle, `H.Collision` holds for **every** `H : Hash`.

In particular, the conclusion of the principal theorem,

```lean
a.covered = b.covered ∨ H.Collision
```

is true independently of the two commits, their digests, their well-formedness, or even the definition of `covered`.

The same applies to the collision alternative of the directory theorem.

The README says:

> Otherwise somebody has found two inputs with the same hash.

But the proposition only says that two inputs exist, somewhere in the entire domain. Neither input has to have been used in computing either commit.

There is an important distinction between this and the usual computational assumption that nobody can *find* such inputs. Existence is mathematically guaranteed; efficient discovery is not. The theorem statement does not express that distinction.

**What it means for somebody who relies on it: High.**

The most prominent advertised guarantee does not follow from the theorem statement in the sense advertised. This is a problem with the statement, not evidence of a problem with BLAKE3, and not a claim that the existing proof's reasoning about serialization is mistaken.

**Smallest correction:**

Restrict the collision alternative to the actual hash applications involved in computing the two objects being compared.

For example, define a collection of `(context, data)` pairs used recursively by a commit, and require the two distinct inputs witnessing a collision to belong to the union of the two such collections.

The theorem would then say, in effect:

> Either the covered commits are equal, or two distinct inputs actually hashed during these computations have equal outputs under the same context.

Alternatively, assume injectivity **on that finite collection** and conclude equality without a disjunction.

Do not replace the current alternative with an assumption of global injectivity: that would make the hypotheses inconsistent instead.

**Confidence: Certain.** This follows solely from the cardinalities and the supplied definitions.

---

## 2. The copied-stamp theorem does not establish the advertised result for the repository's actual `Computed` value

**Where:**

- `lean/GitBolt/Stamp.lean:18–38`, `Computed`, `Record.accepted`, `Record.right`, `copied_stamp_is_accepted`
- `lean/GitBolt/Stamp.lean:46–48`, `accepted_stamp_is_complete`
- `lean/GitBolt/Repository.lean:161–176`, particularly the construction of `computed`
- `lean/README.md:23–24`
- `SPEC.md:144–152`

**What is wrong:**

The copied-stamp theorem assumes:

```lean
h : r.right computed
```

Here, `right` requires that **every** digest in the record agrees with `computed`, including digests for IDs that are no longer relevant to the current commit:

```lean
r.tree.2 = computed.directory r.tree.1 ∧
  ∀ p ∈ r.parents, p.2 = computed.commit p.1
```

Now look at the `Computed` value actually constructed by `Repository.commit`:

```lean
⟨fun _ => files.digest H,
 fun id => ((ids.zip (parents.digests H)).lookup id).getD []⟩
```

There are two problems:

- `directory` returns the current directory's digest **for every ID**.
- `commit` returns the empty byte string for every ID that is not a current parent.

Consider this ordinary copied-stamp case:

- A commit originally had directory `T` and parent `P`.
- Its stamp contains the correct digest of `T` and the correct digest of `P`.
- A rewrite produces a commit with directory `U` and parent `Q`.
- The original stamp is copied unchanged.
- `P ≠ Q`.

The specification says to ignore the old `p=P:...` part. `Record.accepted` does ignore it.

But the theorem's hypothesis requires:

```lean
digestOfP = computed.commit P
```

which, with the actual repository computation, means:

```lean
digestOfP = []
```

This is impossible: a digest has length 32.

Thus **for every copied stamp containing a former parent that is not a current parent**, the hypothesis of `copied_stamp_is_accepted`, instantiated with the repository's actual `Computed` value, is unsatisfiable for a properly formed record.

The directory component has a similar problem when a rewrite changes the directory.

The abstract theorem is valid. In particular, it could be used with a different, more comprehensive `Computed` function. What is missing is a theorem connecting that interpretation to the repository implementation.

There is also a smaller scope issue with `accepted_stamp_is_complete`: it establishes agreement with an arbitrary total function supplied as `computed`. It does not itself establish that those values were successfully computed from repository objects. That connection is important because the specification's definition of *complete* explicitly requires successful computation.

**What it means for somebody who relies on it: High.**

One of the main reasons for having the stamp verification proof is to cover rewrites that leave obsolete IDs in stamps. The advertised theorem, as connected to the actual implementation, does not cover precisely that case.

This does **not** show that `Record.accepted` implements the wrong comparison.

**Smallest correction:**

Define a predicate requiring correctness only where a record and the current commit overlap, for example:

```lean
(r.tree.1 = tree → r.tree.2 = computed.directory tree) ∧
  ∀ p ∈ r.parents, p.1 ∈ parents →
    p.2 = computed.commit p.1
```

Then prove the acceptance result using that predicate.

For the stronger README claim about copying a previously correct stamp, add a small bridge theorem: establish that the original and current computations agree on any IDs they have in common, and derive the overlap predicate from the original stamp's correctness.

For completeness, state the repository-level corollary under successful computation of the directory and parents.

**Confidence: Certain.** The missing-parent case reduces the existing hypothesis to equality between a 32-byte list and the empty list.

---

## 3. A wrong stamp can produce exit code 1 in Lean and exit code 2 in Python

**Where:**

- `SPEC.md:144–150,269–275`
- `lean/GitBolt/Repository.lean:157–176`
- `tools/gen_b31_vectors.py:147–157`

**What is wrong:**

Let:

- `T` be the ID of a present, valid directory.
- `P` be the ID of a parent whose object is missing.
- `D` be a correctly encoded version-1 digest different from the actual digest of `T`.
- `E` be any correctly encoded version-1 digest.

Consider this commit in a SHA-1 repository, with the placeholders replaced by their prescribed text:

```text
tree <T>
parent <P>
bolt-links b31 sha1 t=<T>:<D> p=<P>:<E>

message
```

The stamp is structurally valid. Its `t=` statement is applicable and wrong.

Python does this:

```python
record, files = read_stamp(fields).get(self.fmt), self.directory(tree)
if record and record["t"][0] == tree and record["t"][1] != files:
    raise Wrong("t=")
```

It reports **2** before trying to read the missing parent.

Lean does this in the opposite order:

```lean
let files ← r.directory 4097 tree
let parents ← Repository.parents (r.commit H length) ids
let computed : Computed := ...
if ... then ... else wrong
```

The missing parent causes an early return of `refused`, namely **1**. The directory digest in the stamp is never compared.

The specification expressly makes an exception for checking a **parent's** digest where history is missing. It makes no such exception for the present directory. It also gives a discovered mismatch priority over missing input.

There is a related issue for multiple parents: both implementations can stop at a missing first parent without checking an applicable digest for a later, available parent.

**What it means for somebody who relies on it: High.**

The distinction between 1 and 2 is significant in this specification. One means insufficient or refused input; the other means a recorded assertion disagrees with a computed value.

The implementations demonstrably disagree on this distinction.

**Smallest correction:**

In Lean, compare the applicable `t=` part as soon as the directory has been computed, before requiring successful computation of all parents.

For the general case, make the specification explicit that independently computable applicable assertions must be checked even if another part of the history is missing. Accumulate their results using the priority in §8 instead of stopping at the first unavailable parent.

Add the example above as a test vector.

**Confidence: Certain** about the implementation disagreement and the example. **High** about the intended resolution, given §§4.1 and 8.

---

## 4. Stamp syntax and stamp applicability are not unambiguously separated

**Where:**

- `SPEC.md:128–139,144–152`
- `lean/GitBolt/Repository.lean:132–153`
- `tools/gen_b31_vectors.py:260–292,435`

**What is wrong:**

The stamp format table says:

> `p=` … one for each, in their order. A first commit has none.

The first reading rule then says:

> The commit is refused if the record differs from this form in any way …

But the later rules say that statements about old parents are ignored when a stamp has been copied, and define being **for** a commit separately.

Consider a first commit, with no `parent` fields, containing:

```text
bolt-links b31 sha1 t=<T>:<correct-digest-of-T> p=<P>:<digest>
```

Here `P` is different from `T`.

A reader implementing the format table as a requirement on the containing commit can reasonably refuse this: a first commit has no parents, so its record should contain no `p=` parts.

A reader implementing the applicability rules accepts it and ignores the obsolete `p=` part.

Both supplied implementations take the second interpretation. Neither checks the count and order of `p=` parts against the containing commit as part of structural validation. The Python generator even includes a copied-stamp example with a different set of parents.

**What it means for somebody who relies on it: Medium.**

An independent implementation can report malformed stamps on legitimate rewritten commits, contrary to one of the principal stated objectives of the stamp format.

**Smallest correction:**

Change the format table's description of `p=` to:

> Zero or more parent ID/digest pairs. In a stamp **for** a commit, there is exactly one for each parent, in order.

Add to §4.1:

> A difference between the number or order of `p=` parts and the parents of the containing commit is not a structural error.

**Confidence: High.** The intended behavior is clear from the subsequent text and both implementations, but the earlier normative wording admits the other interpretation.

---

## 5. “Printable ASCII” includes a space, but both implementations exclude it from unknown stamp names

**Where:**

- `SPEC.md:137–142`
- `lean/GitBolt/Repository.lean:114–117,140–153`
- `tools/gen_b31_vectors.py:263–272`

**What is wrong:**

The specification describes an unknown stamp name as:

> 1 to 64 printable ASCII characters

Printable ASCII conventionally includes the space character, `0x20`. There is also no explicit statement here that the unknown name ends at the first `SP` on the first physical line.

Both implementations instead use a nonempty run of bytes from `0x21` to `0x7e`, terminated by `SP` or the end of the first line.

For example, consider the field with two spaces after `bolt-links`:

```text
bolt-links  future
```

A reader allowing a printable ASCII name can interpret the name as ` future`, with a leading space, and ignore the unknown record.

Python and Lean both find an empty name and refuse it.

The distinction also matters when determining whether the 64-character limit applies to the name alone or to more of an unknown record.

**What it means for somebody who relies on it: Medium.**

Readers can disagree on whether the entire commit and all its descendants have digests.

**Smallest correction:**

Specify:

> `<name>` is the nonempty sequence of bytes after the first `SP`, ending before the next `SP` or at the end of the first physical line. It contains 1 to 64 bytes, each in the inclusive range `0x21`–`0x7e`.

This matches both implementations.

**Confidence: High.** The byte ranges used by the implementations are certain; the issue is the textual definition.

---

## 6. The stamp writer is undefined for some commits the reader accepts

**Where:**

- `SPEC.md:88–102,154–158`
- `tools/gen_b31_vectors.py:424–426`

**What is wrong:**

The reading rules do not require a `committer` field. In particular, the generator deliberately includes a commit whose entire content is:

```text
tree <T>
```

Nevertheless, the writing rule says:

> It puts the line directly after the `committer` field.

There is no such field in this commit.

The reader also allows multiple `committer` fields. For instance:

```text
tree <T>
committer A <a@example.org> 0 +0000
committer B <b@example.org> 0 +0000

message
```

The specification does not say which field to use.

Two writers can therefore disagree about whether to refuse the operation or where to insert the stamp. In the latter case they can produce different Git objects even though the `git-bolt` digest remains the same.

**What it means for somebody who relies on it: Medium.**

The writing procedure does not define an interoperable operation on the full set of accepted commits.

**Smallest correction:**

Specify the writer's precondition. For example:

> Stamping is refused with exit code 1 unless there is exactly one field beginning with `committer SP`. This additional restriction applies to writing, not to computing a digest.

Alternatively, define a deterministic fallback insertion position.

**Confidence: Certain.** There is already a published-vector input in the generator that exhibits the missing case.

---

## 7. Both reference implementations omit mandatory object-size limits

**Where:**

- `SPEC.md:279–289`
- `lean/GitBolt/Repository.lean:28–36,104–110,161–176`
- `tools/gen_b31_vectors.py:66–70,106–119,147–149,166–179,310–345`

**What is wrong:**

Section 9 requires refusal of commits, directories and tag objects exceeding 64 MiB, as well as the files of §7.

No corresponding size checks occur in the Lean repository reader or the supplied Python readers.

For a concrete example, take the following SHA-1 commit, where `T` is the text ID of a present empty tree:

```python
prefix = b"tree " + T + b"\n\n"
raw = prefix + b"x" * (64 * 1024 * 1024 + 1 - len(prefix))
```

`raw` is exactly 64 MiB plus one byte.

It has a valid tree field, no parents, no malformed stamps, and an ordinary message.

- The specification requires refusal.
- The Lean definition of `Repository.commit`, with sufficient history depth, returns a successful `Commit` for this input.
- Python's `read_commit` accepts it and `compute_commit` proceeds to hash it, rather than refusing it for its size.

The qualification permitting implementations to have *lower* limits does not permit accepting objects over the prescribed maximum.

**What it means for somebody who relies on it: Medium.**

The acceptance domain of the formal model and reference implementation is larger than the published format's acceptance domain. In particular, the Lean model is not an exact model of the claimed refusal behavior.

**Smallest correction:**

Add checks on raw object-content lengths before parsing in both implementations:

```text
length ≤ 64 × 1024 × 1024
```

Apply this only to the specified object types, not ordinary blobs. Check §7 files by their byte length, before decoding them to Unicode.

Add boundary tests at exactly 64 MiB and at 64 MiB plus one byte. These could be generated tests rather than large committed JSON fixtures.

**Confidence: Certain.**

---

## 8. Python accepts more than 64 nested tag objects

**Where:**

- `SPEC.md:192,284–289`
- `tools/gen_b31_vectors.py:194–211,224–233`

**What is wrong:**

`check_ref` maintains a variable called `depth`:

```python
depth = 0
while self.objects[oid][0] == "tag":
    ...
    depth += 1
```

It uses `depth` to distinguish the outermost tag for name checking, but never tests it against 64.

Take a valid first commit `C` and construct a chain:

```text
ref → tag65 → tag64 → ... → tag1 → C
```

Make every tag syntactically valid, with the correct `object` and `type` lines and an ordinary message without digest statements.

`check_ref` follows the entire chain and accepts `C`. Section 9 requires refusal.

The tag traversal in `index` has no such check either.

**What it means for somebody who relies on it: Medium.**

The reference implementation accepts refs that conforming readers are required to refuse.

**Smallest correction:**

At the beginning of each iteration over a tag object, add:

```python
if depth >= 64:
    raise Refused("more than 64 tag objects")
```

Use the same bounded traversal in both places, with the appropriate handling of a refused ref when building the index.

Test chains of exactly 64 and exactly 65 tag objects.

**Confidence: Certain.**

---

## 9. Python's index generator can abort on a refused commit instead of omitting it

**Where:**

- `SPEC.md:225`
- `tools/gen_b31_vectors.py:224–245`, especially line 240

**What is wrong:**

The specification says:

> A commit that is refused, or that has a wrong stamp, is left out, with all commits that have it in their history.

Python attempts to handle this using:

```python
todo += self.read_commit(self.objects[oid][1])[1]
try:
    digest = self.commit(oid)
except (Refused, Wrong):
    continue
```

The first call to `read_commit` is **outside** the exception handler.

Here is a complete reproducer using the supplied class:

```python
r = Repository("sha1")
bad = r.put("commit", b"not a commit\n")
r.refs.append(("refs/heads/bad", bad))
r.index()
```

The object exists and its stored type is `commit`, so it enters `todo`.

`read_commit` raises:

```text
Refused: the first field is not `tree`
```

That exception escapes `index`. The method does not return an index that omits the refused commit.

The existing test-vector repository contains refused commits, but does not exercise this particular failure through a branch head with a structurally malformed commit header.

**What it means for somebody who relies on it: Medium.**

A single structurally refused branch head can prevent construction of the entire index, including entries for unrelated valid branches.

**Smallest correction:**

Handle header parsing separately:

```python
try:
    parents = self.read_commit(self.get(oid, "commit"))[1]
except Refused:
    continue

todo += parents

try:
    digest = self.commit(oid)
except (Refused, Wrong):
    continue
```

Keeping parent discovery separate from digest computation is useful: valid ancestors of a commit with a wrong stamp should still be considered.

**Confidence: Certain.** This follows directly from the placement of the exception handler.

---

## 10. Some repositories have no possible index satisfying §6

**Where:**

- `SPEC.md:212–225`

**What is wrong:**

The specification simultaneously requires that:

1. Each first-byte value has just one shard file.
2. Each shard file is at most 64 MiB.
3. The index includes every eligible commit.
4. Separate commits having the same digest are represented by separate rows.

For a SHA-256 repository, the header occupies 8 bytes and each row occupies 64 bytes.

Consequently, the maximum number of rows in one file is:

\[
\left\lfloor\frac{67\,108\,864-8}{64}\right\rfloor
=1\,048\,575.
\]

A shard containing 1,048,576 eligible commits requires:

\[
8+1\,048\,576\times64
=67\,108\,872
\]

bytes, eight bytes over the limit.

There is no restriction on the number of eligible commits sharing a first digest byte. In fact, §6 itself acknowledges that many different commits can have exactly the same digest because of omitted fields.

The specified format has no way to represent such an index, and the specification does not say what the writer must do.

Python's `index` method constructs the oversized file without checking its size (`tools/gen_b31_vectors.py:248–252`).

**What it means for somebody who relies on it: Medium.**

A writer may produce an index that a conforming reader must refuse, or writers may independently choose incompatible truncation or failure policies.

**Smallest correction:**

Specify that index construction fails if any required shard exceeds 64 MiB, without publishing a partial index:

> If the complete index cannot be represented within these limits, the writer reports an error and leaves the index ref unchanged.

Assign an exit code explicitly. This does not require a format change.

Add the corresponding size check to Python.

**Confidence: Certain.** The contradiction follows from the row and header sizes.

---

## 11. The tag-name requirement is ambiguous for a tag pointing to another tag

**Where:**

- `SPEC.md:183–186,190–196`
- `tools/gen_b31_vectors.py:194–211,516–526`

**What is wrong:**

The specification says:

> If a tag object or the name of its ref states a digest, the tag object has to have exactly one `tag` field, in UTF-8, and under `refs/tags/` this has to be the name of the ref.

It also allows traversal through multiple tag objects and requires digest statements in all of them to be checked.

Consider this example:

```text
refs/tags/on-a-tag
    → annotated tag with tag field "on-a-tag"
    → annotated tag with tag field "v1"
    → commit C
```

The inner tag states a correct `Bolt-Commit` digest. The outer tag states no digest.

This is not hypothetical: it is the generator's `on-a-tag` example.

Python checks the inner tag's field count and UTF-8 validity, but does not compare its name against the originating ref, because of this condition:

```python
if depth == 0 and name.startswith("refs/tags/") and name[10:] != inner:
    raise Refused("the tag has another name")
```

A reader applying §5.2's name requirement to every digest-stating tag encountered under `refs/tags/` can instead require the inner tag to be named `on-a-tag` and refuse the example.

The specification does not explicitly say that the name comparison applies only to the directly referenced tag object.

**What it means for somebody who relies on it: Medium.**

Independent readers can disagree on an existing test-vector input. This is particularly worth clarifying because the specification describes the name comparison as a release-identity guarantee.

**Smallest correction:**

If Python's interpretation is intended, say:

> The comparison with the name of a ref under `refs/tags/` applies only to the tag object directly named by that ref. Inner tag objects that state digests must each have exactly one UTF-8 `tag` field, but their names are not compared with the originating ref.

Also specify explicitly that the comparison uses the part of the ref name following `refs/tags/`.

**Confidence: High.** Python's behavior is certain; the issue is the scope of the normative sentence.

---

## What I checked and would not report as a mistake

Some apparent discrepancies are not, in my assessment, defects:

- **Empty message versus no message.** The Lean and Python definitions both preserve the distinction between a commit ending in `LF LF`, one ending in a single `LF`, and one ending without an `LF`. This agrees with §3.3.
- **Leading zeros in directory modes.** Both implementations validate the octal value and remove leading zeros before hashing. Equality of `Entries` refers to normalized modes, as the specification requires.
- **Weaker `Entries.WellFormed` conditions.** The absence of sortedness and uniqueness from that particular predicate is not itself an error. `Repository.directory` checks them separately. Proving a serialization property over a larger class of entries is legitimate.
- **Reserved digest versions in Lean.** `readText` is a generic decoder for the digest and four-bit version. Its theorems correctly concern the pair. `readPart` separately requires version 1 for stamps. The generic decoder's ability to decode other versions is not, by itself, a stamp-validation error.
- **The commit-history length parameter in Lean.** This is fuel for a recursive definition, not a fixed universal upper bound imposed by the theorem. The theorem quantifies over the fuel values.
- **`Commit.left_out_changes_nothing`.** Unlike the collision-dependent conclusions, this theorem states a direct equality. Its use of `covered` recursively removes the omitted fields from the current commit and its ancestors, matching the advertised digest invariance for the abstract commit representation.
- **`read_write` and `write_read`.** Their digest-length and version-range hypotheses are the appropriate ones for the encoding. I found no mistake in their statements.

I also found no concrete discrepancy in the ordinary file, directory, and commit canonicalization algorithms for inputs that both implementations accept. The strongest findings concern the scope of the formal guarantees, validation boundaries, and error handling rather than the ordinary canonical byte strings.

## Release recommendation

I would make four changes before 6.0.0:

1. **Localize the collision proposition** to hash applications actually involved in the compared computations.
2. **Connect the stamp theorems to repository computations**, including copied records with obsolete parent IDs.
3. **Add cross-implementation error-precedence vectors**, starting with an incorrect applicable directory stamp and an unavailable parent.
4. **Make the refusal boundaries executable test cases**, particularly object sizes, tag depths, and indexing of malformed branch heads.

The agreement of three implementations on the existing vectors is useful evidence. It does not resolve the first two findings, and several of the remaining findings concern inputs not represented in those vectors.