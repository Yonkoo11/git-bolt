I found no input for which the digest rules in §3 give two different digests, and no format error behind the main theorem. I did find seven mistakes: one in what the main theorems state, and the others in the text, in exit codes and in edge cases. I read the files but did not run Lean or Python. I give sections and definition names, not line numbers.

## 1. The collision clause is always true, so the main theorems say nothing

**Where:** `lean/GitBolt/Bytes.lean`, `Hash.Collision`. It is used in `directory_covers_everything`, `Commit.same`, the second half of `digest_covers_exactly`, and `same_digest_same_commit`. `lean/README.md` is affected under "What is proved" and "What this rests on".

**What is wrong:**
- `H.Collision` is `∃ context x y, x ≠ y ∧ H.apply context x = H.apply context y`.
- `Hash` requires 32 bytes of output for every input, and there are infinitely many inputs. By the pigeonhole principle, `H.Collision` is therefore true for every `H`, including BLAKE3.
- Every statement of the form `… ∨ H.Collision` is then true whatever stands on the left. `same_digest_same_commit` would still be provable if `canonical` returned `[]` for every commit.
- "Otherwise somebody has found two inputs with the same hash" is not what the statement says. It says only that such inputs exist. Assuming that nobody can *find* a collision does not remove this disjunct.

The existing proofs do more than the statements. They derive the collision from the two objects being compared, so the intended result appears to hold.

**What it means:** `High` for somebody who relies on the theorem statements. It is not an attack on the format.

**The smallest correction:** Tie the collision to the two objects. Define the list of `(context, input)` pairs hashed for a commit or directory, and replace `H.Collision` with:

`∃ context x y, (context, x) ∈ a.hashed H ∧ (context, y) ∈ b.hashed H ∧ x ≠ y ∧ H.apply context x = H.apply context y`

The present proof structure should carry over, because it always compares an input from `a` with one from `b`.

**How sure:** Certain.

## 2. The name rule for nested tags contradicts the vectors, and its stated purpose fails

**Where:** `SPEC.md` §5.2, last bullet; `check_ref` in `tools/gen_b31_vectors.py` (`if depth == 0 and …`); the vector `refs/tags/on-a-tag`.

**What is wrong:**
- The rule says that if a tag object states a digest, its `tag` field "under `refs/tags/`" has to be the name of the ref.
- `refs/tags/on-a-tag` leads to a tag `on-a-tag` that states nothing. That tag leads to the tag object `v1`, which states both digests.
- Read literally, `v1` states a digest and is not named `on-a-tag`, so the ref is refused. Python compares names only for the outermost tag and accepts it.
- With Python's reading, "So nobody can present one release under the name of another" is false. An unsigned outer tag `v2` that states nothing can lead to the signed tag `v1`, and `refs/tags/v2` is accepted with the right digests of `v1`.

**What it means:** `Medium`. Compatible programs can disagree about acceptance, and a reader may rely on protection that is not there.

**The smallest correction:** If the vector is intended, say that the name is compared only for the tag object to which the ref leads directly, and limit the last sentence to that case. If the protection is intended, also require the outermost tag's name to match, refuse a differently named inner tag that states a digest, and change the vector.

**How sure:** Certain about the differing readings and the example. I cannot tell which behaviour you intend.

## 3. Lean and Python return 1 where §8 requires 2

**Where:** `Repository.commit` in `Repository.lean`; `compute_commit` and `check_ref` in Python; `SPEC.md` §4.1 and §8.

**What is wrong:** §8 puts code 2 before code 1. §4.1 skips only the check of a parent whose history is missing. Both implementations stop at the first error, and in different orders.

| Input | SPEC | Python | Lean |
| --- | --- | --- | --- |
| `t=` has the ID of this directory but a wrong digest, and the only parent is missing | 2 | 2 | 1 |
| Two parents: the first is missing, the second is valid but has a wrong digest in its `p=` | 2 | 1 | 1 |

Lean reads all parents before it calls `accepted`. Python checks `t=` first, but stops at the first refused parent. `check_ref` has the same problem: if the ref name states a commit digest, the history is missing and `Bolt-Tree` is wrong, it returns 1 before it compares `Bolt-Tree`.

**What it means:** `Medium`. A wrong stated digest is reported as merely missing or refused input, for example in a shallow clone.

**The smallest correction:** Make every comparison that is still possible, then return the error with the highest precedence. Add both rows as vectors. If stopping early is allowed, §8 has to say so and fix the order.

**How sure:** Certain about the results of the two programs. Very sure about the reading of the specification.

## 4. The index is undefined, and Python fails, when a reachable commit has a refused header

**Where:** `SPEC.md` §6, "The index lists every commit …"; `Repository.index` in Python, the line `todo += self.read_commit(...)[1]`.

**What is wrong:**
- Take a branch that leads to a commit with a valid `tree` line and a valid `parent P` line, but a second `parent Q` after `author`. §3.3 refuses it.
- §6 leaves this commit out, but does not say whether `P`, `Q` or both are still in the history to be listed. Two readers can produce different indexes, although §6 promises the same one byte for byte.
- In Python, `read_commit` is called outside the `try`, so `Refused` escapes and no index is made. A missing parent gives a `KeyError` in the same line.

**What it means:** `Low`. The index proves nothing, but it is not reproducible for such a repository.

**The smallest correction:** State whether the walk goes on through a commit whose header is refused, and through which parents. The simplest rule is that it stops there. Then catch `Refused` around `read_commit` in Python and add a vector.

**How sure:** Certain about Python; very sure about the gap in §6.

## 5. The limits of §9 are missing from the model and from Python

**Where:** `SPEC.md` §9; `Repository.get` and `Repository.commit` in Lean; `get`, `directory`, `commit`, `check_ref` and `index` in Python.

**What is wrong:**
- A valid commit with a message of more than 64 MiB must be refused. Lean and Python have no size check and define a digest for it. The same is true of a directory over 64 MiB.
- Python accepts a chain of 65 tag objects; the limit is 64.
- Python has no check for 4,096 nested directories. With the usual recursion limit it ends in a `RecursionError` well before that. A long history does the same, although §9 sets no limit there.

`lean/README.md` does not list the size limit under "Not in the model".

**What it means:** `Low`. These are extreme inputs, but the accepted sets differ.

**The smallest correction:** Add the checks, or list the omitted limits in the README and in the Python docstring.

**How sure:** Certain.

## 6. The theorem about copied stamps does not fit the reader in the model

**Where:** `copied_stamp_is_accepted` in `Stamp.lean`; `computed` in `Repository.commit`; the matching row in `lean/README.md`.

**What is wrong:**
- The theorem assumes `r.right computed`. In `Repository.commit`, `computed.directory` returns the digest of the current directory for *every* ID, and `computed.commit` returns `[]` for an ID that is not a parent.
- For a true stamp copied to a commit with another directory of another digest, `r.right computed` is therefore false. The same happens if the stamp names a parent that this commit does not have. The theorem cannot be applied directly in exactly the cases it is meant for.
- No theorem connects it to `Repository.commit`. The reader does behave correctly here, because `accepted` ignores those IDs.
- The README's "accepted on any commit it appears in" is also too broad. If a tool copies two true `sha1` records into one commit, §4.1 and `addRecord` refuse the commit.

**What it means:** `Low`. A link in the proof is missing and the claim is too wide; I found no wrong result for a single copied stamp.

**The smallest correction:** Assume that the record is right for a global `Computed`, and that the reader's `computed` agrees with it on this directory and these parents. Conclude that the reader's `accepted` is true. In the README, limit the claim to the comparison of a single well-formed record.

**How sure:** Certain.

## 7. §3.4 and §6 omit one difference that does not change a digest

**Where:** `SPEC.md` §3.4, and §6: "Several commits can have the same digest, those that differ only in what §3.3 leaves out".

**What is wrong:** §3.2 removes zeros in front of a mode. Take two commits that are otherwise the same, where one directory writes a mode as `040000` and the other as `40000`. The directories have different IDs, so the commits do too, but the digests are the same. This difference is not among the fields that §3.3 leaves out, and §3.4 does not name it. The vectors already contain such a directory.

**What it means:** `Low`. The files mean the same, but a program that takes §6 literally could treat the second commit as impossible.

**The smallest correction:** Add "zeros in front of a mode in a directory (§3.2)" to §3.4, and refer to §3.4 from §6.

**How sure:** Certain.

## Before the release

I would settle 1, 2 and 3 first. Item 1 needs new theorem statements, item 2 needs your decision on nested tags, and item 3 needs vectors that combine a wrong digest with missing history. None of the seven requires a change to the digest format.