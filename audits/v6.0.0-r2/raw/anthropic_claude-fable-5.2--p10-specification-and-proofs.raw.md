I found seven mistakes: one in what the Lean theorems state, one in how exit codes are decided, and five smaller ones. Nothing was run; all of this is from reading the files. Line numbers are counted from the files as given and may be off by one or two.

I found no input for which the Lean model and the Python program compute different digests. The differences below are about exit codes, refusals and what the theorems claim.

## 1. The clause "or there is a collision" is always true, so the main theorems state nothing

- **Where:** `lean/GitBolt/Bytes.lean` 77–79 (`Hash.Collision`). It is used in `same_digest_same_commit` (`Repository.lean` ≈292–298), `directory_covers_everything` (`Directory.lean` ≈131–136), and `Commit.same` and `digest_covers_exactly` (`Commit.lean` ≈437–473). `lean/README.md` 15, 22 and 29 describe it.
- **What is wrong:** `H.Collision` says only that two different inputs with the same hash *exist*. Every `H : Hash` maps infinitely many byte strings to at most 256³² outputs, so such inputs always exist. `a.covered = b.covered ∨ H.Collision` is therefore true for any two commits, whatever `canonical`, `leftOut` or `covered` say. The README reads it as "somebody has found" a collision and assumes "nobody can find" one; the statement does not say that.
- **What it means:** High. The present proofs do exhibit the collision from the hashed inputs, but the statements do not record it. A change that makes the encoding ambiguous could still be "proved" by a counting argument, and `lake build --wfail` would pass.
- **Smallest correction:** Say where the collision is. Define the set of strings hashed for a commit (its canonical bytes, those of its ancestors, each directory's encoding, each file). Then either conclude `∃ context x y, x ∈ hashed a ∧ y ∈ hashed b ∧ x ≠ y ∧ H.apply context x = H.apply context y`, or assume `H` is injective on `hashed a ∪ hashed b` and conclude `a.covered = b.covered`. The existing proofs already carry these witnesses.
- **How sure:** Very sure.

## 2. The exit code of a commit with two problems depends on the order of checks; Lean, Python and SPEC differ

- **Where:** `SPEC.md` 146–150 (§4.1) and 275 (§8); `Repository.lean` ≈170–174 (`Repository.commit`); `gen_b31_vectors.py` 147–157 (`compute_commit`) and 216–219 (`check_ref`).
- **What is wrong:** SPEC says 2 comes before 1, but not which checks a reader must still make after one fails. Lean and Python both stop at the first failure, in different orders.
  - **Input A:** a commit whose `t=` names its own directory with a wrong digest, and whose parent is missing (shallow clone) or refused. SPEC gives 2. Python gives 2, because it checks `t=` before the parents. Lean gives 1, because `Repository.parents` fails before `accepted` is evaluated.
  - **Input B:** parents `P1 P2`, `P1` missing, and the record has a wrong digest for `P2`. SPEC line 147 says `P1` "is not checked" and `P2` is, so 2. Python and Lean both give 1.
  - **Input C:** a tag on a commit without a digest, with `Bolt-Commit:` first and a wrong `Bolt-Tree:` second. Python gives 1; with the two lines swapped it gives 2. SPEC gives 2 either way.
- **What it means:** Medium. Codes 1 and 2 mean different things to a user ("missing" against "a stated digest is wrong"). No vector covers these cases, so the Rust program is not held to either answer.
- **Smallest correction:** State in §4.1 and §8 that every check that can still be made is made, and that the code is the first in §8's order. In Lean, evaluate the record against the parents that could be read before passing on their errors. In Python, collect the errors and raise the highest. Add A, B and C as vectors.
- **How sure:** Very sure for A; sure for B and C.

## 3. `copied_stamp_is_accepted` is not about the reader, and its assumption fails for copied stamps there

- **Where:** `Stamp.lean` 18–21, 28–30 and 36–43; `Repository.lean` ≈173; `lean/README.md` 23.
- **What is wrong:** The theorem assumes `r.right computed` for an abstract `computed` that knows every ID. `Repository.commit` uses a different one: `directory` returns this commit's digest for any ID, and `commit` returns `[]` for any ID that is not one of its parents. With that `computed`, `right` is false for every stamp that names another directory or a commit that is not a parent, which is exactly a copied stamp. No theorem links the two.
- **What it means:** Low. The property does hold, because `accepted` only looks at `tree` and the parents, but the README row is not what was proved.
- **Smallest correction:** Add a lemma that `accepted` gives the same result for two `Computed` that agree on `tree` and on `parents`. Then state the theorem for `Repository.commit`: it does not return `wrong` when the record is right by a global assignment that agrees with the computed digests.
- **How sure:** Sure.

## 4. Left-out fields can change whether a commit has a digest

- **Where:** `lean/README.md` 21; `SPEC.md` 108 (§3.4); `Commit.left_out_changes_nothing` (`Commit.lean` ≈426–434).
- **What is wrong:** `bolt-links SP …` is one of the left-out fields. Add `bolt-links b31` or a record with a wrong `t=` to a commit, and it has no digest (exit 1 or 2). The theorem is about `Commit` values that were already accepted and never mentions `Repository.commit`. "Two commits that differ only in these have the same digest" is false as written.
- **What it means:** Low.
- **Smallest correction:** Write "if both are accepted" in both places.
- **How sure:** Sure.

## 5. The `tag` name rule with a tag on a tag, and "this covers its name too"

- **Where:** `SPEC.md` 186 (§5.2) and 196 (§5.3); `gen_b31_vectors.py` 203–209; the vector `on-a-tag`.
- **What is wrong:**
  - **Two readings of the name rule.** `refs/tags/on-a-tag` leads to a tag object that states nothing, then to the tag object `v1` that states both digests. Python checks the name only on the first tag object and accepts. A reader of line 186 can as well refuse: the inner tag states a digest, the ref is under `refs/tags/`, and its `tag` field is `v1`. Under Python's reading, an unsigned wrapper tag `v2` around the tag object of `v1` verifies under `refs/tags/v2`, which is what "nobody can present one release under the name of another" was meant to prevent.
  - **The signature does not always cover the name.** Line 196 says the signature "covers its name too". That holds only under `refs/tags/` and only for the first tag object. For `refs/other/x+b3-<D>` leading to a signed tag `v1`, nothing covers `D`, yet a files-only check may pass.
- **What it means:** Medium for the first, Low for the second (an optional feature).
- **Smallest correction:** Say in §5.2 which tag objects the name rule applies to, and refuse a tag object that states a digest when it is not the first. Limit the files-only check with a digest in the name to refs under `refs/tags/`.
- **How sure:** Sure of what Python does and that the text allows both readings; fairly sure of the second point.

## 6. A `bolt-links` field that goes on in a second line

- **Where:** `SPEC.md` 140–142 (§4.1); `Repository.lean` ≈141–143 (`addRecord`); `gen_b31_vectors.py` ≈263–265.
- **What is wrong:** Take the field `bolt-links` `LF` `SP` `x`. Lean and Python look at the first line only and refuse. By the text, the field is not "`bolt-links` alone" and is not followed by `TAB` or `CR`, so it can be read as "anything else": an ordinary field that stays in the digest. The text also does not say that `<name>` ends at the first `SP` or at the end of the first line.
- **What it means:** Low: one reader refuses what another gives a digest. No vector covers it.
- **Smallest correction:** Write "a field whose first line is `bolt-links` alone …", and "`<name>` is what stands up to the next `SP` or the end of the first line".
- **How sure:** Sure of the implementations; fairly sure the text is open.

## 7. Python: `index()` fails on a refused commit, and the limits of §9 are missing

- **Where:** `gen_b31_vectors.py` 240; 106–116; 200.
- **What is wrong:**
  - **Index.** `todo += self.read_commit(...)` is outside the `try`. A history with a commit that `read_commit` refuses raises `Refused` out of `index()`, and a missing parent raises `KeyError`. SPEC §6 says such a commit is left out, and that a shallow clone has no index. The vectors hold only the wrong-stamp case, so this does not show.
  - **Limits.** There is no limit of 4,096 directories (the code falls into Python's recursion limit instead), none of 64 tag objects, and none of 64 MiB. The Lean model also has no 64 MiB limit, and `lean/README.md` 34 does not list it under "Not in the model".
- **What it means:** Low. The published vectors are not affected, but these rules are untested.
- **Smallest correction:** Move the parent lookup inside the `try`, treat a missing object as "no index", and add the three limits with a vector for each.
- **How sure:** Sure.

## Where I found no mistake

- **Text of a digest:** `read_write` and `write_read` say what the README says, and the Lean and Python coding match §2.2.
- **BLAKE3 in Lean:** matches `derive_key` as far as I can read it.
- **Directories and commits:** apart from the points above, the Lean and Python readers match §3.2, §3.3 and §4.1 on modes, order, names, fields, the canonical bytes and the form of a record.
- **Lockfile and policy:** the two Python readers match §7.