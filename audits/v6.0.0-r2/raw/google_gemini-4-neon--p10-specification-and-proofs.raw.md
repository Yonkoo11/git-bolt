Overall, the specification, the Lean proofs, and the Python implementation are remarkably clean and well-aligned.

On **Question 2 (Lean theorems vs. `lean/README.md`)**: I found **no mistakes**. Every theorem listed in `lean/README.md` (`same_digest_same_commit`, `Commit.left_out_changes_nothing`, `directory_covers_everything`, `copied_stamp_is_accepted`, `accepted_stamp_is_complete`, `read_write`, `write_read`) says what `lean/README.md` claims, with no hidden assumptions and no vacuous/empty cases.

Below are the mistakes found across `SPEC.md`, the Lean model, and `tools/gen_b31_vectors.py`.

---

### 1. `SPEC.md` §5.2 — Tag-name rule for nested tags contradicts `gen_b31_vectors.py` and the `refs/tags/on-a-tag` vector

- **Where:** `SPEC.md`, §5.2 (last bullet, "If a tag object or the name of its ref states a digest…"); compare with `tools/gen_b31_vectors.py`, `Repository.check_ref` (around lines 195–201) and `make` (`v1` / `on-a-tag`, around lines 543 and 553).
- **What is wrong:** `SPEC.md` §5.2 says:
  > If a tag object or the name of its ref states a digest, the tag object has to have exactly one `tag` field, in UTF-8, and under `refs/tags/` this has to be the name of the ref. So nobody can present one release under the name of another.

  §5.3 allows a ref to lead through up to 64 tag objects, but §5.2 does not say how this rule applies to nested tags. In `tools/gen_b31_vectors.py`, the test vector `refs/tags/on-a-tag` points to an outer tag (`tag on-a-tag`, stating no digest), which points to an inner tag `v1` (`tag v1`, stating `Bolt-Tree` and `Bolt-Commit`):
  1. A reader following `SPEC.md` literally sees that the inner tag object `v1` states a digest under `refs/tags/on-a-tag`, compares its `tag` field (`v1`) with `on-a-tag`, and **refuses** it. `check_ref` only checks `name[10:] != inner` when `depth == 0`, so it **accepts** `refs/tags/on-a-tag` (exit code 0).
  2. Conversely, under `check_ref`'s logic (`if here or (in_name and depth == 0):`), if `refs/tags/fake` points to an outer tag with `tag wrong-name` (stating no digest) which points to an inner tag `v1` (stating a digest), neither tag's `tag` field is checked against `fake`, weakening the stated goal ("So nobody can present one release under the name of another").
  3. In the same sentence, "this has to be the name of the ref" is slightly imprecise: the `tag` field holds the name without the `refs/tags/` prefix (e.g. `v1`, not `refs/tags/v1`).
- **What it means for somebody who relies on it:** `High` — an independent implementation written from `SPEC.md` alone can refuse the published `refs/tags/on-a-tag` test vector, or disagree with `git-bolt` on nested tags.
- **The smallest correction:** State explicitly in `SPEC.md` §5.2 that under `refs/tags/<name>`, the `tag` field must equal `<name>` (without `refs/tags/`), and specify whether this applies only to the outermost tag object (and whether it is triggered when *any* tag in the chain states a digest, or only when the outermost tag or ref name does) or to every tag object in the chain. Align `check_ref` in `tools/gen_b31_vectors.py` with whichever rule is intended.
- **How sure you are:** Very sure.

---

### 2. `SPEC.md` §4.1 — `<name>` in `bolt-links SP <name>` is under-specified

- **Where:** `SPEC.md`, §4.1 (second bullet, "`bolt-links SP <name>` with any other name of 1 to 64 printable ASCII characters…"); compare with `lean/GitBolt/Repository.lean` (`addRecord`, lines 139–151) and `tools/gen_b31_vectors.py` (`read_stamp`, lines 253–257).
- **What is wrong:** `SPEC.md` §4.1 says:
  > `bolt-links SP <name>` with any other name of 1 to 64 printable ASCII characters: a record in another format. It is not looked at.

  It does not state that `<name>` is delimited by `SP` (or end of line), that `SP` (`0x20`) is excluded from `<name>`, or that arbitrary data after a following `SP` (and any continuation lines) is ignored. Because "printable ASCII" ordinarily includes `SP` (`0x20`–`0x7E`), two readers of `SPEC.md` can disagree on:
  - `bolt-links  foo` (two spaces after `bolt-links`): Lean and Python split on `SP`, obtain an empty `<name>`, and refuse it.
  - `bolt-links b32 <more than 64 bytes>`, `bolt-links b32 \t`, or `bolt-links b32 x\n y`: Lean and Python check only the first `SP`-delimited token against `0x21`–`0x7E` (length 1–64) and ignore everything after the `SP` (and continuation lines); a reader checking the whole field or whole line as `<name>` would refuse them.
- **What it means for somebody who relies on it:** `Medium` — two implementations can disagree on accepting vs. refusing commits that carry non-`b31` `bolt-links` records.
- **The smallest correction:** In `SPEC.md` §4.1, specify that `<name>` is the bytes up to the next `SP` or end of line, consisting of 1 to 64 non-space printable ASCII bytes (`0x21` to `0x7E`), and that anything following a `SP` after `<name>` (including continuation lines) is not looked at.
- **How sure you are:** Very sure.

---

### 3. `lean/GitBolt/Repository.lean` — `Repository.commit` returns exit code 1 instead of 2 when a stamp is wrong and a parent is missing or refused

- **Where:** `lean/GitBolt/Repository.lean`, `Repository.parents` and `Repository.commit` (lines 155–169).
- **What is wrong:** `Repository.commit` evaluates `parents` before checking the `t=` digest in the stamp:
  ```lean
  let files ← r.directory 4097 tree
  let parents ← Repository.parents (r.commit H length) ids
  let computed : Computed := ⟨fun _ => files.digest H, fun id => ((ids.zip (parents.digests H)).lookup id).getD []⟩
  if (records.lookup r.format).all (·.accepted computed tree ids) then return .mk files parents stored.fields stored.message else wrong
  ```
  Consider a commit `C` with a valid directory `T`, a `b31` stamp stating a wrong digest for `t=T`, and a parent `P` that is missing (e.g., shallow clone) or refused (exit code 1). `Repository.commit` short-circuits on `P` and returns `refused` (`.error 1`), whereas `SPEC.md` §4.1 and §8 ("exits with 4 before 2, 2 before 3, and 3 before 1") — and `tools/gen_b31_vectors.py` — require exit code 2 (`wrong`).

  Similarly, if `C` has two parents `[P1, P2]` where `P1` is missing/refused (exit 1) and `P2` is valid with a wrong `p=` digest in `C`'s stamp (or `P2` itself has a wrong stamp, exit 2), `Repository.parents` short-circuits on `P1` and returns `.error 1` instead of `.error 2`.
- **What it means for somebody who relies on it:** `Medium` — does not affect any accepted commit, any computed digest, or any theorem in `lean/README.md`, but the Lean model disagrees with `SPEC.md` on the exit code for these commits.
- **The smallest correction:** Check `t=` against `files.digest H` before recursing into `parents`, and evaluate all parents (checking `p=` for each parent whose digest was computed), returning `.error 2` over `.error 1` if any check yields `wrong`.
- **How sure you are:** Certain.

---

### 4. `tools/gen_b31_vectors.py` — `Repository.index` crashes on reachable refused commits or missing/non-commit parents

- **Where:** `tools/gen_b31_vectors.py`, `Repository.index` (around line 231).
- **What is wrong:** In `Repository.index`:
  ```python
  todo += self.read_commit(self.objects[oid][1])[1]
  try:
      digest = self.commit(oid)
  except (Refused, Wrong):
      continue
  ```
  `self.read_commit(self.objects[oid][1])[1]` is outside the `try ... except` block and assumes `oid` is present in `self.objects`, is a `"commit"`, and has a valid header. If any commit reachable from `refs/heads/` or `refs/tags/` is refused by `read_commit` (e.g., malformed header) or has a parent ID that is missing from `self.objects` or refers to a non-commit object, `index()` crashes with an unhandled `Refused` or `KeyError`. `SPEC.md` §6 requires that refused commits simply be left out.
- **What it means for somebody who relies on it:** `Medium` — `index()` fails on valid inputs that `SPEC.md` §6 explicitly covers (it only avoided crashing in `make()` because `r.refs` had no malformed commits or missing/non-commit parents).
- **The smallest correction:** Move the parent lookup into the `try` block using `self.get(oid, "commit")`:
  ```python
  try:
      todo += self.read_commit(self.get(oid, "commit"))[1]
      digest = self.commit(oid)
  except (Refused, Wrong):
      continue
  ```
- **How sure you are:** Certain.

---

### 5. `tools/gen_b31_vectors.py` — Exit-code precedence (`2` before `1`) violated in `compute_commit` and `check_ref`

- **Where:** `tools/gen_b31_vectors.py`, `Repository.compute_commit` (around lines 146–149) and `Repository.check_ref` (around lines 206–209).
- **What is wrong:** `SPEC.md` §8 requires exit code 2 before 1, and §4.1 says that for `p=` checks, "Where the parent has no digest because history is missing, this is not checked."
  1. In `compute_commit`, if a merge commit has parents `[P1, P2]` where `P1` is missing/refused (exit 1) and `P2` is present with a wrong `p=` digest in the stamp (or `P2` itself fails with exit 2), the loop immediately propagates `Refused` from `P1` and exits with 1 instead of 2.
  2. In `check_ref`, if a ref states both a commit digest (`+b3-` or `Bolt-Commit`, checked first) and a wrong `Bolt-Tree` (checked second) on a commit whose history is missing/refused, `self.commit(oid)` raises `Refused` (exit 1) before `Bolt-Tree` is checked (exit 2).
- **What it means for somebody who relies on it:** `Medium` — returns exit code 1 instead of 2 when both a refusal and a wrong digest occur in the same check.
- **The smallest correction:** In both loops, inspect all parents / all `stated` digests and remember the first `Refused` while still checking the remaining entries for `Wrong`, raising `Wrong` before `Refused`.
- **How sure you are:** Certain.

---

### 6. Missing §9 limits in `tools/gen_b31_vectors.py` (and 64 MiB limit in `lean/GitBolt/Repository.lean`)

- **Where:**
  - `tools/gen_b31_vectors.py`: `Repository.directory`, `Repository.read_commit`, `Repository.read_tag`, `Repository.check_ref`, `Repository.index`, `read_lockfile`, `read_policy`.
  - `lean/GitBolt/Repository.lean`: `Repository.directory` (line 105) and `Repository.commit` (line 160).
- **What is wrong:** `SPEC.md` §9 (and §5.3) requires refusing:
  - commits, directories, tag objects, or §7 files larger than 64 MiB;
  - directories nested more than 4,096 deep;
  - chains of more than 64 tag objects between a ref and a commit.

  `tools/gen_b31_vectors.py` does not enforce any of these limits (e.g., `check_ref` accepts a chain of 65 tag objects, and `directory` accepts nesting deeper than 4,096). `lean/GitBolt/Repository.lean` enforces the 4,096 directory depth limit (`r.directory 4097 tree`), but does not enforce the 64 MiB size limit on commits or directories.
- **What it means for somebody who relies on it:** `Low` — only affects oversized inputs or deep tag/directory chains, not normal objects or digest values.
- **The smallest correction:** Add the 64 MiB, 4,096-depth, and 64-tag checks to `tools/gen_b31_vectors.py`, and either add the 64 MiB check to `Repository.lean` or note in `lean/README.md` that object size limits are not modeled.
- **How sure you are:** Certain.