# Proofs about the formats of `git-bolt`

These Lean 4 files define digests, files, directories, commits and stamps as described in [`SPEC.md`](../SPEC.md) and prove what users rely on. They were written from `SPEC.md`, not from the Rust code.

```sh
cd lean
lake build --wfail   # checks every proof, and fails if one has a gap (`sorry`)
lake exe vectors     # computes the published test vectors with the same definitions
```

`lake` comes with [elan](https://github.com/leanprover/elan), which gets the version of Lean that `lean-toolchain` names. There are no other dependencies.

## What is proved

**Two commits with the same digest are the same commit.** Take any two commits that are not refused, in one repository or in two, with SHA-1 or SHA-256. If they have the same digest, they have the same files, the same message, and the same fields apart from those that §3.3 leaves out, such as signatures. The same is true of their parents, and of every commit before them. Otherwise two different inputs that were hashed for these two commits have the same hash, so whoever has the two commits has found a collision. (`same_digest_same_commit` in [`Repository.lean`](GitBolt/Repository.lean))

The other theorems are:

| Statement | Theorem |
| --- | --- |
| The fields that §3.3 leaves out change nothing: if both commits are accepted, they have the same digest with and without them. | `Commit.left_out_changes_nothing` |
| Two directories with the same digest have the same entries, all the way down, or two different inputs that were hashed for them have the same hash. | `directory_covers_everything` |
| Exit code 2 is only given if a stamp says something false, in the commit itself or in its history. | `wrong_only_if_a_stamp_is_false` |
| If the stamps in a repository were made for commits that are accepted, no commit there gets exit code 2, wherever these stamps were copied to. So a tool that copies stamps when it rewrites commits causes no false alarm. | `copied_stamps_are_no_alarm` |
| If a commit is accepted and its stamp was made for it, every digest in the stamp was computed and is right. | `accepted_stamp_is_complete` |
| A digest written as text is read back as the same digest. There is only one way to write it as text. | `read_write`, `write_read` |

## What this rests on

- **The hash function.** The theorems hold for any function with 32 bytes of output. Every such function has collisions somewhere, because it has more inputs than outputs. So the theorems say where one would have to be: among the inputs that were hashed for the two things that are compared. We assume that nobody can find two such things for BLAKE3.
- **That these definitions say what `SPEC.md` says.** `lake exe vectors` checks this with examples: it computes every digest and exit code of a file, a directory or a commit in [`vectors/b31.json`](../vectors/b31.json) using the same definitions that the theorems use.
- **That the Rust code does what `SPEC.md` says.** Nothing is proved about the Rust code. It is tested with the same vectors, and these come from a second implementation, in Python.
- **Lean itself**, with its three usual axioms: `propext`, `Classical.choice` and `Quot.sound`.

Not in the model: Git, shallow clones, the names of refs, tags, the index, the lockfile, policies, and the files that `git-bolt` keeps for itself.
