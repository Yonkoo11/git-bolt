# Report on the second audit of version 6

On December 22, 2026, after rewriting most of `git-bolt` following the [first audit](../v6.0.0/REPORT.md), we asked four AI models from three companies to look for security problems and other mistakes in the rewritten code: commit `5fc48527411f6cb953272f8b8a20103d1b4ac95a` (`b3:cq4sxazwqaww1nq66awr41memtj7yq4agkvek9dekdnvfpr9pgv1`).

**In short:**

- **44 announced answers (53 attempts, $77.86):** the four models reported 189 findings (many found by two or three models). We checked each one in the code and tried out those about Git, GitHub or Windows: **162 are fixed**, **6 are accepted** (documented limits), and **21 were no mistakes**.
- **Three serious problems also affected released versions (up to 5.1.0):**
  1. **Two different objects with one Git ID inside a single pack:** while checking `p06-F.4`, we found and reproduced with real Git that `git index-pack` does not compare objects within the same pack. A server with a SHA1DC-evading collision can send both objects in one pack; `git-bolt` verifies whichever one Git reads first, and when Git later writes a `multi-pack-index` (as `git maintenance run` does by default in Git 2.56) Git switches to the other object — and an unreachable colliding object can also serve as an `OBJ_REF_DELTA` base for a reachable file. Version 6 now checks every pack index, `multi-pack-index`, loose object directory and alternate before reading any object, refuses the repository with exit code 2 if copies differ, and saves both copies as evidence (exit code 4 if Git hashes both to that ID).
  2. **A workflow file named `.yml` or `.yaml`** (`.github/workflows/.yml`) was skipped by `git bolt verify pins` because Rust's `Path::extension()` returns `None` for dot-files. GitHub runs such files (we tried it).
  3. **A digest in a tag name fetched only into `FETCH_HEAD`** (`git bolt fetch <remote> refs/tags/<tag+b3-...>`) was not verified (`p11-O.F1`, reproduced on the 5.1.0 binary).
- **Lean proofs:** three models independently noticed that `Hash.Collision` in the candidate was existential over all byte strings (always true by pigeonhole), making the main collision theorems vacuous. We replaced it with a collision specifically among the `(context, input)` pairs hashed for the two compared objects, and proved the stamp theorems over a whole `Repository`.
- **Follow-up 3-family review of the remediation diff (3 answers, $5.76):** because the duplicate-ID fix added a new module (`src/copies.rs`) and changed 35 other files after `5fc4852`, we ran an unannounced 3-family review of `src/copies.rs` and the full `5fc4852..bcaffe9` `src/` diff before release. It caught three critical bypasses in the first draft of `src/copies.rs` (`multi-pack-index` divergence / pack without `.idx`, literal `.idx` / non-UTF-8 pack names, and uppercase loose object filenames on case-insensitive filesystems) plus exit-code precedence, Windows cross-volume linking, and delta-cycle checks — all fixed with tests and planted faults (259 planted faults in [`tools/controls.py`](../../tools/controls.py)).

## What was announced, and what was not

We [announced](PREREGISTRATION.md) the commit hash, the four models, their settings, and the SHA-256 hashes of all 11 prompts in public commit [`b946668d`](https://github.com/servil-software-factory/git-bolt/commit/b946668d) before the first model was asked. The Internet Archive holds a [copy from that time](https://web.archive.org/web/20261222132805/https://github.com/servil-software-factory/git-bolt/blob/b946668d/audits/v6.0.0-r2/PREREGISTRATION.md).

After fixing the findings of the announced audit (including adding `src/copies.rs`), we ran one unannounced 3-family review (`raw-diff/`) of `src/copies.rs` and the `5fc4852..bcaffe9` `src/` diff. We publish all raw answers and run metadata for both.

| Review | Model | Answers | Time | Tokens in | Tokens out | Cost |
| --- | --- | --- | --- | --- | --- | --- |
| Announced | `anthropic/claude-fable-5.2` | 11 (12 attempts) | 9,394 s | 979,139 | 933,117 | $45.16 |
| | `anthropic/claude-opus-5.6` | 11 | 1,503 s | 705,242 | 169,197 | $6.20 |
| | `google/gemini-4-neon` | 11 (19 attempts) | 8,684 s | 949,350 | 1,067,696 | $18.86 |
| | `openai/gpt-6.3-astra` | 11 | 1,599 s | 454,565 | 77,140 | $7.63 |
| **Announced total** | | **44 (53 attempts)** | **9,394 s wall** | **3,088,296** | **2,247,150** | **$77.86** |
| Diff review | `anthropic/claude-fable-5.2` | 1 | 855 s | 98,097 | 78,354 | $3.92 |
| | `google/gemini-4-neon` | 1 | 569 s | 72,646 | 57,340 | $1.08 |
| | `openai/gpt-6.3-astra` | 1 | 84 s | 61,675 | 3,671 | $0.76 |
| **Total** | | **47** | | **3,320,714** | **2,386,515** | **$83.62** |

Notes on runs:

- Nine announced runs (one of Fable on `p11`, eight of Gemini) hit their completion-token ceiling on attempt 1 and completed on pre-registered recovery attempt 2 with reduced reasoning effort. All 9 archived attempt-1 outputs are in [`raw/`](raw).
- `openai/gpt-6.3-astra` declined to search for bypasses in `p11` (returning only a list of promises) and declined vulnerability hunting in the diff review (returning a non-security correctness and interoperability review, which still caught an unnecessary old-index open loop in `Frontier` and Windows cross-volume linking).
- All raw answers, prompts, and run records are in [`raw/`](raw), [`runs.json`](runs.json), [`manifest.json`](manifest.json), [`prompts.json`](prompts.json), and [`raw-diff/`](raw-diff).

## What was wrong in released versions (up to 5.1.0)

| Problem | Versions | Found via |
| --- | --- | --- |
| **Two different objects with one Git ID in one pack** + `multi-pack-index` switch (or `OBJ_REF_DELTA` base) | all up to 5.1.0 | `p06-F.4` (reproduced with 5.1.0 binary & real Git) |
| **`.github/workflows/.yml` / `.yaml` dot-file workflows skipped** by `git bolt verify pins` | 2.0.0 to 5.1.0 | `p07-O.1`, `p07-F.4` (confirmed GitHub runs them) |
| **Tag name digest fetched only into `FETCH_HEAD` not verified** (`git bolt fetch <remote> refs/tags/<tag>`) | up to 5.1.0 | `p11-O.F1` (reproduced with 5.1.0 binary) |

## What became of each finding

`F` = Claude Fable 5.2, `O` = Claude Opus 5.6, `G` = Gemini 4 Neon, `A` = GPT-6.3 Astra.

### Announced audit (`p01`–`p11`)

| Part | Findings | About | Outcome |
| --- | --- | --- | --- |
| p01 | O.1, F.1, G.1 | Quadratic `Record::new` / `of_parent` on a stamp with 700,000 `p=` entries | Fixed (`HashMap` in `Record`), with test |
| p01 | A.1 | Commit without message and without trailing LF gets no stamp | Fixed (specified in SPEC §4.2) |
| p01 | A.2, G.2; A.3 | `base32::range` error wording; non-ASCII character count/display in errors | Fixed, with tests |
| p01 | G.3 | `canonicalize_mode(b"")` returned `Ok` | Fixed, with test |
| p01 | F.2 | Leading zeros on tree modes | No mistake (`tree_entry_at` strips them; covered by vectors) |
| p02 | O.2, F.3, G.2 | `bolt.missing` spared `FETCH_HEAD` in `verify` | Fixed, with test |
| p02 | O.3 | Shallow clone: unverified v1/v2 stamps not warned about in `migrate` | Fixed (warning in `migrate`), with test |
| p02 | F.2 | Warnings dropped when `verify` failed | Fixed, with test |
| p02 | A.1, A.2 | `CommitReport` counted commits of other histories; `"0 with a stamp"` vs partial stamp | Fixed, with test |
| p02 | A.3; p08 O.5, A.6, F.3 | `eprintln!` panics (exit 101) if stderr cannot be written | Fixed (`text::say`), with test |
| p02 | A.4 | A parallel test required 2 CPUs | Fixed |
| p02 | O.1, F.4, G.1; F.1 | Digest stated for tree/blob ref; old digest version names in `check` | No mistake (`peel` refuses non-commit refs; H1 is v1–4, V3 is v5) |
| p03 | O.1, A.4, F.1, F.4e, G.2 | `evidence find` skipped objects above a wrong stamp, compared only HEAD/copies, compared digests instead of raw bytes/kinds, stopped at first error | Fixed (`cat-file --batch-all-objects` compares every object by kind and bytes, plus `repo.unequal()`), with tests |
| p03 | O.2, O.3, F.2, G.1; p10 O.2, A.11, F.5, G.1; p11 O.F4, G.2 | Unsigned inner tag digest satisfied signed outer tag; outer tag name unchecked when only inner tag stated a digest; SPEC §5.2/§5.3 unclear | Fixed in Rust, SPEC, Python and vectors, with tests |
| p03 | A.1, A.2, F.4d | `git bolt tag` deleted tag on read-back failure (race) and claimed deletion without checking | Fixed (never deletes), with test |
| p03 | A.3, F.4a, F.4c; A.5; F.3 | 64-signature limit silent; `signer()` quote/delimiter parsing; `evidence find` silent on open error; `TagRules.stamp` ignored with `Scope::Tree` | Fixed, with tests |
| p03 | O.4; F.4b | `--tree-only` with `--stamp`; reasons of tags that cannot be followed | No mistake |
| p04 | O.1, F.1; p11 O.F2, F.3 | Unopened/unlocked Notebook skipped comparison in hooks and reused Frontier | Fixed (read-only compare without lock; Frontier disabled), with test |
| p04 | O.3, F.2; O.4, A.2; A.1; A.4; A.5; F.3; F.Q4 | `"In-index merge"` unstamped; `bolt.ignorePaths` skipped for symref-only transactions; `fetch --no-write-fetch-head` deleted old `FETCH_HEAD`; `; ` in hook path; `promisor=false`; partial-clone error classification; clone-deletion message | Fixed, with tests |
| p04 | O.2, F.Q1; A.3; F.4 | `NO_HOOKS` only disables repo hooks (documented in SECURITY.md); non-executable `git` in `PATH` (`GIT_BOLT_REAL_GIT`); `git bolt fetch` disables repo `reference-transaction` hook | Accepted (documented) |
| p04 | F.Q2, F.Q3, G.1 | `work_tree()` in hooks; two-try retry loop; ambiguous short ref names | No mistake |
| p05 | O.1, A.1, G.1; O.2; O.3, F.1; A.2; A.3; A.4; F.2; F.3 | Damaged `base` stopped recording; damaged `log` dropped records; v5 Notebook comparison skipped unreadable commits; `notes.tsv` treated as v5 shard; cleanup deleted any `.bolt.tmp.`; `damaged-N` numbering; failed `base` write cleared open `base`; truncated v5 `wal.nb` tail failed `migrate` | Fixed, with tests |
| p05 | G.2; F.Q1, F.Q2, F.Q3 | Windows concurrent `base` reader/writer (tested on Windows CI: `whoever_reads_keeps_nobody_from_writing` passes); `gpg.program`; lock timeout; v5 submodule records | No mistake (verified on Windows CI) |
| p06 | A.1, A.2, A.3; F.2; F.3 | Quadratic pack comparison; re-hashing unchanged `midx` with new mtime; hashing unusable files; Windows 32 MiB loose budget disabled Frontier; non-checksum pack names (JGit) disabled Frontier | Fixed, with tests (including Windows CI) |
| p06 | F.4 | Two different objects with one ID in one repository (single pack + `multi-pack-index` bypass) | Fixed (`src/copies.rs`, `src/copies/midx.rs`, `src/git.rs`, `src/evidence.rs`), with tests and planted faults |
| p06 | O; F.1, F.Q, G.1 | Nothing found (`O`); `Verified.missing` in Frontier (shallow history, not unstamped commits); `record_input` | No mistake |
| p07 | O.1, F.4; A.1, G.2; A.2; A.3; A.4 | `.github/workflows/.yml` skipped; 64 MiB index shard limit; directory named `*.yml` read as workflow; two scopes reported as two digests; quadratic `lock` | Fixed, with tests |
| p07 | F.1, G.1; F.2; F.3; G.3; G.4; F.Q1 | `index::lookup`/`fetch` dropped or downgraded exit 2; 16-row truncation hid distinct digest under prefix; `\` in local `uses:`; missing `--` in `git config`; symlinked `.github`; `safe.bareRepository=explicit` broke pin fetches | Fixed, with tests |
| p07 | F.Q2, F.Q3 | Uppercase hex in `from_hex_auto`; Git < 2.29 (minimum supported Git is 2.36) | No mistake |
| p08 | O.1, F.1, G.1; O.2, F.2, G.2; O.3; O.4; O.6, F.4, G.3; A.1; A.2; A.3; A.4; F.5, G.4; F.6; F.Q1; F.Q2 | Missing `--lockfile` passed; `enable --global --stamp-commits` in local-verify repo; damaged `HEAD` as unborn; `GIT_BOLT_SKIP_HOOK` in `status`; unreadable evidence in `doctor`; `"no stamp"` wording; unreadable lockfile/policy treated as absent; `migrate` printed OK early; `tag -m -h` / `tag -m "---"`; bare repo `verify` message; unsanitized workflow filenames; `migrate_rest` evidence repo | Fixed, with tests |
| p08 | A.5; F.Q3 | Non-UTF-8 paths (`cd` into dir, documented in `help migrate`); `enable` under `bolt.ignorePaths` (shown by `status`/`doctor`) | Accepted |
| p09 | O.1, O.2, O.3; O.4, F.Q2; A.1; A.2, A.3, A.4; A.5; F.1, G.2; F.2 | SECURITY.md dubious ownership; CONTRIBUTING ruleset & `land.py`; `actions/checkout` `# v4.4.0` comments; `smoke_user_env.py` `CARGO_BUILD_TARGET`; `gen-ver.py` checks; `test_install.sh` space in `TMPDIR`; `release-artifacts.yml` `compare` runs `gen-ver.py --check` & checks tag digest; macOS reproducibility scope in script & SECURITY.md | Fixed, with tests |
| p09 | F.Q1; G.1 | `test_install.sh` in CI (run by `tests/release.rs`); shallow detached-HEAD `git clone --no-checkout` (tested on Git 2.43/2.53/2.56: succeeds; regression test added) | No mistake |
| p10 | O.1, A.1, F.1; O.6, A.2, F.3; O.3, A.3, F.2, G.3, G.5; O.4, A.9, F.7, G.4; O.5, A.7, A.8, A.10, G.6; O.7; A.4, A.5, A.6, F.4, F.6, G.2 | Vacuous `Hash.Collision` in Lean (replaced with hashed-`Inputs` collision); repo-wide stamp theorems in Lean; exit 2 vs 1 order (`t=` checked before parents in Lean/Rust/Python, §8 clarified); `index()` on refused commits; §9 limits aligned (4,096 dir depth, 64 MiB, 64 tags) across Rust/Lean/Python; leading zeros; §4/§4.1/§4.2/§3.4 wording | Fixed (`lake build --wfail` & `lake exe vectors` 257/257, `gen_b31_vectors.py --check` green) |
| p11 | O.F1; O.F3; O.F5; O.F9, F.2; O.F10; O.F11, F.1; O.F12; F.5 | `FETCH_HEAD` tag name digest; unreadable refs silently skipped; hook lost Notebook damage warning; `Held` mid-run change exit 1 -> 2; `index update` raw verification + SECURITY.md `fetch`; shallow clone + `Bolt-Commit:` docs; `help fetch` hooks wording; `verify tag --tree-only --no-shallow` in shallow clone | Fixed, with tests |
| p11 | G.1 | `git hook list` outside a repository (tested with Git 2.56: `enable`/`status`/`doctor` exit 0) | No mistake |

### Follow-up 3-family remediation-diff review (`raw-diff/`)

| Findings | About | Outcome |
| --- | --- | --- |
| G.1, F.4 | `multi-pack-index` offset divergence and `.pack` without `.idx` bypassed `look_for_unequal` and `Frontier` | Fixed (`src/copies/midx.rs`, orphan `.pack` refusal, `Sources::validate`), with tests & planted faults |
| G.2, F.4 | Literal `objects/pack/.idx` dotfile (`Path::with_extension`) and non-UTF-8 `*.idx` names bypassed `look_for_unequal` | Fixed (raw `OsString` suffix replacement), with test & planted fault |
| G.3, F.4 | Uppercase loose filenames (`objects/AB/CDEF...`) bypassed `look_for_unequal` on case-insensitive filesystems | Fixed (case-insensitive loose scan storing actual on-disk paths), with test & planted fault |
| G.4, G.8, G.9, F.1 | `fetched()` and `index::lookup` downgraded `StoreErrorKind::Twice` to exit 1; `begin_batch` preferred `Unread` over `Different`; one bad pack group failed the whole `View` | Fixed, with tests & planted faults |
| G.5, A.C1; G.11 | Windows `link_file` failed across volumes / read-only NTFS; Unix `symlink` with relative paths | Fixed (`fs::copy` fallback on Windows; `std::path::absolute` on Unix) |
| F.2, F.3, F.6, G.6, G.15 | Unchecked delta cycles when `!repeats` or in original multi-edge graph; O(N²) cycle check; `checked_shl(7)` bug | Fixed (O(N) shared-`verified` graph check for both rewritten view and original multi-edge graph; `v >> 57 == 0`) |
| G.7, F.7 | `Evidence::find` blocked saving cross-repo collision proof when an unrelated unequal object existed, and refused single-repo `evidence find` | Fixed (`stream_object_for_evidence`; single-repo check) |
| G.10, F.5, F.7, A.C2–C4 | 32-bit overflow & sparse-file OOM in `PackIndex::read`; TOCTOU re-read in `separate`; `repeat_n` path blowup; v1 index hint; 5,000-entry SHA-1/SHA-256 unit tests | Fixed (`try_reserve_exact`, `checked_mul`, `(×N)` formatting, unit tests) |
| A.D1; G.12, G.13, G.14, G.16, F (rest), A.D5 | Unnecessary old `.idx` open in `Frontier` when `additions.is_empty()`; `Writer::record` extra `check()` when unlocked; `verify_and_record` symref short-circuit; corrupt loose `HEAD` branch; `\r` in `is_partial_clone`; `fetch --dry-run`; `help fetch` wording | Fixed |
| F (`v5::compare`), A.D2–D4, D6 | Shallow commits in `v5::compare` (absent from `seen`); 6.0 major API changes; unit test style notes | No mistake / noted |

## How we checked the fixes

Every code fix got a test that failed before the fix, and all new checks got planted faults in [`tools/controls.py`](../../tools/controls.py) (259 planted faults, all 259 noticed). After the final remediation commit, we ran:

- `python3 tools/land.py --skip-clean-check` (formatting, `clippy -D warnings`, `rustdoc -D warnings`, 283 nextest tests, doctests, Python test vectors, clean-`$HOME` real-user smoke test, and all 259 planted faults),
- `cd lean && lake build --wfail && lake exe vectors` (33 jobs, 257/257 vectors, standard axioms only),
- all 283 tests across 9 Git versions (2.36.0 through 2.98.0, plus hostile `~/.gitconfig`),
- CI on Linux, macOS, and Windows (including Windows concurrent Notebook reader/writer and large loose object tests).
