# Quality

Every protection below is stated beside what remains outside it.

## Dependencies and codebase layout

`git-bolt` consists of focused, `#![forbid(unsafe_code)]` Rust modules (`hex.rs`, `canonical.rs`, `git.rs`, `cache.rs`, `sign.rs`, `chain/`, `hooks.rs`, `notebook.rs`, `anchor.rs`, `pins/`, and `main.rs`) with a single direct runtime dependency:

- All platforms (Linux, macOS, and Windows) use `blake3-servil-core` (with its companion `blake3-servil-version` crate; exact versions pinned in `Cargo.toml` and `Cargo.lock`).

`git-bolt` links no SHA-1 library, no compression library, no YAML crate, and no signature library. An independent pure-Go `git-bolt-blake3-v1` verifier exists in [`terraform-provider-gitbolt`](https://github.com/servil-software-factory/terraform-provider-gitbolt) (verified against [`vectors/v1.json`](vectors/v1.json)), alongside pure-Python BLAKE3 reference vectors in [`tools/blake3_ref.py`](tools/blake3_ref.py).

## Compiler checks (`Cargo.toml`)

- `unsafe_code = "forbid"`: keeps this crate within Rust's safe subset (does not apply to the BLAKE3 assembly dependencies).
- `unused_must_use = "deny"` and `unreachable_patterns = "deny"`: prevent silently ignored `Result` values and dead match arms.

Limit: compiler checks do not prevent panics from `.unwrap()` on broken invariants or out-of-memory aborts on huge inputs.

## Hazards, protections, and limits

For Git subprocess isolation, `.bolt/` SSRF/YAML hardening, ephemeral fetches, and local Frontier cache validation, see [SECURITY.md › Hardening](SECURITY.md#hardening-in-git-subprocess-calls-pins-and-caches).

| Hazard | Protection | What remains outside it |
|---|---|---|
| Malformed framing or deep recursion exhausts the stack | Framing headers (`git cat-file --batch` header line), tag peeling (depth `64`, cycle detection), and ASN.1 parsing (depth `16`) are strictly bounded; tree walks are iterative (`Vec` stack). | Extremely large repositories or wide single directories consume memory proportional to their live working set (no arbitrary repo-scale size caps). |
| Incorrect submodule measurement copied into `g=` | `resolve_local_gitlinks` verifies each checked-out submodule commit chain before recording its digest and propagates `Mismatch`/`Malformed` failures fail-closed. | Unchecked-out submodules fall back to their legacy Git commit ID (`0x01` in SHA-1 repos, `0x03` in SHA-256 repos). |
| Terminal escape or bidi-override injection from ref names or remote stderr | `sanitize_for_tty` replaces ASCII/Unicode control, line/paragraph separator, zero-width, and bidirectional-formatting characters with `?` before printing. | Raw bytes printed directly by stock `git` are unaffected. |
| Malformed Git tree, commit, tag, Notebook, workflow YAML, or `reference-transaction` inputs | Strict parsers rejecting invalid modes, unsorted or duplicate tree entries, uppercase hex, continuation lines on `bolt-* blake3` headers, symlinks, and malformed lines; seeded mutation fuzzing (`tests/parser_fuzz.rs`, 20k cases in CI) requires parsers to fail closed without panicking. | Seeded mutation fuzzing is finite; it does not prove the absence of panics on untested input shapes. |

## Causal testing and formal verification

- **Lean 4 proofs (`lean/`):** Machine-checked Lean 4 proofs (toolchain pinned in [`lean/lean-toolchain`](lean/lean-toolchain)) covering canonical commit/tree encodings (`Canonical.lean`, `Tree.lean`), chain soundness under collision resistance (`Chain.lean`), pre-canonicalization commit header validation (`CommitHeader.lean`), signed anchor tag `-----BEGIN ` truncation / duplicate-trailer rejection (`Anchor.lean`), `+blake3-<64-hex>` digest-pin parsing (`Pin.lean`), local Notebook parsing / collision detection / atomic merge (`Notebook.lean`), workflow-pin remote specifier validation & additive policy overlay monotonicity (`Policy.lean`), conditional preservation under intact copies and order-sensitive current links (`Links.lean`), and stateful `GBFR` v4 warm-cache vs. cold-replay refinement + necessity counterexamples (`Frontier.lean`), with L3 differential conformance vectors (`lean/TestVectors.lean` ↔ `tests/lean_conformance.rs` + `src/chain/cache.rs`, regenerated and diffed in Linux CI; reproduce locally with `cd lean && lake build && lake env lean --run TestVectors.lean`).
- **Red→green regression verification ([`cargo-causal`](https://github.com/servil-software-factory/cargo-causal)):** On every pull request, Linux CI applies only the PR's test diff onto the base commit and requires new regression tests for bug fixes to fail at runtime on the base commit and pass on the PR commit.
- **Planted-fault controls ([`tools/controls.py`](tools/controls.py)):** Copies the repository to a temporary directory and changes one behavior at a time (covering `bolt-tree`/`bolt-parent` checks, `bolt.missing = error`, malformed `reference-transaction` lines, `--no-shallow`, conflicting pins, cache MAC checks, SSH/OpenPGP/X.509 signer checks, unmatched `bolt-gitlink`, duplicate tree entries, tag type checks, duplicate `bolt-tree`, `GIT_DIR` handling, Notebook collision detection, anchor tag rename rejection, lockfile pin mismatch, signed-tag verification and v3 naming, ordering, profile, context and partial-coverage rules). Every control must cause a runtime test failure, not a compilation failure.

- **Historical compatibility:** In a complete checkout with tags run `python3 -IB tools/check_history.py target/debug/git-bolt` after `cargo build --locked`. Linux CI requires the six actual v1/v2 release tags to resolve to the original Git and BLAKE3 IDs and checks ancestry through the roots. This test is for digest bindings, not signer identity.
- **Performance & closed checkpoints:** Hooks reuse verified, link-closed checkpoints in the **local Frontier cache** (storing H1, H3, and deduplicated per-ancestry open `ClaimSet`s separately, and restricting shallow clones to tree/blob cuts only) bound to validated store files and local Notebook continuity, replaying without checkpoints if any detached v3 observation could name a subject behind a cut. Large uncached cold walks automatically parallelize across persistent pipelined `git cat-file --batch` workers. Explicit audit commands (`verify`, `check`, `fsck`, `scan`, `id`) always read raw objects memory-only.
- **Named-link conformance:** [`vectors/v3.json`](vectors/v3.json) predates the implementation. `tests/conformance.rs` reconstructs the stored objects with Git and checks the raw and canonical bytes, Git and BLAKE3 IDs, writer output and coverage for both formats. The Lean copy theorem assumes correct initial measurements and intact observations. The Rust tests check selected instances, not compiler equivalence. [`vectors/v3-conformance.json`](vectors/v3-conformance.json), generated by `tools/gen_v3_conformance_vectors.py`, adds malformed records and verification cases for both formats; `tests/conformance.rs` runs `git bolt check --json`, `check --strict-v3` and `id --v3` on each. [`vectors/history.json`](vectors/history.json) freezes artifacts made by 1.0.0 through 2.0.0 with their own hooks; the same file's test requires their original IDs, tag, pin and Notebook outcomes, and exit 2 on altered copies. [`vectors/v3-writer.json`](vectors/v3-writer.json) gives Git-made candidate commits and the writer output expected for each, computed by `tools/gen_v3_conformance_vectors.py`; the same file's test stamps each candidate through the post-commit hook entry point and requires those bytes.

### Reproducing the performance comparison

`tools/bench_links.py` compares release binaries on real Git commands using isolated temporary repositories and Notebooks. Build each version with `cargo build --locked --release`. Prepare the reference histories on a build machine, then transfer the fixtures to a quiet machine. Use Git 2.56+ for direct comparisons with 2.0.0.

```sh
python3 -IB tools/bench_links.py prepare ./fixtures
python3 -IB tools/bench_links.py check ./fixtures old=/path/to/old/git-bolt v3=/path/to/new/git-bolt
python3 -IB tools/bench_links.py measure ./fixtures old=/path/to/old/git-bolt v3=/path/to/new/git-bolt
```

Only `measure` collects timings. Each row includes all samples, in ns, and the median in ms. Cold means empty git-bolt state, not cold OS buffers. The plain and legacy workloads share exact input commits. In the native comparison each program sees its own generation's wire encoding with the same canonical content. A synthetic history is not a prediction for a particular user repository.

## Pre-registered and published AI auditing

Before every major release, `git-bolt` undergoes a three-stage **pre-registered and published AI security audit** across independent frontier model families (specified in the [Servil Software Factory Manual, Chapter 5](https://github.com/servil-software-factory/.github/blob/main/manual/05-preregistered-audits.md)) so anyone can verify that nothing was cherry-picked or buried:

1. **Stage 1 — Public pre-registration before spending a token:** We commit `audits/<release>/PREREGISTRATION.md`, `manifest.json`, the prompt template, and the exact rendered `prompts.json` (pinning the target commit SHA, canonical `git-bolt` BLAKE3 ID, exact model identifiers, reasoning settings, and clean-room code partitions) and timestamp them externally (immutable digest-bound Git tag, public posts, and Internet Archive Wayback Machine) before the first API call runs.
2. **Stage 2 — Private execution and remediation:** Every pre-registered run executes verbatim under a short private embargo while findings are verified at primary source. Every confirmed vulnerability affecting users is fixed with automated `cargo-causal` regression tests before raw transcripts are released.
3. **Stage 3 — Complete unedited publication:** We publish `audits/<release>/REPORT.md` (with a full disposition ledger mapping every finding to its fix or documented boundary, plus wall-clock time, prompt/reasoning/output token counts, and exact USD spend), `runs.json`, and **every unedited raw transcript** under `audits/<release>/raw/`—including incomplete runs, token-ceiling hits, or model refusals.

### The v4.1.0 pre-registered 3-family audit (`refs/bolt/index` & `GBFR` v4)

Three AI model families (`anthropic/claude-fable-5.2`, `google/gemini-4-neon`, `openai/gpt-6.3-astra`) conducted a focused clean-room pre-registered audit covering 100% of the `v4.0.0..26db2fb7` `refs/bolt/index` (`GBIX` v1) implementation, `GBFR` v4 `DigestCache`, CLI/hook integration, `SPEC.md §6.4`, `tests/index.rs`, and `tools/controls.py` across three compact partitions:

- **v4.1.0 Round 1 (candidate `26db2fb7`, 9/9 `finish=stop` across 10 recorded attempts, `$10.59` USD):** [`PREREGISTRATION.md`](audits/v4.1.0/PREREGISTRATION.md) (archived in the Internet Archive Wayback Machine before spending any tokens), [`manifest.json`](audits/v4.1.0/manifest.json), [`prompts.json`](audits/v4.1.0/prompts.json), [`REPORT.md`](audits/v4.1.0/REPORT.md), [`runs.json`](audits/v4.1.0/runs.json), and all 10 unedited attempt transcripts under [`audits/v4.1.0/raw/`](audits/v4.1.0/raw/). Every verified Critical, High, Medium, and high-signal Low finding (frontier `persist_stamp` replay guard & `update_index` replay, `Fact::Blob` `BlobMemo::Cut` + `cuts_hit`, strict `is_index_ref` confinement to `refs/bolt/index`, fail-fast propagation of all Exit 2/3/4 errors, positive digest assertion, `--no-filters` shard writes, `--no-recurse-submodules` + `--no-write-fetch-head`, bounded/sanitized fetch stderr, `refs/bolt/` confinement, and `SPEC.md` sync) was fixed in `36c0a750`.
- **v4.1.0 Round 2 (post-unified-`GBIX`-v1-rewrite candidate `1b2671e7`, 9/9 `finish=stop` in 1 attempt each, `$9.44` USD):** [`PREREGISTRATION.md`](audits/v4.1.0-r2/PREREGISTRATION.md) (archived in the Internet Archive Wayback Machine before spending any tokens), [`manifest.json`](audits/v4.1.0-r2/manifest.json), [`prompts.json`](audits/v4.1.0-r2/prompts.json), [`REPORT.md`](audits/v4.1.0-r2/REPORT.md), [`runs.json`](audits/v4.1.0-r2/runs.json), and all 9 unedited transcripts under [`audits/v4.1.0-r2/raw/`](audits/v4.1.0-r2/raw/). Zero Critical findings; every verified High, Medium, and Low finding (`cached_commit_ids` `claims_id == 0` & `cuts_hit` guard, symbolic ref rejection to/from `refs/bolt/index` including `HEAD`, direct index-only ref-tx isolation, NUL-delimited `ls-tree --full-tree -z` full root-tree validation, `--into` `refs/bolt/` rejection + commit-type/error-class probe + CAS `update-ref` + candidate fetch `core.hooksPath`/`protocol.ext.allow=never`, fail-closed `existing_commit_mask`/`refs/heads` peel/Notebook crowd-out fallback, `SPEC.md` §3.3 & §6.4 alignment, confined test `HOME`, deterministic clean-filter & incremental-oracle tests, and UTF-8 `controls.py` I/O) was fixed in `10b85090`.

### The v4.0.0 pre-registered 3-family audit

Three AI model families (`anthropic/claude-fable-5.2`, `google/gemini-4-neon`, `openai/gpt-6.3-astra`) conducted a full clean-room pre-registered audit covering 100% of `src/` (28 files), `install.sh`, `.github/workflows/release-artifacts.yml`, `SPEC.md`, `SPEC-v3.md`, `lean/GitBolt/Links.lean`, and `lean/GitBolt/Frontier.lean` across nine compact partitions (`98–119 KiB` each), following the pre-`v4.0.0` simplicity pass (`#193`, `6c85a509`):

- **v4.0.0 (candidate `6c85a509`, 27/27 `finish=stop` across 34 recorded attempts, `$36.48` USD):** [`PREREGISTRATION.md`](audits/v4.0.0/PREREGISTRATION.md) (archived in the Internet Archive Wayback Machine before spending any tokens), [`manifest.json`](audits/v4.0.0/manifest.json), [`prompts.json`](audits/v4.0.0/prompts.json), [`REPORT.md`](audits/v4.0.0/REPORT.md), [`runs.json`](audits/v4.0.0/runs.json), and all 34 unedited attempt transcripts under [`audits/v4.0.0/raw/`](audits/v4.0.0/raw/). Zero Critical findings; every verified High, Medium, and high-signal Low finding (including frontier tree-cut `cuts_hit` replay, `--full-history` `unlisted = ignore` scope enforcement, same-fetch `Tree -> Commit` pin upgrades, exit-4 proof preservation past comparison errors, `BoltError::of` witness sealing, `OwnFiles` exit-3 persistence errors, atomic pre-write untouched-shard validation, option-value flag guards, double-hyphen pin rejection, shallow submodule coverage, Windows `Cutoff::stable`, and `GitRepo::refresh_state()`) was fixed in `49c1c905` (`tests/prereg_v4_audit_regressions.rs` + 4 new planted-fault controls).

### The v3.0.0 pre-registered 3-family audits (Round 1 & Round 2)

Three AI model families (`anthropic/claude-fable-5.2`, `google/gemini-4-neon`, `openai/gpt-6.3-astra`) conducted two full clean-room pre-registered audits covering 100% of `src/` (26 files), `SPEC.md`, `SPEC-v3.md`, and `lean/GitBolt/Links.lean` across seven compact partitions:

- **v3.0.0 Round 1 (candidate `ba0bdf95`, 21/21 `finish=stop` across 24 attempts, `$31.95` USD):** [`PREREGISTRATION.md`](audits/v3.0.0/PREREGISTRATION.md), [`manifest.json`](audits/v3.0.0/manifest.json), [`prompts.json`](audits/v3.0.0/prompts.json), [`REPORT.md`](audits/v3.0.0/REPORT.md), [`runs.json`](audits/v3.0.0/runs.json), and all 24 unedited attempt transcripts under [`audits/v3.0.0/raw/`](audits/v3.0.0/raw/). Every verified Critical, High, Medium, and Low finding (80 discrete findings across 120 triaged, including workflow YAML `uses:` bypasses, `scan` tag-anchor enforcement, `fetch` rollback of `refs/heads/*` and `.git/shallow`, and legacy `bolt-gitlink` frontier replay) was fixed in `991af185` (`tests/prereg_v3_audit_regressions.rs`).
- **v3.0.0 Round 2 (candidate `fbec95af`, post-`GBFR` v4 performance work & Round 2 simplicity pass; 21/21 `finish=stop` across 24 attempts, `$33.78` USD):** [`PREREGISTRATION.md`](audits/v3.0.0-r2/PREREGISTRATION.md), [`manifest.json`](audits/v3.0.0-r2/manifest.json), [`prompts.json`](audits/v3.0.0-r2/prompts.json), [`REPORT.md`](audits/v3.0.0-r2/REPORT.md), [`runs.json`](audits/v3.0.0-r2/runs.json), and all 24 unedited attempt transcripts under [`audits/v3.0.0-r2/raw/`](audits/v3.0.0-r2/raw/). Zero Critical findings; every verified High, Medium, and Low finding (cross-cut `GBFR` v4 open-claim replay, `VerifySession::standalone` `prior_claims` reconciliation, `git bolt check <tag>` `Bolt-Tree:`/`Bolt-Commit:` anchor enforcement, `git bolt fetch` hook isolation under `--read-only`/`--verify-sig`, per-layer `--personal` `signed-tag` conjunction, `GIT_BOLT_REAL_GIT` / `resolve_full_refname` hardening, `Frontier::publish` bounds & manifest pre-check, and typed exit-2 tag APIs) was fixed in `782462c6` with 8/8 RED→GREEN Causal Testing regression tests (`tests/prereg_v3_r2_audit_regressions.rs`), **194** unit/integration tests, **66** planted-fault controls, and native `x86-9700x` re-timing (**−19.9%..−99.4%** vs `2.0.0` across all 48 cells).

### The v2.0.0 audits (Round 1 & Round 2)

Three AI model families (`anthropic/claude-fable-5.2`, `google/gemini-4-neon`, `openai/gpt-6.3-astra`) audited `git-bolt` v2.0.0 across two full pre-registered rounds covering 100% of `src/` and `SPEC.md` (four clean-room partitions per round):

- **Round 1 (candidate `700ce73f`, 12 runs, `$17.11` USD):** [`PREREGISTRATION.md`](audits/v2.0.0/PREREGISTRATION.md), [`manifest.json`](audits/v2.0.0/manifest.json), [`prompts.json`](audits/v2.0.0/prompts.json), [`REPORT.md`](audits/v2.0.0/REPORT.md), [`runs.json`](audits/v2.0.0/runs.json), and all 12 unedited transcripts under [`audits/v2.0.0/raw/`](audits/v2.0.0/raw/). All verified Critical (2/2), High (15/15), Medium, and Low findings were fixed with regression tests before publication.
- **Round 2 (post-remediation / post-refactor / post-dogfood candidate `52b9cc78`, 15 attempts across 12 runs, `$19.99` USD):** [`PREREGISTRATION.md`](audits/v2.0.0-r2/PREREGISTRATION.md), [`manifest.json`](audits/v2.0.0-r2/manifest.json), [`prompts.json`](audits/v2.0.0-r2/prompts.json), [`REPORT.md`](audits/v2.0.0-r2/REPORT.md), [`runs.json`](audits/v2.0.0-r2/runs.json), and all 15 unedited attempt transcripts under [`audits/v2.0.0-r2/raw/`](audits/v2.0.0-r2/raw/). All verified Critical (1/1), High (5/5), Medium, and Low findings were fixed with regression tests before publication.

Limits: the two pre-registered audits examined candidates `700ce73f` and `52b9cc78`, while the final remediation commit (`004ef4f7`) was verified by `cargo-causal`, 121 integration/unit tests, 20 planted-fault controls, and 12 clean-`$HOME` smoke scenarios.

## Tested platforms and CI

- **Linux (`ubuntu-24.04`):** `tools/land.py` (including all `tools/controls.py` planted-fault checks and the clean-`$HOME` real-user smoke suite), `cargo package --locked --no-verify`, Lean 4 proof build and test-vector diff, and hash-pinned `cargo-causal` on PRs.
- **macOS (`macos-15`):** `tools/land.py --skip-controls` (native build, `nextest`, and clean-`$HOME` smoke suite).
- **Windows (`windows-latest`):** `tools/land.py --skip-controls`, locked `cargo install`, and release binary build + SHA-256 sidecar verification.
- **Org-wide supply-chain checks:** `cargo-deny`, `cargo-vet`, and strict `git-bolt` commitment verification on every pull request.

See [CONTRIBUTING.md](CONTRIBUTING.md#required-checks) to reproduce all gates locally.
