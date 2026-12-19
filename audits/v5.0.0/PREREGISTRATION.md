# Pre-Registration: v5.0.0 Security & Correctness Audit

Committed and published **before** running any audit model so the target commit, model choices, prompt template, and exact assembled context are immutable and byte-reproducible.

## Target & Pre-Registration Artifacts
- **Repository:** https://github.com/servil-software-factory/git-bolt
- **Release:** `v5.0.0`
- **Base ref:** [`v4.0.0+blake3-fbe780fa1040bc7bee333c4faf8864e51cc048f017c16a5495d1aaefb47bec67`](https://github.com/servil-software-factory/git-bolt/releases/tag/v4.0.0%2Bblake3-fbe780fa1040bc7bee333c4faf8864e51cc048f017c16a5495d1aaefb47bec67)
- **Candidate commit:** [`750d3c44fa62cf21fa926a0093a4907fac3f3917`](https://github.com/servil-software-factory/git-bolt/tree/750d3c44fa62cf21fa926a0093a4907fac3f3917)
- **Canonical `git-bolt` BLAKE3 ID:** `32c339799cbbedb0d4266b49d013357a11064ac0897eb3a04a445c70bb48c3e5`
- **Machine-readable manifest:** [`manifest.json`](manifest.json)
- **Locked prompt digests:** [`prompts.json`](prompts.json)

## Pre-Registered Models & Parameters
| Model ID | Max Tokens | Reasoning Budget / Effort | Reserved Output | Temperature |
|---|---:|---|---:|---|
| `anthropic/claude-fable-5.2` | `128,000` | `max_tokens=64,000` | `32,000` | `0.2` |
| `google/gemini-4-neon` | `256,000` | `effort=high` | `32,000` | `0.2` |
| `openai/gpt-6.3-astra` | `128,000` | `effort=high` | `32,000` | `0.2` |

## Deterministic Prompt Partitions
| Partition | Mode | Template | Bytes | SHA-256 | BLAKE3 |
|---|---|---|---:|---|---|
| `p01-base32-hex-anchor` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 76198 | `6e0a9d8129c8648864fc6929ef5363ddb2a0990ae76529bce9bfd9e60e62b808` | `c3ca0bb33b22931a4ca85c446cf89fe60b1dcc6af091056947391450f656930b` |
| `p02-notebook-fsutil` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 104513 | `55fdc0a3ce4c0dda0672ce85ebeb94a1bb9ec954e4966823b8cf3f7aca24b209` | `b152fc793352c1d8530e393293286ed1be24c4fffc141b65cd9c260d36a9bf98` |
| `p03-index-and-spec` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 115233 | `e70277b2be14847c67379cf86b01d534e0b97681657f2f882832a0924dad8e85` | `ceb6dd4549b4a7324a775e7294016e8854b822d9a253354e1f039f4fc46113f4` |
| `p04-frontier-cache` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 106581 | `b9cbe9e4bf9323eddb59947fdd9673c78259ffa7e6b7209ff42b210f0fa24ba0` | `172d4475cdf2b3ad8724fe3a5318c3bb14c63c4cb247fb139c722670381d9820` |
| `p05-parallel-walk-verify` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 113320 | `7e027efa22396f1b61c4accde69b217fafdf4aec883a30c08a0fd260451e2745` | `66ffec9c44bc977799df8ce7791a7e65c99c05b47fa347ec79354e537ac4804f` |
| `p06-canonical-links-specv3` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 96152 | `e31b27208656218b53b7e61dbd049e25672ef41e0ef163ade86c5db5e6d1f9ae` | `f18700780dc474bf9bf3af7a91c6b98c98c2a6f90caa84b4cf72a9fe02d563a9` |
| `p07-hooks-doctor` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 94206 | `5fdc5f3c5f7cde0dbbd40339fe4f84cec5e73ca44d1695f48df45d3e18785526` | `579a304f79663dd3c0b56648f215a32ad3733ca4d9be7de72fb053869d735dbe` |
| `p08-pins` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 84436 | `9518ae55b47c639da1c7fc9fcf31dfc73780f3a2d874388000ebf8ee847aea0a` | `367722d348db848e6f37d5acc013f37779fdcfc20cecbd2fb03c5facfb35eb87` |
| `p09-git-sign` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 81869 | `0dd027843ef49c4dea4632b9ac87b874544c0a990d1ff6edf9a837582f913a85` | `5ddd3195f324aa0047fea02d9141b7017f528212b81ea13e2cb9006fb205e084` |
| `p10-evidence-error` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 114282 | `ecf72490323c2bad53419fd9dab05e2cd0da1df8e56360266b78eae61321b95c` | `a5bb1de6e6cb2762b6946538dd7773b98ee272d12d28e8787d688571bee709f1` |
| `p11-cli-release` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 108245 | `129efb448af76d42de75d92643d44b708a0a6cd44ef55d52ac60b2bb0b61a747` | `9740e482d8744e15e36b8629d5fe28a79f3c962f7e3e3cb3bd06a3d70e6c13fe` |

## Exact Context Files per Partition
- **`p01-base32-hex-anchor`** (`git-files`):
  - [`src/lib.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/lib.rs)
  - [`src/base32.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/base32.rs)
  - [`src/hex.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/hex.rs)
  - [`src/anchor.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/anchor.rs)
- **`p02-notebook-fsutil`** (`git-files`):
  - [`src/fsutil.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/fsutil.rs)
  - [`src/notebook/continuity.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/notebook/continuity.rs)
  - [`src/notebook.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/notebook.rs)
- **`p03-index-and-spec`** (`git-files`):
  - [`src/index.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/index.rs)
  - [`SPEC.md`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/SPEC.md)
- **`p04-frontier-cache`** (`git-files`):
  - [`src/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/cache.rs)
  - [`src/cache/copies.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/cache/copies.rs)
  - [`src/cache/catalog.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/cache/catalog.rs)
  - [`src/cache/frontier.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/cache/frontier.rs)
  - [`src/chain/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/chain/cache.rs)
- **`p05-parallel-walk-verify`** (`git-files`):
  - [`src/chain/parallel.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/chain/parallel.rs)
  - [`src/chain/hash.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/chain/hash.rs)
  - [`src/chain/verify/walk.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/chain/verify/walk.rs)
  - [`src/chain/verify.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/chain/verify.rs)
- **`p06-canonical-links-specv3`** (`git-files`):
  - [`src/canonical.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/canonical.rs)
  - [`src/chain/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/chain/mod.rs)
  - [`src/chain/parse.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/chain/parse.rs)
  - [`src/chain/links.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/chain/links.rs)
  - [`src/chain/stamp.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/chain/stamp.rs)
  - [`SPEC-v3.md`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/SPEC-v3.md)
- **`p07-hooks-doctor`** (`git-files`):
  - [`src/hooks/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/hooks/mod.rs)
  - [`src/hooks/inspect.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/hooks/inspect.rs)
  - [`src/hooks/events.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/hooks/events.rs)
  - [`src/hooks/doctor.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/hooks/doctor.rs)
- **`p08-pins`** (`git-files`):
  - [`src/pins/policy.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/pins/policy.rs)
  - [`src/pins/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/pins/mod.rs)
- **`p09-git-sign`** (`git-files`):
  - [`src/git/temp.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/git/temp.rs)
  - [`src/git.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/git.rs)
  - [`src/sign.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/sign.rs)
- **`p10-evidence-error`** (`git-files`):
  - [`src/error.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/error.rs)
  - [`src/evidence.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/evidence.rs)
- **`p11-cli-release`** (`git-files`):
  - [`src/main.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/main.rs)
  - [`src/error.rs`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/src/error.rs)
  - [`install.sh`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/install.sh)
  - [`.github/workflows/release-artifacts.yml`](https://github.com/servil-software-factory/git-bolt/blob/750d3c44fa62cf21fa926a0093a4907fac3f3917/.github/workflows/release-artifacts.yml)

## Prompt Template(s) Verbatim
### [`prompt-template.txt`](prompt-template.txt)
```text
You are conducting a defensive pre-release security, correctness, and specification-conformance audit of `git-bolt` (`{{RELEASE}}`), an open-source Rust CLI and library (`#![forbid(unsafe_code)]`, sole direct runtime dependency `blake3-servil-core`) that adds 256-bit BLAKE3 collision resistance to ordinary SHA-1 and native SHA-256 Git repositories.

`v5.0.0` is a major release unifying all five user-facing producers onto **one canonical 256-bit BLAKE3 ID** (stamp-invariant `git-bolt-blake3-v3` H3, encoded in strict 52-character lowercase Crockford Base32 `0-9a-hjkmnp-tv-z`), while preserving read-only verification of all historical `v1`–`v4` artifacts:
- **Strict lowercase Crockford Base32 & H3-only cutover (`src/base32.rs`, `src/hex.rs`, `src/anchor.rs`, `src/pins/`, `src/index.rs`, `src/main.rs`):** 52-char lowercase Crockford Base32 with strict zero 4 trailing bits on char #52 (zero uppercase, zero `i/l/o/u`, zero aliases/hyphens); `+b3-<52-crockford>` digest-bound tags, `Bolt-Tree: b3:` / `Bolt-Commit: b3:` trailers, `# git-bolt-pins-v3` lockfiles, and commit lookup index v2 (`refs/bolt/index`, `51 B`/row SHA-1, `63 B`/row SHA-256). Read-only legacy verification remains active for `+blake3-<64-hex>`, `blake3:<64-hex>` trailers, `# git-bolt-pins-v2`, v1/v2 commits, and legacy `.tsv` local Notebooks.
- **Pure-binary 256-way sharded local Notebook (`src/notebook.rs`, `src/notebook/continuity.rs`):** `<00..ff>.nb` sorted binary shards (`53 B`/row SHA-1, `65 B`/row SHA-256), non-destructive read-only legacy `.tsv` import (verifying stamped v3/v4 legacy H1 commit rows before upgrading to H3 while failing closed with exit `2` on tampering), zero-map binary range scan for index fallback, 24-byte header counting for `status`, and binary conflict salvage (`doctor --repair --set-aside-conflicts`).
- **Unified local Frontier cache & deletion of legacy blob cache + arbitrary repo-scale `MAX_*` ceilings (`src/cache.rs`, `src/cache/*`, `src/chain/cache.rs`, `src/git.rs`, `src/hooks/*`, `src/evidence.rs`, `src/index.rs`):** Deleted `BlobCache`; unified full + shallow caching into the local Frontier cache (`allow_commit_cuts: false` forbids commit cuts in shallow clones; `u64` page offsets); removed hardcoded repo-scale ceilings on `.idx` files, catalogs, index shards, metadata reads, hook stdin, and evidence saves while keeping genuine framing/recursion bounds.
- **Multi-worker pipelined cold-walk engine (`src/chain/parallel.rs`, `src/chain/verify.rs`, `src/chain/verify/walk.rs`):** Persistent pipelined `git cat-file --batch` workers with `core.deltaBaseCacheLimit=256m`, locality-preserving BFS, and `O(1)` `DigestCache::absorb_prefetched` (zero new dependencies, zero `unsafe`).
- **Tag verification & CLI hardening (`src/main.rs`, `src/anchor.rs`, `src/hooks/`):** `git bolt tag --verify` / `--verify-all` verify signatures by default (requiring `--allow-unsigned` to skip, matching `verify tag`), unified `TreeDigestPin` across `id --tree` / `Bolt-Tree` / `.bolt/pins.lock`, `GIT_BOLT_SKIP_HOOK` suppression in `src/index.rs`, `+b3-` symref fast-path in `reference-transaction`, and `AncestryCoverageOid::Unverified` on failed walks.

Target under review:
- Repository: {{REPOSITORY}}
- Release candidate: {{RELEASE}}
- Previous release tag: {{BASE_REF}}
- Candidate commit: {{CANDIDATE_COMMIT}}
- Canonical `git-bolt` BLAKE3 ID (H1): {{CANDIDATE_BOLT_ID}}
- Partition: {{PARTITION_NAME}}

### Defensive Design Assumptions & Properties to Review
`git-bolt` is designed so that colliding SHA-1 Git objects (including collisions that evade SHA1DC), malformed or non-canonical Crockford Base32 inputs, malformed or unexpected commit/tree/tag/pack/loose/shallow/submodule objects, copied/reordered/duplicated `bolt-links` or legacy `bolt-*` headers, untrusted remote Git repositories/tags/lookup indexes, damaged or conflicting pure-binary or legacy `.tsv` local Notebook/evidence files, multi-worker parallel cold-walk races or subtle divergences from the sequential verifier, and concurrent local Git operations or filesystem timestamp ticks cannot cause silent verification bypasses, false exit-4 collision claims, evidence loss, wrong exit codes, unintended writes under `--read-only`, or state corruption.

Audit EVERY file in this partition carefully with fresh eyes — looking for concrete defects across:

1. **Crockford Base32 strictness, H3/H1 profile isolation, and legacy read-only compatibility (`src/base32.rs`, `src/hex.rs`, `src/anchor.rs`, `src/pins/`, `src/chain/`):** Any non-canonical Base32 acceptance (uppercase, aliases, non-zero trailing bits, wrong prefix range arithmetic), any confusion between canonical H3 (`b3:`) and read-only legacy H1 (`blake3:`) commit or tree digests (especially on stamped v3/v4 repos or submodules), any bypass in `Bolt-Tree`/`Bolt-Commit`/`+b3-`/`+blake3-` verification or signature-by-default enforcement, or any silent breakage of legacy read-only verification.
2. **Pure-binary local Notebook & legacy `.tsv` upgrade safety (`src/notebook.rs`, `src/notebook/continuity.rs`, `src/fsutil.rs`, `src/hooks/doctor.rs`):** Any integer overflow, out-of-bounds slice, sort/dedup violation, truncation/corruption acceptance, symlink bypass, cross-kind OID collision bypass, false exit-2 or missed exit-2 during legacy `.tsv` H1→H3 upgrade on stamped commits, zero-map binary range scan edge cases, or record/evidence loss during `doctor --repair [--set-aside-conflicts]`.
3. **Multi-worker parallel cold-walk equivalence & local Frontier cache soundness (`src/chain/parallel.rs`, `src/chain/verify*`, `src/cache*`, `src/chain/cache.rs`):** Any case where the parallel cold walker computes a different digest, skips a validation (duplicate tree entries, malformed modes, gitlink handling, `seen_twice`, evidence capture, shallow boundaries, non-UTF-8 paths, large blobs, worker crash/EOF/deadlock), leaks unverified facts into the local Frontier cache, allows commit cuts in shallow clones, mishandles `u64` offsets or unbounded `.idx`/catalog sizes, or skips detached v3 `bolt-links` claim replay across cuts.
4. **Commit lookup index v2 (`refs/bolt/index`) & remote fetch isolation (`src/index.rs`, `SPEC.md §6.4`):** Any binary codec bug (`51 B`/`63 B` stride, header/order/duplicate/overflow checks), prefix-range ambiguity bug, untrusted-hint bypass, exit-code masking (hiding exit `2`/`3`/`4`), shallow/symlink/symref isolation gap, incremental vs. `--rebuild` divergence, or remote fetch hook/`ext::`/`FETCH_HEAD`/stderr safety flaw.
5. **Evidence capture, exit codes, unbounded reads, subprocess & OS boundaries (`src/evidence.rs`, `src/error.rs`, `src/git.rs`, `src/hooks/*`, `src/pins/*`, `src/sign.rs`, `src/main.rs`, `install.sh`, `.github/workflows/release-artifacts.yml`):** Any exit-code misclassification (`0`/`1`/`2`/`3`/`4`), forged exit-4 proof, write under `--read-only`, unbounded-read panic/integer overflow/deadlock, YAML `uses:` parser bypass, SSRF/config/flag injection, `GIT_*` env steering, signing/re-signing bug, or CLI parsing edge case across Linux, macOS, and Windows.

### Output Format
- Focus strictly on **concrete, high-signal correctness, security, and defensive-integrity defects** (skip purely cosmetic style nits).
- For each finding, provide:
  - **ID & Severity** (`Critical` / `High` / `Medium` / `Low`)
  - **Location** (exact file path, function/symbol, and quoting the offending code)
  - **Concrete Failure Mode** (step-by-step trigger or edge case)
  - **Minimal Defensive Fix** (exact recommended change)
- If you find zero concrete defects in this partition, state `PASS — no concrete defects found.` clearly.

=== SOURCE FILES FOR PARTITION {{PARTITION_NAME}} ===
{{CONTEXT}}
```

## Reproduce Exact Prompts
Using [`servil-software-factory/.github/tools/audit_run.py`](https://github.com/servil-software-factory/.github/blob/main/tools/audit_run.py):
```sh
python3 audit_run.py build --manifest audits/v5.0.0/manifest.json --repo . --out-dir audits/v5.0.0
```

## Disposition Rules (Stated Upfront)
- Every finding is verified at primary source and classified `FIXED`, `REFUTED-AT-SOURCE`, or `ACCEPTED-LIMIT`.
- Explicit completion budgets (`max_tokens` + provider-verified reasoning controls) are enforced automatically (`256,000` + `reasoning.effort` for high-ceiling effort models like `google/*`; `128,000` + `reasoning.max_tokens <= 64,000` for `anthropic/*`; `128,000` + `reasoning.effort` for `openai/*`). If a run still finishes with `finish_reason=length` (or non-filter 0-byte text), a pre-registered 2-step recovery ladder steps reasoning down (`high -> medium -> low` or `64k -> 32k -> 16k`, raising `max_tokens` where provider headroom exists) while archiving and accounting for **all** attempts verbatim in `runs.json` and `REPORT.md`. `content_filter` outcomes are archived verbatim without wasteful identical retries.
- Complete unedited raw reports, wall-clock duration, token counts, and USD cost are published in `REPORT.md` after remediation of any serious issue affecting current users.
