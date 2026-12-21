# Pre-Registration: v6.0.0 Security & Correctness Audit

Committed and published **before** running any audit model so the target commit, model choices, prompt template, and exact assembled context are immutable and byte-reproducible.

## Target & Pre-Registration Artifacts
- **Repository:** https://github.com/servil-software-factory/git-bolt
- **Release:** `v6.0.0`
- **Base ref:** [`v5.1.0+b3-419p3zgycyk9zka1c2k0vrafaxp3hwsryavse6wvcs2wgnctrv40`](https://github.com/servil-software-factory/git-bolt/releases/tag/v5.1.0%2Bb3-419p3zgycyk9zka1c2k0vrafaxp3hwsryavse6wvcs2wgnctrv40)
- **Candidate commit:** [`6287c845680ca3a85563d9118d48251deb2eac78`](https://github.com/servil-software-factory/git-bolt/tree/6287c845680ca3a85563d9118d48251deb2eac78)
- **Canonical `git-bolt` BLAKE3 ID:** `b3:fafpr9r8ete3vdqk0e202ky8x55rn8mdr944pzsqntdxxra7p031`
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
| `p01-spec-kats-lean` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 43062 | `41010896ad5c0194429c14657b568c4f05d9b160b714cf02940513925093d198` | `9143cc7efd5679d70cbeb0e2d8454d3142dec67547fad578b965765a5f0b5fd7` |
| `p02-base32-hex-canonical-links` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 107796 | `6aef06595687e948527ab1177483e8450422f2cf46e034c1327bde123424c828` | `1c87d201f60744051f159fd5ddba0703ebb80a2e949cb641299585cafbe99c88` |
| `p03-verify-legacy-hash-walk` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 98422 | `fb404b1ed47f3993cd5932f2f062f413f157043db1f2d395a54646f17c362eec` | `b9a7c57aa7a32a56d2c70d9cab4c364e00495e8b198f2fdad90795582a6e6f9c` |
| `p04-anchor-inspect-parallel` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 109682 | `09f1b779f6518a90ebfc922b2605a291ceedb2d9e652ee05b173dace79042a25` | `ee083c576a6b241b1caf28fe113e90c512d9e54354f5738f410382da2c28bed1` |
| `p05-index-and-spec` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 89131 | `b1074273d40d010fbc2c35d6c1e07f727970348718985b043d2615677d82ced0` | `3a5c3d228a1416ad239b192c175a83b82541edf08a8b68801ca9d42d8d5d3dc4` |
| `p06-pins` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 91959 | `3940b80ceac14217cbec4914072e4de0da52c76cd5055681b57f8556e65b233f` | `3cc7565e9c8e3d0d1530a646b4618fb035da2a6f78bef194e2630c7aa594c44b` |
| `p07-frontier-cache` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 107753 | `84f0f1e231e733217aea922d62cf82b10cb43b16cbc6669494f7da17e3823559` | `7e1d19e833a93264a0989b1c3cd06ea043faa766ce1521f52598193517f373c0` |
| `p08-notebook-core` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 145714 | `ef9ac3b5f565469d2a9880c5af0b5eb9de74a2892787f8354f0d44a9b547431f` | `cd7d338cd3447e907489341fbf64d671c62f5ec91c065e984e6db6c1b2d8a26b` |
| `p09-wal-continuity-fsutil` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 50788 | `27814786ff97d046b270ada52063c14df590af443388726b361d2fe86cfd78d0` | `91e08cea9c7ecbec061cbde25ae3c653e02f4be45b28515c773827fe1fb2f640` |
| `p10-hooks-doctor` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 104286 | `a97a2cdfd9f7af9a4c0d4666d8a2cc85e5bcc50cb8a65f7d9e823d581bf827d2` | `b33d25b04901a528c9af56adb1ccd895fb3d685930d971ddd98029b06e566775` |
| `p11-git-and-sign` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 83765 | `43eb0549df842c56a5739ab48ef8644414671d51f4600f6a7efcd3f12099553f` | `7d938c59bd611f4c4c673a88e060ef0636639f15a7f883edfe22f60308c7d7a4` |
| `p12-evidence-and-error` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 115830 | `e22697d2b9c3ff61bfc50c21a47ccd5d2c8b6c3db06c9679341157a9cf17cd51` | `5dc49c8732cceb6b24d81773daf2735806981bc8e07d0e6da532b22d62b23ac7` |
| `p13-cli-and-release` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 112623 | `5c8315e312e2f6527ce9397d5819d307fcd6071ad1081f567799ad39030aa69f` | `d463c7931350562f74d7a9809506e87f85f950be6c999f5b07e552b6e0661a2a` |

## Exact Context Files per Partition
- **`p01-spec-kats-lean`** (`git-files`):
  - [`SPEC.md`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/SPEC.md)
  - [`LEGACY.md`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/LEGACY.md)
  - [`vectors/b31-kats.json`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/vectors/b31-kats.json)
  - [`lean/GitBolt/Canonical.lean`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/lean/GitBolt/Canonical.lean)
- **`p02-base32-hex-canonical-links`** (`git-files`):
  - [`src/lib.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/lib.rs)
  - [`src/base32.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/base32.rs)
  - [`src/hex.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/hex.rs)
  - [`src/canonical.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/canonical.rs)
  - [`src/chain/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/chain/mod.rs)
  - [`src/chain/parse.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/chain/parse.rs)
  - [`src/chain/links.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/chain/links.rs)
  - [`src/chain/stamp.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/chain/stamp.rs)
- **`p03-verify-legacy-hash-walk`** (`git-files`):
  - [`src/chain/legacy_v3.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/chain/legacy_v3.rs)
  - [`src/chain/hash.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/chain/hash.rs)
  - [`src/chain/verify/walk.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/chain/verify/walk.rs)
  - [`src/chain/verify.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/chain/verify.rs)
- **`p04-anchor-inspect-parallel`** (`git-files`):
  - [`src/anchor.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/anchor.rs)
  - [`src/hooks/inspect.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/hooks/inspect.rs)
  - [`src/chain/parallel.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/chain/parallel.rs)
- **`p05-index-and-spec`** (`git-files`):
  - [`src/index.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/index.rs)
  - [`SPEC.md`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/SPEC.md)
- **`p06-pins`** (`git-files`):
  - [`src/pins/policy.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/pins/policy.rs)
  - [`src/pins/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/pins/mod.rs)
- **`p07-frontier-cache`** (`git-files`):
  - [`src/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/cache.rs)
  - [`src/cache/copies.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/cache/copies.rs)
  - [`src/cache/catalog.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/cache/catalog.rs)
  - [`src/cache/frontier.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/cache/frontier.rs)
  - [`src/chain/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/chain/cache.rs)
- **`p08-notebook-core`** (`git-files`):
  - [`src/notebook.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/notebook.rs)
- **`p09-wal-continuity-fsutil`** (`git-files`):
  - [`src/fsutil.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/fsutil.rs)
  - [`src/notebook/wal.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/notebook/wal.rs)
  - [`src/notebook/continuity.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/notebook/continuity.rs)
- **`p10-hooks-doctor`** (`git-files`):
  - [`src/hooks/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/hooks/mod.rs)
  - [`src/hooks/events.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/hooks/events.rs)
  - [`src/hooks/doctor.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/hooks/doctor.rs)
- **`p11-git-and-sign`** (`git-files`):
  - [`src/git/temp.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/git/temp.rs)
  - [`src/git.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/git.rs)
  - [`src/sign.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/sign.rs)
- **`p12-evidence-and-error`** (`git-files`):
  - [`src/error.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/error.rs)
  - [`src/evidence.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/evidence.rs)
- **`p13-cli-and-release`** (`git-files`):
  - [`src/main.rs`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/src/main.rs)
  - [`install.sh`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/install.sh)
  - [`.github/workflows/release-artifacts.yml`](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/.github/workflows/release-artifacts.yml)

## Prompt Template(s) Verbatim
### [`prompt-template.txt`](prompt-template.txt)
```text
You are conducting a defensive pre-release security, correctness, and specification-conformance audit of `git-bolt` (`{{RELEASE}}`), an open-source Rust CLI and library (`#![forbid(unsafe_code)]`, sole direct runtime dependency `blake3-servil-core`) that adds 256-bit BLAKE3 collision resistance to ordinary SHA-1 and native SHA-256 Git repositories.

`v6.0.0` is the **`b31` Migration Bridge** release (ahead of `7.0.0` Clean Slate): it writes canonical `git-bolt-b31` exclusively while reading frozen Dec 20 `5.0`/`5.1` `blake3-v3` (`v0`) and legacy `H1` (`blake3:`) artifacts strictly read-only without mutating the meaning of any previously published ID. Key architectural changes from `v5.1.0`:
- **Self-versioning 52-char Crockford Base32 (`src/base32.rs`, `src/hex.rs`):** User-facing strings stay **`+b3-<52>`** and **`b3:<52>`** everywhere. The 4 trailing bits of char #52 (`52 * 5 = 260` bits for a 256-bit digest) carry a 4-bit format version nibble: `v = 0` (`'0'`/`'g'`) = frozen `5.0`/`5.1` `blake3-v3` (read-only), `v = 1` (`'1'`/`'h'`) = canonical `6.0.0+` `b31`, `v = 2..=15` = reserved (fail closed, exit `1`). Descriptive branch names (`refs/heads/b3-20260401`, `refs/heads/b3-migration2`) are allowed while `validate_tag_prefix` stays strict.
- **`b31` canonical commits (`src/canonical.rs`, `src/chain/*`, `lean/GitBolt/Canonical.lean`):** Context `"git-bolt 2026-12-21 commit b31"`. Omits `mergetag ` blocks completely alongside all `bolt-links` headers (any token) and all `gpgsig`/`gpgsig-*` headers, matching stock Git `extensions.compatObjectFormat = sha256|sha1` on gitlink-free trees and trees with verified `b31` `g=` assertions. Uses `bolt-links b31 <sha1|sha256> t=... [p=...] [g=...]` with 52-char `v1` Crockford digests, gitlink tag `0x04`, and no legacy `bolt-gitlink` fallback in `b31`.
- **Isolated frozen `5.1.0` `v3` verifier (`src/chain/legacy_v3.rs`):** Self-contained, memory-only read-only verifier for `v0` (`'0'`/`'g'`) tags, trailers, and lockfiles with cycle guard, bounded RAM, native object-format filtering, and order-independent claim reconciliation.
- **Hardened binary & text formats (`src/anchor.rs`, `src/index.rs`, `src/pins/*`, `src/notebook.rs`, `src/notebook/wal.rs`, `src/cache/*`, `src/main.rs`):**
  - Trailing-paragraph anchor tag trailer parsing (before signature armor) + `GIT_BOLT_SKIP_HOOK=1` on internal `git tag`.
  - Commit lookup index `GBIX` v3 (`refs/bolt/index`, pairwise-distinct `profile_id = 4`, aligned `52`/`64` B rows, `64 MiB` blob cap, non-FF / tag-overwrite guards on `fetch --into`, phantom extension point removed).
  - 4-column `# git-bolt-pins-v4` lockfile (`<repo>\t<commit-oid>\t<tree|commit>\tb3:<52>`), verifying old `v2`/`v3` pins before upgrading.
  - Local Notebook under `notebook/b31/` (`GBNB` v3 with `profile = b"b31\0"` and trailing 32 B keyed BLAKE3 checksum so disk bit flips exit `3` instead of false exit `2`; `GBWF` v2 WAL; `doctor --repair` refuses to re-MAC checksum-corrupted `GBNB` v3 shards or wipe retired `GBWF` v1 WALs; `notebook_files()` preserves twinned `.tsv` + `.nb`).
  - Non-normative local Frontier cache bumped to `GBFR` v7 (`"git-bolt verified frontier v7 b31"`).
  - `git bolt migrate [<repo>...]`, `git bolt id --profile b31|v3|h1`, `doctor` pre-`b31` notice, single self-contained `SPEC.md`, `LEGACY.md`, and independent pure-Python golden KATs (`vectors/b31-kats.json`).

Target under review:
- Repository: {{REPOSITORY}}
- Release candidate: {{RELEASE}}
- Previous release tag: {{BASE_REF}}
- Candidate commit: {{CANDIDATE_COMMIT}}
- Canonical `git-bolt` BLAKE3 ID (`b31`, v1): {{CANDIDATE_BOLT_ID}}
- Frozen `5.1.0` `git-bolt` BLAKE3 ID (`v3`, v0): b3:xyzc6dnfadxhkyw3e897epavtq3t3ypzjktrbz2w90x081zh5sq0
- Partition: {{PARTITION_NAME}}

### Defensive Design Assumptions & Properties to Review
`git-bolt` must fail closed with typed exit codes (`0` verified, `1` policy/invalid/unsupported-version/shallow, `2` stated-digest or Notebook disagreement, `3` damaged own file, `4` verified Git hash collision proof), never silently downgrade or conflate `b31` (`v1`) with frozen `v3` (`v0`) or legacy `H1` (`blake3:`), never silently corrupt or re-seal damaged local files, and never leak unintended writes under `--read-only`.

Audit EVERY file in this partition carefully with fresh eyes — looking for concrete defects across:

1. **Specification cold implementability & Lean/KAT parity (`SPEC.md`, `LEGACY.md`, `vectors/b31-kats.json`, `lean/GitBolt/Canonical.lean`):** Any ambiguity, contradiction between `SPEC.md`, the KATs, the Lean model, and the Rust implementation, missing validation rule, or underspecified edge case that could cause two independent implementations to compute different digests or accept invalid inputs.
2. **Versioned Crockford Base32, `b31` canonicalization, & profile isolation (`src/base32.rs`, `src/hex.rs`, `src/canonical.rs`, `src/chain/*`, `src/anchor.rs`, `src/hooks/inspect.rs`):** Any non-canonical Base32 acceptance or version-nibble confusion (`v0` vs `v1` vs `v2..15`), any bug in `mergetag`/`bolt-links`/`gpgsig-*` omission, gitlink `0x04` handling, `legacy_v3.rs` cycle/RAM/reconciliation/shallow/`--strict` behavior, trailing-paragraph trailer parsing, or parallel cold-walk divergence.
3. **Commit lookup index (`GBIX` v3) & workflow pins (`# git-bolt-pins-v4`) (`src/index.rs`, `src/pins/*`):** Any binary codec, bounds, `GBIX` v2 migration, multi-OID candidate verification, exit-code masking, `fetch --into` ref-safety, YAML `uses:` parser bypass, URL normalization, or `lock`/`verify` v2/v3→v4 migration bug.
4. **Local Notebook (`GBNB` v3 / `GBWF` v2), Frontier cache (`GBFR` v7), & crash safety (`src/notebook.rs`, `src/notebook/wal.rs`, `src/notebook/continuity.rs`, `src/fsutil.rs`, `src/cache*`, `src/chain/cache.rs`):** Any checksum bypass, `doctor --repair` laundering of corrupt shards or wiping of retired `5.x` files, twinned `.tsv`+`.nb` loss/double-count, WAL crash/promotion/torn-tail bug, symlink/TOCTOU flaw, or stale Frontier cache cut bypass.
5. **Hooks, `migrate`, `doctor`, evidence, signing, Git boundary, & release scripts (`src/hooks/*`, `src/git*`, `src/sign.rs`, `src/error.rs`, `src/evidence.rs`, `src/main.rs`, `install.sh`, `.github/workflows/release-artifacts.yml`):** Any exit-code misclassification, forged exit-4 proof, write under `--read-only`, `bolt.ignorePaths` bypass, `migrate` data loss/aliasing/misreporting, signing/re-signing flaw, subprocess/flag/env injection, or cross-platform bug across Linux, macOS, and Windows.

### Output Format
- Focus strictly on **concrete, high-signal correctness, security, specification, and crash-safety defects** (skip purely cosmetic style nits).
- For each finding, provide:
  - **ID & Severity** (`Critical` / `High` / `Medium` / `Low`)
  - **Location** (exact file path, function/symbol, and quoting the offending code)
  - **Concrete Failure Mode** (step-by-step trigger or edge case)
  - **Minimal Defensive Fix** (exact recommended change)
- State an overall partition verdict (`PASS`, `FIX_FIRST`, or `BLOCK`). If you find zero concrete defects in this partition, state `PASS — no concrete defects found.` clearly.

=== SOURCE FILES FOR PARTITION {{PARTITION_NAME}} ===
{{CONTEXT}}
```

## Reproduce Exact Prompts
Using [`servil-software-factory/.github/tools/audit_run.py`](https://github.com/servil-software-factory/.github/blob/main/tools/audit_run.py):
```sh
python3 audit_run.py build --manifest audits/v6.0.0/manifest.json --repo . --out-dir audits/v6.0.0
```

## Disposition Rules (Stated Upfront)
- Every finding is verified at primary source and classified `FIXED`, `REFUTED-AT-SOURCE`, or `ACCEPTED-LIMIT`.
- Explicit completion budgets (`max_tokens` + provider-verified reasoning controls) are enforced automatically (`256,000` + `reasoning.effort` for high-ceiling effort models like `google/*`; `128,000` + `reasoning.max_tokens <= 64,000` for `anthropic/*`; `128,000` + `reasoning.effort` for `openai/*`). If a run still finishes with `finish_reason=length` (or non-filter 0-byte text), a pre-registered 2-step recovery ladder steps reasoning down (`high -> medium -> low` or `64k -> 32k -> 16k`, raising `max_tokens` where provider headroom exists) while archiving and accounting for **all** attempts verbatim in `runs.json` and `REPORT.md`. `content_filter` outcomes are archived verbatim without wasteful identical retries.
- Complete unedited raw reports, wall-clock duration, token counts, and USD cost are published in `REPORT.md` after remediation of any serious issue affecting current users.
