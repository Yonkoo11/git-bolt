# Pre-Registration: v6.1.0 Security & Correctness Audit

Committed and published **before** running any audit model so the target commit, model choices, prompt template, and exact assembled context are immutable and byte-reproducible.

## Target & Pre-Registration Artifacts
- **Repository:** https://github.com/servil-software-factory/git-bolt
- **Release:** `v6.1.0`
- **Base ref:** [`v6.0.0+b3-v212sbpc1bk2ynpdshkv96x1k830szc321a6frayr3d5rfhx7731`](https://github.com/servil-software-factory/git-bolt/releases/tag/v6.0.0%2Bb3-v212sbpc1bk2ynpdshkv96x1k830szc321a6frayr3d5rfhx7731)
- **Candidate commit:** [`c8a37fdf82f190ba1f48dd605300a4dd1d9469f0`](https://github.com/servil-software-factory/git-bolt/tree/c8a37fdf82f190ba1f48dd605300a4dd1d9469f0)
- **Canonical `git-bolt` BLAKE3 ID:** `b3:sb0npfbse5vs6j109rmerymtdd1hcwe2ywb2aqr33tarrnnavjeh`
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
| `p01-delta-v600-to-v610` | `git-diff` | [`prompt-template.txt`](prompt-template.txt) | 52885 | `0156dc7445e75c96b63cf7d8b52dd3f6469b8a8c280817397eeaa7fef737b48b` | `4833d1def9adc63368b13128a84048d489e2cfb65e0150e21302031e07db35c7` |
| `p02-checkout-and-cli` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 100723 | `7a1e3d8ee1fac11e155d8232713ae41a7d84a27d725fe697e32f78c2194fc058` | `efc283b60d029eaf02e4c6906605d9358205a5ca9047790220eca3a0f25d9e47` |

## Exact Context Files per Partition
- **`p01-delta-v600-to-v610`** (`git-diff`):
  - [`src/`](https://github.com/servil-software-factory/git-bolt/tree/c8a37fdf82f190ba1f48dd605300a4dd1d9469f0/src)
  - [`tests/checkout.rs`](https://github.com/servil-software-factory/git-bolt/blob/c8a37fdf82f190ba1f48dd605300a4dd1d9469f0/tests/checkout.rs)
  - [`tools/controls.py`](https://github.com/servil-software-factory/git-bolt/blob/c8a37fdf82f190ba1f48dd605300a4dd1d9469f0/tools/controls.py)
  - [`README.md`](https://github.com/servil-software-factory/git-bolt/blob/c8a37fdf82f190ba1f48dd605300a4dd1d9469f0/README.md)
  - [`CHANGELOG.md`](https://github.com/servil-software-factory/git-bolt/blob/c8a37fdf82f190ba1f48dd605300a4dd1d9469f0/CHANGELOG.md)
- **`p02-checkout-and-cli`** (`git-files`):
  - [`src/checkout.rs`](https://github.com/servil-software-factory/git-bolt/blob/c8a37fdf82f190ba1f48dd605300a4dd1d9469f0/src/checkout.rs)
  - [`src/commands.rs`](https://github.com/servil-software-factory/git-bolt/blob/c8a37fdf82f190ba1f48dd605300a4dd1d9469f0/src/commands.rs)
  - [`src/cli.rs`](https://github.com/servil-software-factory/git-bolt/blob/c8a37fdf82f190ba1f48dd605300a4dd1d9469f0/src/cli.rs)
  - [`src/help.rs`](https://github.com/servil-software-factory/git-bolt/blob/c8a37fdf82f190ba1f48dd605300a4dd1d9469f0/src/help.rs)
  - [`src/error.rs`](https://github.com/servil-software-factory/git-bolt/blob/c8a37fdf82f190ba1f48dd605300a4dd1d9469f0/src/error.rs)
  - [`src/chain/verify.rs`](https://github.com/servil-software-factory/git-bolt/blob/c8a37fdf82f190ba1f48dd605300a4dd1d9469f0/src/chain/verify.rs)

## Prompt Template(s) Verbatim
### [`prompt-template.txt`](prompt-template.txt)
```text
You are conducting a defensive pre-release security, correctness, and portability audit of `git-bolt` (`{{RELEASE}}`), an open-source Rust CLI and library (`#![forbid(unsafe_code)]`, sole direct runtime dependency `blake3-servil-core`) that adds 256-bit BLAKE3 integrity to ordinary SHA-1 and native SHA-256 Git repositories.

`v6.1.0` adds `git bolt verify checkout [<commit>] [--expect <digest>] [--strict | --tree-only] [--no-shallow] [--skip-submodules]` (`src/checkout.rs`, `src/commands.rs`, `src/help.rs`, `src/git.rs`, `src/chain/verify.rs`, GitHub issue #222):
- Verifies `<commit>` (default `HEAD`) first — including tag digests, `--expect`, `--strict`, `--tree-only`, `--no-shallow`, and duplicate-ID checks across packs/MIDX/loose/alternates — keeping exit code 2 (digest disagreement / unequal duplicate IDs) and exit code 4 (proved hash collision) strictly separate from exit code 1 (checkout mismatch / policy).
- Compares every entry in the checkout directory directly against `<commit>^{tree}` without asking Git to filter bytes and without following symbolic links, catching `.gitattributes` transformations (`eol=crlf`, `ident`, `filter=`, `working-tree-encoding`, `core.autocrlf`), missing files/directories, unexpected extra or gitignored files, nested `.git` directories, Unix executable-bit mismatches, symlink target mismatches (including `core.symlinks=false` and dangling symlinks), special files / FIFOs (without opening them), and non-empty unverified submodule directories (unless `--skip-submodules` is passed).

Target under review:
- Repository: {{REPOSITORY}}
- Release candidate: {{RELEASE}}
- Previous release tag: {{BASE_REF}}
- Candidate commit: {{CANDIDATE_COMMIT}}
- Canonical `git-bolt` BLAKE3 ID: {{CANDIDATE_BOLT_ID}}
- Partition: {{PARTITION_NAME}}

### Defensive Properties to Audit
Audit EVERY file / diff hunk in this partition carefully with fresh eyes for concrete correctness, security, and cross-platform (Linux, macOS APFS, Windows NTFS, Git 2.36–2.98) defects:
1. **Commit verification & exit-code boundary:** Could `verify checkout` ever skip duplicate-ID checks (`src/copies.rs`), skip tag/stamp/`--expect`/`--strict`/`--no-shallow` checks, misclassify exit 2 / exit 4 as exit 1 (or vice versa), or verify a different commit/tree than the one checked on disk?
2. **Checkout comparison & filesystem security:** Could an attacker or Git config (`.gitattributes`, `core.worktree`, `core.bare`, `core.symlinks`, `core.ignorecase`, `core.precomposeunicode`, linked worktrees, case collisions on macOS/Windows, non-UTF-8 filenames, symlinks replacing files/dirs/root, dangling symlinks, FIFOs/devices, submodules, nested `.git`, `.GIT`, `MAX_TREE_DEPTH` / deep directory bombs, huge files, TOCTOU races, `EINTR`) cause a false OK, a false failure on a clean repo, a hang, a panic, or out-of-tree file access?
3. **CLI parsing, output sanitization, & error handling:** Any TTY injection in printed paths/revs, stdout panic, option-parsing edge cases, or mismatch between help text, docs, and program behavior?

### Output Format
- Focus strictly on **concrete, high-signal correctness, security, and portability defects** (skip purely cosmetic style nits).
- For each finding, provide:
  - **ID & Severity** (`Critical` / `High` / `Medium` / `Low`)
  - **Location** (exact file path, function/symbol, and offending code)
  - **Concrete Failure Mode** (step-by-step trigger or edge case)
  - **Minimal Defensive Fix** (exact recommended change)
- If you find zero concrete defects in this partition, state `PASS — no concrete defects found.` clearly.

=== SOURCE / DIFF FOR PARTITION {{PARTITION_NAME}} ===
{{CONTEXT}}
```

## Reproduce Exact Prompts
Using [`servil-software-factory/.github/tools/audit_run.py`](https://github.com/servil-software-factory/.github/blob/main/tools/audit_run.py):
```sh
python3 audit_run.py build --manifest audits/v6.1.0/manifest.json --repo . --out-dir audits/v6.1.0
```

## Disposition Rules (Stated Upfront)
- Every finding is verified at primary source and classified `FIXED`, `REFUTED-AT-SOURCE`, or `ACCEPTED-LIMIT`.
- Explicit completion budgets (`max_tokens` + provider-verified reasoning controls) are enforced automatically (`256,000` + `reasoning.effort` for high-ceiling effort models like `google/*`; `128,000` + `reasoning.max_tokens <= 64,000` for `anthropic/*`; `128,000` + `reasoning.effort` for `openai/*`). If a run still finishes with `finish_reason=length` (or non-filter 0-byte text), a pre-registered 2-step recovery ladder steps reasoning down (`high -> medium -> low` or `64k -> 32k -> 16k`, raising `max_tokens` where provider headroom exists) while archiving and accounting for **all** attempts verbatim in `runs.json` and `REPORT.md`. `content_filter` outcomes are archived verbatim without wasteful identical retries.
- Complete unedited raw reports, wall-clock duration, token counts, and USD cost are published in `REPORT.md` after remediation of any serious issue affecting current users.
