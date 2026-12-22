### Audit Summary (`src/index.rs`, `src/pins/policy.rs`)

Both files are well-hardened overall: `GBIX` v3 shard encoding/validation is strict and cleanly rejects retired v2 shards, candidate verification is fail-closed with Notebook ambiguity cross-checks, `--into` updates use compare-and-swap with worktree/rebase/bisect guards, lockfile parsing cleanly separates `v4` (`B31` / `decode_crockford_32`), `v3` (`V3` / `decode_crockford_32_v0`), and `v2` (`H1`), and the workflow YAML `uses:` scanner fails closed against quoted/escaped/flow/multi-line smuggling.

No `CRITICAL` or `HIGH` defects were found in these two files. One `MEDIUM` remote-DoS defect and two `LOW` correctness/spec-consistency defects should be fixed before release.

---

### Verdict: `FIX_FIRST`

---

### Findings

1. **`MEDIUM` — Unbounded shard blob allocation / OOM DoS from untrusted remotes in `read_shard_blob_in`**
   - **Location:** `src/index.rs:369-396`
   - **Details:** `read_shard_blob_in` parses the blob size from `git cat-file --batch`, checks only `n <= isize::MAX as usize` and row-stride alignment, validates the 8-byte `GBIX` v3 header, and then calls `body.try_reserve_exact(size)` with no upper bound on `size`. Unlike `MAX_TREE_LIST_BYTES` (256 KiB), `MAX_CHECKPOINT_BYTES` (16 MiB), and `MAX_STDERR_BYTES` (8 KiB), shard blobs have no size cap.
   - **Reproducer:** A malicious remote targeted by `git bolt index fetch` serves a `refs/bolt/index` shard blob with a valid 8-byte `GBIX` v3 header followed by several GiB of repeated/zero bytes (which compress to a few MiB in a Git packfile). On Linux (default memory overcommit), `try_reserve_exact` succeeds and the streaming loop at `src/index.rs:390-395` faults in gigabytes of RAM until the OOM killer terminates the process.
   - **Minimal Fix:** Add an explicit `const MAX_SHARD_BYTES: usize = 64 * 1024 * 1024;` (64 MiB holds >1M rows per 1/256th shard, i.e., >256M commits per repo; bump to 128 MiB if desired) and reject `size > MAX_SHARD_BYTES` before `try_reserve_exact`.

2. **`LOW` — User-facing digest prefix mismatch (`b31:` instead of `b3:`) in `verify_candidate_commit` diagnostics**
   - **Location:** `src/index.rs:667, 675` (also stale doc comments at `src/pins/policy.rs:18, 206` and `src/index.rs:40, 339, 428-431`)
   - **Details:** `verify_candidate_commit` formats error messages using `b31:{}` (`"untrusted index hint ... disagrees with b31:{}"` and `"computed b31:{} instead of b31:{}"`). Under `git-bolt 6.0.0`, user-facing IDs use `b3:<52>` (with the format version nibble in char #52), and `IndexQuery::parse` explicitly rejects `b31:` (`src/index.rs:1368`). Users copying an ID from these error messages into `git bolt index lookup` or `fetch` will get a parse error.
   - **Minimal Fix:** Replace `b31:{}` with `b3:{}` on `src/index.rs:667` and `src/index.rs:675` (and align the stale doc comments in `src/pins/policy.rs:18, 206` and `src/index.rs:40, 339, 428-431` with `b3:<52>` / `GBIX` v3).

3. **`LOW` — `strip_yaml_doc_and_properties` strips `---` from mapping values (`rhs`), causing false-positive workflow rejections**
   - **Location:** `src/pins/policy.rs:430-459, 565-568`
   - **Details:** In YAML, `---` is only a document-start marker at column 0, never inside a mapping value; after a `:`, `--- ...` is an ordinary plain scalar. Because `line_opens_flow` (`src/pins/policy.rs:454`) and `YamlBlockState::scan_line` (`src/pins/policy.rs:565`) call `strip_yaml_doc_and_properties` on `rhs`, a plain scalar value starting with `--- ` followed by `[`, `{`, `|`, or `>` is misclassified as a flow collection or block scalar.
   - **Reproducer:** A valid GitHub Actions workflow with:
     ```yaml
     name: --- [build
     on: push
     jobs:
       build:
         runs-on: ubuntu-latest
         steps:
           - uses: actions/checkout@1111111111111111111111111111111111111111
     ```
     causes `line_opens_flow` to strip `--- ` from `rhs`, see `[build`, increment `flow_depth` to `1`, and falsely reject the valid block `uses:` line as `flow-collection { uses: ... } is not supported`.
   - **Minimal Fix:** Extract a helper `strip_yaml_node_properties` that strips only `&anchor` and `!tag` tokens, and call that on mapping values (`rhs`) in `line_opens_flow` and `YamlBlockState::scan_line`, reserving `---` stripping for line-initial positions.