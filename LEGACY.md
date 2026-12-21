# Historical `git-bolt` Formats (Read-Only in 6.x)

The current normative specification is [`SPEC.md`](SPEC.md) (`git-bolt-b31`, `b3` format version `1`, final Base32 char `'1'` or `'h'`).

`git-bolt 6.0.0` (the Migration Bridge) keeps the two published pre-`b31` formats strictly **read-only** so existing repositories, tags, workflow lockfiles, and local Notebooks verify and migrate cleanly without false tamper alarms. `git-bolt 7.0.0` plans to delete all pre-`b31` readers.

## 1. Frozen Dec 20 `git-bolt-blake3-v3` (`H3`, `b3` format version `0`)

- Base32 version nibble: `v = 0` (`0b0000`, char #52 is `'0'` or `'g'`).
- Commit header: `bolt-links blake3-v3 <sha1|sha256> t=<oid>:<64-hex> [p=...] [g=...]`.
- Commit derive-key context: `"git-bolt 2026-11-28 commit"` (retains `mergetag` headers verbatim, matching shipped `git-bolt 5.0.0` and `5.1.0` tag `009f5d00`).
- Tree gitlink tag for asserted `blake3-v3` / `bolt-gitlink` digests: `0x02` (32 bytes).
- Digest-bound tag names: `<prefix>+b3-<52>` ending in `'0'` or `'g'`.
- Annotated tag trailers: `Bolt-Tree: b3:<52>` / `Bolt-Commit: b3:<52>` ending in `'0'` or `'g'`.
- Workflow lockfile: `# git-bolt-pins-v3` (3 tab-separated columns: `<repo>\t<oid>\t<tree|commit>:b3:<52>`).
- Lookup index: `refs/bolt/index` `GBIX` v2 (31-byte truncated digest rows; rejected cleanly in `6.0.0` with prompt to run `git bolt index update --rebuild`).
- Notebook & WAL: `GBNB` v2 (24-byte header, no trailer checksum) and `GBWF` v1 (context `"git-bolt notebook wal frame v1"`); read strictly read-only by `git bolt migrate` from `<data_dir>/git-bolt/notebook/`.
- Implementation boundary: isolated in `src/chain/legacy_v3.rs` (memory-only, delete completely in `7.0.0`).
- Reference vectors: `vectors/v3.json`, `vectors/v3-conformance.json`, `vectors/v3-writer.json` (restored to exact `5.1.0` tag `009f5d00` bytes).

## 2. Historical `git-bolt-blake3-v1` (`H1`, `blake3:`)

- Encoding: 64 lowercase hex characters (`blake3:<64-hex>`, `+blake3-<64-hex>`).
- Commit headers: `bolt-tree blake3 <tree-oid> <64-hex>`, `bolt-parent blake3 <64-hex>`, `bolt-gitlink blake3 <sub-oid> <64-hex>`.
- Commit derive-key context: `"git-bolt 2026-11-28 commit"` (retains `mergetag` headers verbatim).
- Tree gitlink tag for asserted `bolt-gitlink` digests: `0x02` (32 bytes).
- Workflow lockfile: `# git-bolt-pins-v2` (3 tab-separated columns: `<repo>\t<oid>\t<tree|commit>:blake3:<64-hex>`).
- Reference vectors: `vectors/v1.json`, `vectors/v1-sha256.json`, `vectors/history.json`.
