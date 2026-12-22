### Partition `p13-cli-and-release` Audit Report

Audited files:
- `src/main.rs`
- `install.sh`
- `.github/workflows/release-artifacts.yml`

No concrete defects were found in `install.sh` or `.github/workflows/release-artifacts.yml`. Three concrete defects were identified in `src/main.rs`:

---

#### P13-01 — **High**: `index lookup --json` and `index fetch` emit `v = 0` (frozen `v3`) Crockford Base32 IDs instead of `v = 1` (`b31`)

- **Location:** `src/main.rs`, `cmd_index_lookup` (line 1461) and `cmd_index_fetch` (lines 1506, 1513):
  ```rust
  // cmd_index_lookup (lines 1458-1465)
  println!(
      "{{\"git_oid\":{},\"b3\":{},\"source\":{},\"verified\":{},\"exact\":{}}}",
      index_json_str(&res.git_oid.to_hex()),
      index_json_str(&git_bolt::base32::to_crockford_32(&res.digest)),
      index_json_str(res.source.label()),
      res.verified,
      res.exact,
  );
  ```
  ```rust
  // cmd_index_fetch (lines 1503-1518)
  println!(
      "{{\"git_oid\":{},\"b3\":{},\"into_ref\":{},\"shard_bytes\":{},\"partial_clone\":{}}}",
      index_json_str(&res.git_oid.to_hex()),
      index_json_str(&git_bolt::base32::to_crockford_32(&res.digest)),
      into_json,
      res.shard_bytes,
      res.partial_clone,
  );
  ...
  let b3_str = format!("b3:{}", git_bolt::base32::to_crockford_32(&res.digest));
  ```

- **Concrete Failure Mode:**
  `GBIX` v3 (`refs/bolt/index`) indexes canonical `b31` commit digests (`profile_id = 4`), whose user-facing 52-char Crockford Base32 encoding must carry version nibble `v = 1` (char #52 in `{'1', 'h'}`). Unlike `cmd_id` and `cmd_verify_history`—which use the version-typed `B31Digest::to_crockford()` (`v = 1`) and `H3Digest::to_crockford()` (`v = 0`)—`cmd_index_lookup` and `cmd_index_fetch` format the raw `[u8; 32]` `res.digest` via the unversioned pre-`v6.0.0` `git_bolt::base32::to_crockford_32(&res.digest)` helper (which zero-pads the 4 trailing bits, producing `v = 0`, char #52 in `{'0', 'g'}`):
  1. Querying a `b31` ID ending in `'1'`/`'h'` via `git bolt index lookup <id> --json` or `git bolt index fetch <remote> <id>` (text or `--json`) prints a `v = 0` string ending in `'0'`/`'g'` that does not even match the queried ID.
  2. Feeding the printed `b3:<52>` into `git bolt verify history --expect b3:<52>` causes it to be parsed as a frozen `v3` (`v = 0`) pin and fail with exit `2` (digest mismatch).
  3. Feeding the printed ID back into `git bolt index lookup` or `git bolt index fetch` fails with exit `1` because `GBIX` v3 rejects `v = 0` queries.
  *(Note: Even if `to_crockford_32` were internally altered to emit `v = 1`, formatting a raw `[u8; 32]` here bypasses the `B31Digest` type boundary that enforces profile isolation across the rest of the CLI.)*

- **Minimal Defensive Fix:**
  Format `res.digest` through `B31Digest` (`B31Digest(res.digest).to_crockford()`), and ideally type `LookupResult::digest` / `FetchResult::digest` as `B31Digest` in `src/index.rs` so `.to_crockford()` is statically guaranteed to emit version nibble `v = 1`:
  ```rust
  let b3_crockford = B31Digest(res.digest).to_crockford();
  ```

---

#### P13-02 — **Medium**: `git bolt migrate` silently misses default (trailer-only) pre-`b31` anchor tags

- **Location:** `src/main.rs`, `cmd_migrate` (lines 1134–1149):
  ```rust
  if let Ok(tags) = repo.for_each_ref_oid(Some("refs/tags")) {
      let (mut n_b31, mut n_v0, mut n_h1) = (0usize, 0usize, 0usize);
      for (refname, _) in tags {
          match git_bolt::hex::extract_digest_pin_from_refname(&refname) {
              Ok(Some(git_bolt::hex::CommitDigestPin::B31(_))) => n_b31 += 1,
              Ok(Some(git_bolt::hex::CommitDigestPin::H3(_))) => n_v0 += 1,
              Ok(Some(git_bolt::hex::CommitDigestPin::LegacyH1(_))) => n_h1 += 1,
              Ok(None) | Err(_) => {}
          }
      }
      if n_b31 + n_v0 + n_h1 > 0 {
          println!("    tags: {n_b31} canonical b3 (v1), {n_v0} frozen Dec 20 b3 (v0), {n_h1} legacy blake3 (h1)");
      }
  }
  ```

- **Concrete Failure Mode:**
  Default signed anchor tags created with `git bolt tag <name>` (without `--digest-name`) do not carry `+b3-<52>` or `+blake3-<64>` in `refname`; their `Bolt-Tree:` and `Bolt-Commit:` digests live exclusively in the annotated tag object's trailing paragraph. Because `cmd_migrate` only calls `extract_digest_pin_from_refname(&refname)` (and ignores `Err(_)`), any repository that anchored `5.0`/`5.1` (`v0`) or legacy `H1` (`blake3:`) releases using default tag names receives no tag report from `git bolt migrate`, violating the command's documented contract (`report any .bolt/pins.lock (v2/v3), refs/bolt/index (v2), or pre-b31 tags to upgrade before moving to git-bolt 7.0.0+`). Malformed or reserved-version `+b3-` tag names (`Err(_)`) are likewise silently skipped.

- **Minimal Defensive Fix:**
  For each tag `(refname, oid)`:
  1. Classify any refname pin from `extract_digest_pin_from_refname(&refname)` (and count/report `Err(_)` as an unrecognized/malformed digest-bound tag).
  2. When the refname has no digest suffix (`Ok(None)`), inspect annotated tag objects for `Bolt-Commit:` / `Bolt-Tree:` trailers and include their `b31` (`v1`), frozen `v3` (`v0`), and legacy `h1` counts in the migration summary.

---

#### P13-03 — **Low**: `cmd_migrate` path-aliasing guard has a redundant check and misses non-existent intermediate `..` aliases; lockfile check follows symlinks with an unbounded read

- **Location:** `src/main.rs`, `cmd_migrate` (lines 1068–1076 and 1110–1121):
  ```rust
  if let (Ok(l_can), Ok(t_can)) = (fs::canonicalize(&legacy_path), fs::canonicalize(&target_path))
      && (l_can == t_can || t_can.starts_with(&l_can) && t_can == l_can || l_can.starts_with(&t_can))
  {
      return Err(BoltError::policy(format!(
          "refusing to migrate {} into itself or an ancestor directory ({}); keep source and destination separate",
          legacy_path.display(),
          target_path.display()
      )));
  }
  ```
  ```rust
  let lock_path = root.join(DEFAULT_LOCKFILE_REL);
  if lock_path.is_file()
      && let Ok(text) = fs::read_to_string(&lock_path)
  {
      let first = text.lines().next().unwrap_or("");
  ```

- **Concrete Failure Mode:**
  1. `t_can.starts_with(&l_can) && t_can == l_can` is redundant with `l_can == t_can`. More importantly, because `fs::canonicalize(&target_path)` returns `Err(NotFound)` whenever any component of `target_path` does not yet exist, passing `--from /path/to/nb --notebook /path/to/nb/new/..` (where `new` does not exist yet) bypasses the alias guard; `Notebook::merge_and_save_locked` then creates `new` and writes `b31` shards directly into the pre-`b31` `--from` directory, violating the read-only guarantee for the legacy Notebook.
  2. `lock_path.is_file()` follows symlinks and `fs::read_to_string(&lock_path)` reads the entire target into memory solely to inspect line 1 (unlike `default_path_present` / `parse_lockfile`, which fail closed on symlinks). A symlinked or oversized `.bolt/pins.lock` in a migrated repository causes unnecessary symlink traversal and unbounded memory allocation.

- **Minimal Defensive Fix:**
  1. Remove the dead `t_can.starts_with(&l_can) && t_can == l_can` clause and lexically resolve `target_path` against its deepest canonicalized existing ancestor before checking `l_can == t_norm || l_can.starts_with(&t_norm)`.
  2. Check `fs::symlink_metadata(&lock_path).is_ok_and(|m| m.file_type().is_file())` (which is `false` for symlinks) and read only a bounded first line (e.g., `BufReader::new(file.take(128)).read_line(...)`).

---

### Overall Partition Verdict

**`FIX_FIRST`** — Fix **P13-01** (High: `index lookup --json` and `index fetch` emitting `v = 0` Crockford strings for `b31` `v = 1` digests) before release, and address **P13-02** / **P13-03** in `cmd_migrate`.