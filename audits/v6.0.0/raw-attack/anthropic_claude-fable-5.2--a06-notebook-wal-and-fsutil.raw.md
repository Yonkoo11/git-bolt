# Adversarial audit of `git-bolt` 6.0.0 candidate, partition a06 (`notebook.rs`, `notebook/wal.rs`, `fsutil.rs`)

**Verdict: not resilient.** I found no memory-safety or panic-on-parse bugs; the binary and WAL parsers are length- and overflow-checked. I found ten concrete sabotage and DoS vectors, three of them High, plus three minor hardening items. This is from reading the code only; nothing was executed. F3 and F9 depend on code outside this partition and are marked conditional.

| ID | Severity | Class | Summary |
|---|---|---|---|
| F1 | High | DoS-Disk-Lock / Memory | Every scan loads the whole global Notebook under the exclusive lock; waiters time out after 10 s |
| F2 | High | Sabotage | One hostile ref or stale `FETCH_HEAD` entry aborts the whole scan, so nothing is recorded |
| F3 | High (conditional) | Sabotage | First writer wins in the global Notebook, with no provenance and no recovery path |
| F4 | Medium | DoS-Disk-Lock | A torn WAL tail locks out all writers in all repos until `doctor --repair` |
| F5 | Medium | Bypass | `doctor --repair` re-seals unverified records if the shard is one byte short |
| F6 | Medium | DoS-CPU | `salvage_wal` is quadratic on a crafted WAL, while holding the lock |
| F7 | Medium | DoS-Memory | `FETCH_HEAD` is read with no size bound and no dedup |
| F8 | Low–Medium | DoS-Memory | Mass disagreement builds an unbounded error list and evidence set |
| F9 | Low–Medium (conditional) | DoS-CPU | `find_commits_by_b3_range` re-reads every shard per lookup |
| F10 | Low (latent) | Sabotage | `overlay_wal_into_shard` disagrees with `overlay_from` on legacy rows |

---

## F1 — High — DoS-Disk-Lock / DoS-Memory: per-scan cost is O(entire global Notebook) under the exclusive lock

**Location**
- `notebook.rs`, `merge_and_save_locked_inner` with `count_all_shards = true` (the `scan_repo_to_path*` path). Under `_lock`, every untouched shard is fully loaded just to count it, although `fast_count_file` exists:
  ```rust
  match Self::load(&file) { Ok(nb) => { ...; extra += nb.len(); }
  ```
- `prepare_merge_with_oids`: every touched shard is loaded into a `BTreeMap`. On the checkpoint path all dirty shards stay in `loaded_shards` at once.
- `PreparedMerge::save`, `CheckpointShards`: up to 256 × (`write_validated`: temp write, `sync_all`, rename, `sync_dir`), all under the lock.
- `fsutil.rs`, `FileLock::acquire`: `for _ in 0..200 { try_lock … sleep(50 ms) }`. That is an unfair 10 s poll, after which `LockError::Contention` becomes a policy error.

**Attacker and trigger**
- Any upstream or PR author who can get a victim to clone or fetch a repo with many small unique objects. Those rows are appended to the shared Notebook permanently; this partition has no provenance, quota or eviction.
- Any batch of 4096 or more new objects forces the checkpoint path.
- OIDs can be ground to share one first byte, which defeats the 256-way sharding and makes one hot shard that is fully rewritten on every checkpoint.

**Impact: machine-wide and persistent**
- A linux-sized Notebook (about 10M rows, roughly 0.5 GB) is fully read, checksummed and rebuilt into a `BTreeMap` on every scan, even a tiny one. I estimate a few seconds per scan at that size.
- A hostile repo with tens of millions of objects pushes lock hold time past 10 s. Concurrent git-bolt writers in unrelated repos then fail with "timed out waiting for lock" (parallel fetches, IDE background fetch, submodule jobs).
- On checkpoint the whole Notebook is in RAM, I estimate around 100 B per row, on top of the `dedup`, `observed`, `by_shard` and `batch_seen` copies of the observation set.
- `repair_cross_file_conflicts` keeps the raw bytes and the parsed `Notebook` of every file in memory at once, so the recovery tool can OOM on the same bloated Notebook.

**Fix nuances**
- **Count cheaply.** Use `fast_count_file` for untouched shards, or drop `total_entries` from the hot path. Trade-off: header-only counting skips checksum validation of untouched shards. I think that is acceptable, since they are validated whenever they are actually consulted.
- **Shrink the critical section.** Compute counts before or after the lock. Replace poll-and-timeout with a blocking lock plus a progress message, or scale the timeout. An infinite wait risks hook hangs; a short timeout causes spurious failures.
- **Avoid the `BTreeMap` rebuild.** Rows are sorted and fixed-width, so lookups could be binary search or a streaming merge. The whole-file checksum then needs to be validated lazily or made per-page.
- **A hard size cap is wrong.** It would break `torvalds/linux`. Prefer per-repo provenance or accounting, so a hostile repo's rows can be identified and purged, and a soft warning when one scan grows the Notebook by a large fraction.
- **Per-shard locks** would cut contention, but they reintroduce the multi-FD and lock-ordering problems that v5 moved away from.

---

## F2 — High — Sabotage: one hostile ref or stale `FETCH_HEAD` entry aborts the whole scan

**Location**: `notebook.rs`, `collect_repo_digests_in_session`. Every per-ref failure returns immediately:
```rust
peel_ref_with_anchors(...).map_err(|e| MergeFailure::with_oid_if_stated(e, *oid))?;
...
ObjKind::Tag => return Err(... "unresolved tag object" ...)
if pin.is_some() || tree_pin.is_some() { return Err(... "pins a BLAKE3 commit digest but points to a {}" ...) }
```
The `Bolt-Tree states …` mismatch returns the same way. `FETCH_HEAD` OIDs are appended as extra refs.

**Attacker and trigger**
- A contributor, a fork added as a remote, or a PR author. The scan iterates all refs from `refs_with_detached_head`.
- The attacker publishes one tag or commit with a false stated digest, a pinned tag that points at a blob or tree, or a tag chain that does not peel.
- Fetching a PR head puts the attacker's OID into `FETCH_HEAD`. It stays in every later scan until the next fetch overwrites the file.
- Tags are not pruned by default, so a poison tag stays in the scan until it is deleted by hand.

**Impact: one repo, persistent**
- Every scan exits with an alarm (`StatedDigest`) or a policy error.
- Because the return happens before the merge, no observation from any clean ref is compared or recorded while the poison ref exists.
- That gives a two-step attack: (1) plant the pill; (2) while the user is ignoring the alarm, rewrite other refs. Those rewrites are never checked against the Notebook.
- Each failing run also calls `evidence::capture_disagreeing_objects`. Whether that is idempotent is outside this partition.

**Fix nuances**
- **Collect per-ref failures and still merge clean refs**, exiting non-zero. The session cache may hold partial results from the failed ref, so only objects whose own verification completed should be staged.
- **Tier refs by trust.** Local branches and anchored tags fail closed. `FETCH_HEAD`, `refs/pull/*` and third-party remotes could be reported distinctly. Downgrading them to warnings is risky; an attacker can sit in `FETCH_HEAD` until merged, although the merge commit is then verified through a branch.
- **Name the ref and the removal command** in the message (`git tag -d …`, `rm .git/FETCH_HEAD`). Without that, people will disable git-bolt.
- **Rate-limit or dedupe evidence capture** for repeated identical failures.

---

## F3 — High (conditional) — Sabotage: first writer wins in the global Notebook, with no provenance and no recovery

**Location**: `notebook.rs`, `merge_iter_with_oids_legacy`, step 4:
```rust
// 4. Brand-new observation.
staged.insert(oid, (kind, dig));
```
This is persisted to the shared default path by `scan_repo_to_path_in_session` for any repo, including objects reachable only from `FETCH_HEAD`. The Notebook stores `(oid → kind, b3)` with no record of which repo supplied it. `repair_at` only handles file-level problems.

**Attacker and trigger**
- This needs a hostile repo that can make the object reader return bytes that do not hash to the requested OID. Candidates are loose objects in a copied or tarball'd `.git`, local-path clones, `objects/info/alternates`, `refs/replace/*`, grafts, or a genuine SHA-1 collision.
- If that is possible, scanning the hostile repo first records `well-known-oid → b3(evil bytes)`.
- **What I could not verify:** whether `chain` or `git` recompute the Git OID from the bytes and disable replace refs and grafts before emitting observations. If they do, only a real hash collision remains.

**Impact: global**
- Every legitimate repo containing that OID later exits with "YOUR NOTEBOOK AND THESE BYTES DISAGREE".
- The user cannot tell which side is original.
- Nothing in this partition can retire the bad row; the only fix here is deleting the shard, which resets first-use trust for about 1/256 of all OIDs.

**Fix nuances**
- **Bind OID to bytes upstream.** Recompute SHA-1/SHA-256 over what was hashed with BLAKE3, and set `GIT_NO_REPLACE_OBJECTS`. This closes every non-collision route. The cost is roughly double hashing on cold scans, which matters for linux-scale repos; streaming both hashers over one read helps.
- **Record provenance** (a repo fingerprint or first-seen record). It costs space, but a mismatch can then say "first seen in /tmp/throwaway on DATE".
- **Quarantine tier.** Untrusted clones write to a per-repo Notebook and are promoted to global only after anchor verification or explicit trust. This weakens cross-repo detection for exactly those repos.
- **Targeted forget.** Add `git bolt notebook forget <oid>` that saves evidence first, like the set-aside flow. It doubles as a tamper-erasure primitive, so it should always leave a watch note.

---

## F4 — Medium — DoS-Disk-Lock: a torn WAL tail locks out all writers in all repos

**Location**
- `wal.rs`, `append_frame`: an in-place append, `file.write_all(&frame).and_then(|()| file.sync_data())`. The rollback only runs if the process survives.
- `parse_one_frame_with`: `"truncated frame header"`, `"truncated frame body"` and checksum mismatch all return `OwnFiles`.
- `prepare_merge_with_oids`: `wal::load_wal_opt(path).map_err(MergeFailure::from_err)?`
- `compact_at`: `let wal_nb = wal::load_wal_opt(path)?;`

**Trigger**
- Power loss, `wsl --shutdown`, an OOM kill, or SIGKILL/Ctrl-C between pages of a multi-page frame (frames reach about 266 KB).
- The result is a short or zero-filled final frame.

**Impact: global**
- Every merge, including read-only ones, and `notebook compact` fail with exit 3 until the user runs `doctor --repair`.
- A multi-hour cold scan that finishes and then hits the torn WAL is discarded.
- Smaller, related: `load_wal_opt` gives lock-free readers only 100 ms of retries before reporting corruption, and re-reads the whole WAL up to five times.

**Fix nuances**
- **Treat an invalid final frame as uncommitted.** Readers ignore it. The next locked writer copies the tail to `.damaged-N` and truncates. Mid-file damage stays fail-closed.
- **Trade-off.** Bit rot in a durably committed last frame becomes indistinguishable from a torn write, so those rows are silently lost and re-added on next sight. A small "committed length" field updated after `fdatasync` removes the ambiguity, at the cost of a second write and the single-`fdatasync` property.

---

## F5 — Medium — Bypass: `doctor --repair` re-seals unverified records if the shard is one byte short

**Location**: `notebook.rs`, `repair_file`. The guard only fires for exact-length files:
```rust
if let Some(exact_total) = max_with_trailer && body_len == exact_total { /* verify tag, refuse on mismatch */ }
```
When `body_len < exact_total`, control falls through to `Self::salvage(&raw)` and `salvaged.kept.rewrite(..)`, which calls `save` and writes a fresh valid trailer.

**Trigger**
- Take a shard with flipped bits in any digest, by tampering or by bit rot. At full length it is refused: "refusing to re-seal unverified records".
- Remove one trailer byte, or add 1 to `n256` in the header.
- `salvage_binary` then keeps all `n1` rows. The result is `Repaired { kept: n, dropped: 0|1, cause: "binary length does not match header record counts" }`, and the corrupted rows now carry a valid checksum.
- The same hole exists for crash-truncated shards.

**Impact**
- The stated "CRITICAL: never silently re-MAC" invariant is bypassed.
- A blessed bad row later raises a false exit-2 for that OID in every repo, or hides a tampered record.
- The trailer is `hash_with_context_key(BIN_TAG_CTX, …)`, whose key is a constant in the binary. It is a checksum, not a MAC, so anyone with write access can forge it. The "re-MAC" and "authenticated" wording in comments overstates it.

**Fix nuances**
- **Refuse-and-rescan for truncated shards** is the consistent choice. Its cost is a first-use-trust reset for the whole shard.
- **Salvage but mark** is the alternative. Keep rows in a distinct "unverified-salvage" state that is checked on next sight and reported softly on mismatch. This needs a format bit.
- **Per-row or per-page checksums** would let truncation salvage verified rows. That is a format change.
- If real tamper evidence is wanted, use a per-user secret key. That still does not stop same-user malware and adds key-loss lockout; otherwise rename it "checksum" in code and docs.

---

## F6 — Medium — DoS-CPU: `salvage_wal` is quadratic on a crafted WAL, while holding the lock

**Location**: `wal.rs`, `salvage_wal`:
```rust
while probe + WAL_FRAME_HEADER_LEN + WAL_FRAME_TAG_LEN <= raw.len() {
    if &raw[probe..probe + 4] == WAL_FRAME_MAGIC && parse_one_frame(raw, probe, frame_no + 1).is_ok() {
```
`parse_one_frame` hashes `payload_end` bytes, and that length comes from the candidate header.

**Trigger**
- A crafted `wal.nb` (local sabotage). It consists of back-to-back 16-byte headers, `GBWF 02 000000 n1 00000000`, each claiming the rest of the file.
- Each candidate offset hashes the remainder, for about S²/32 bytes of BLAKE3 in total.
- I estimate tens of minutes for a 16 MB file and many hours for 64 MB.
- `wal.nb` is also read with no size cap (`read_regular_bytes_opt`), so the file can be as large as the attacker likes.

**Impact**
- `doctor --repair` hangs while holding `.notebook.lock`.
- All other git-bolt writers time out (F1), and the WAL stays unloadable (F4).

**Fix nuances**
- **Skip structurally first.** Advance by the claimed frame length, as `has_unsupported_future_frame` already does, and byte-probe only as a fallback. A corrupted length field then loses later frames.
- **Budget the fallback** to a few multiples of S of total hashed bytes, then report "remaining tail unrecoverable".
- **Cap the WAL size.** It should never legitimately exceed about 4096 rows plus frame overhead.

---

## F7 — Medium — DoS-Memory / amplification: `FETCH_HEAD` is unbounded and not deduplicated

**Location**
- `notebook.rs`, `read_fetch_head_oids`: `read_regular_bytes_opt(&fh, "FETCH_HEAD")`. That helper has no byte ceiling, and a bounded variant already exists in `fsutil`.
- `collect_repo_digests_in_session`: every line becomes `refs.push(("FETCH_HEAD".to_owned(), oid))` after an `object_info_oid` call. There is no dedup against existing refs or against other lines.

**Trigger**
- A copied or tarball'd repo with a sparse multi-GB `FETCH_HEAD` causes OOM in `read_to_end`. A file with no newlines becomes one giant line.
- Millions of repeated valid OID lines cause one `object_info_oid` and one peel-and-verify entry per line.
- A hostile remote advertising a huge ref list produces a proportionally large `FETCH_HEAD` on top of the refs themselves.

**Impact**: one command, one repo; OOM or hang.

**Fix nuances**
- Stream the file line by line and dedupe into a set before touching git.
- A byte cap is awkward, because legitimate mirrors of repos with hundreds of thousands of refs produce `FETCH_HEAD` files of tens of MB. A cap on distinct OIDs, a generous byte limit, and a "FETCH_HEAD ignored: too large" warning are safer.
- Skipping silently hides objects from verification, so the skip must be reported.

---

## F8 — Low–Medium — DoS-Memory: mass disagreement has no cap

**Location**: `merge_iter_with_oids_legacy`. `found.push(BoltError::…(format!(…)))` and `oids.insert(oid)` run once per disagreeing object. The result goes through `BoltError::join` and then to `evidence::capture_disagreeing_objects(repo, …, &oids, …)`.

**Trigger**
- Any systemic mismatch: the F3 poisoning, or un-upgraded legacy H1 commit rows.
- `merge_and_save_locked_with_oids` passes `&HashMap::new()` as `legacy_h1`. Every legacy commit row then reports "the legacy Notebook recorded blake3:…" instead of being promoted. Whether a caller reaches that path with commits depends on `continuity::HookMerge`, which I did not have.

**Impact**
- One message of about 200 B per object. I estimate over a gigabyte for a linux-sized repo.
- Evidence capture for every object on every run.

**Fix nuances**
- Cap the printed and captured set at the first N plus a total count. Truncating evidence loses forensic value, so store an OID list file instead of the object bytes beyond the cap.

---

## F9 — Low–Medium (conditional) — DoS-CPU: `find_commits_by_b3_range` re-reads every shard per lookup

**Location**: `notebook.rs`, `find_commits_by_b3_range`.
- It loops over every shard with `read_regular_bytes_opt` and `validate_binary_header`, which is a full keyed hash, and then makes two more passes.
- The doc comment claims "O(1) memory per shard", but the whole shard is read into a `Vec`.
- The result vector is unbounded, and the WAL merge uses `found.contains(&pair)`, which is O(n·m).

**Trigger**
- If callers invoke this once per unresolved digest from untrusted input (pins, `bolt-links`, commits missing from the index), cost is N × the Notebook size. The attacker controls N.
- Results come from the global Notebook. A hostile repo whose commit digests are ground to share a short prefix can make abbreviated `b3:` lookups ambiguous in other repos, unless callers filter by presence in the current repo.
- I could not see the callers.

**Fix nuances**
- Memoise per process, or build one digest-sorted side index. An index costs space and needs invalidation.
- Require a minimum prefix length. Have callers post-filter by `object_info_oid`.

---

## F10 — Low (latent) — Sabotage: two overlay implementations disagree

**Location**: `notebook.rs`. `overlay_wal_into_shard` lacks the `!prev_legacy && src_legacy && prev_kind == Commit` branch that `overlay_from`, `ingest_wal_record` and the repair `compatible` rule all have.

**Effect**
- A canonical commit row in `<xx>.nb` plus a legacy (kind byte `4`) row for the same OID in `wal.nb` yields `TwoRecords` (exit 2) on every merge touching that shard.
- `doctor --repair` and `load_dir` report the same state as healthy. Only `notebook compact` clears it.
- No writer in this partition creates such a WAL row (`append_frame` passes an empty legacy set), so reachability depends on `migrate` or older binaries.

**Fix**: one shared overlay function.

**Related**
- `parse_binary_section` never checks `oid[0] == shard`.
- The merge path consults only `<b>.nb` and `<b>.tsv`, so misplaced rows are invisible to verification but visible to `doctor`. Enforcing the prefix at parse time could reject existing legacy files, so repartition during compact first.

---

## Minor hardening

- **FIFO swap hang.** `open_regular_file_inner` does `lstat` and then a blocking `File::open` without `O_NOFOLLOW|O_NONBLOCK`. A racing swap to a FIFO hangs the reader.
- **No swap check on Windows.** The dev/ino comparison is `#[cfg(unix)]` only.
- **`ensure_private_dir` race.** It checks, then calls `set_permissions`, which follows symlinks. This only matters if the Notebook sits under a shared-writable parent.
- **Unverified:** whether every creator of the temp-file names that `sweep_orphan_tmp_files_locked` deletes holds `.notebook.lock`, including `migrate` and `continuity`.