### Executive Summary — Partition `a06-notebook-wal-and-fsutil`

While this partition shows strong defensive engineering in several areas (strict `GBNB` v3 / `GBWF` v2 framing, keyed BLAKE3 integrity tags, `O_CREAT|O_EXCL` atomic temp files, and refusal to guess winners on conflicts), adversarial analysis identified **8 concrete attack, sabotage, and DoS vectors** (4 High, 4 Medium) plus 1 Low-severity concurrency/amplification weakness:

- **Highest-risk issues:**
  1. `doctor --repair` bypasses its own `CRITICAL` BLAKE3 checksum guard whenever a `GBNB` v3 shard is truncated by even 1 byte (or has `n1`/`n256` bumped), silently re-MACing unverified, tampered, or **byte-shifted fabricated records** into the active global Notebook.
  2. A single throwaway `git clone`/`fetch` of a hostile repo permanently bloats the **shared global Notebook** across all 256 shards, compounded by `scan_repo_to_path` deserializing all 256 untouched shards **while holding the global exclusive `.notebook.lock`** against a hard 10-second timeout — starving and failing `git` operations in every other repo on the machine.
  3. `.git/FETCH_HEAD` is read into RAM with **no size cap** and **no OID deduplication**, allowing a hostile remote advertising hundreds of thousands of refs (or a crafted `.git/FETCH_HEAD`) to trigger OOM or 100,000× redundant `object_info_oid` / tag-peeling / commit-verification amplification.
  4. In-place multi-page `wal.nb` appends (up to ~266 KB) leave a torn-write crash window (`SIGKILL` / OOM / power loss) that **permanently bricks the global Notebook across all repos** (exit 3) until manual `doctor --repair`, while lock-free readers only retry for 100 ms.

---

### Findings (Ranked by Impact)

#### `A06-01` — High — `Bypass` / `Sabotage`
**`doctor --repair` Bypasses BLAKE3 Checksum Verification & Re-Seals Tampered or Fabricated `GBNB` v3 Records**

- **Location:** `src/notebook.rs`, `Notebook::repair_file` and `Notebook::salvage_binary`
  ```rust
  // Notebook::repair_file
  // CRITICAL: never silently re-MAC a full-length GBNB v3 shard whose keyed BLAKE3 checksum failed!
  if let Some(exact_total) = max_with_trailer
      && body_len == exact_total
  {
      let payload_end = raw.len() - BIN_TRAILER_LEN;
      let expected_tag = crate::canonical::hash_with_context_key(BIN_TAG_CTX, &raw[..payload_end]);
      if raw[payload_end..] != expected_tag {
          return Some(Repair::Refused(...));
      }
  }
  ```
  ```rust
  // Notebook::salvage_binary
  let exact_total = BIN_HEADER_LEN.checked_add(expected_body).and_then(|v| v.checked_add(BIN_TRAILER_LEN));
  let body_end = if exact_total == Some(raw.len()) { raw.len() - BIN_TRAILER_LEN } else { raw.len() };
  let body = &raw[BIN_HEADER_LEN..body_end];
  let want1 = n1.saturating_mul(SHA1_ROW_LEN);
  let sha1_slice = &body[..body.len().min(want1)];
  let sha256_slice = if body.len() > want1 { &body[want1..] } else { &[] };
  ```
- **Attacker Model & Trigger:**
  Disk/filesystem corruption or local file tampering affecting a `GBNB` v3 shard `<xx>.nb` prior to `git bolt doctor --repair`:
  1. **1-byte trailer truncation bypass:** Because the BLAKE3 check only fires when `body_len == exact_total`, truncating even **1 byte** off the 32-byte trailer makes `body_len == exact_total - 1 < exact_total`. `repair_file` skips the MAC check completely, `salvage_binary` accepts all `n1 + n256` unverified (and potentially bit-flipped or tampered) records from the body, and `repair_file` overwrites `<xx>.nb` with a **freshly computed valid keyed BLAKE3 MAC**.
  2. **Header-count bump → row-misalignment record fabrication:** If `n1` is incremented by 1 (e.g., 1-bit flip or crafted header) on a shard with `n256 > 0`, `exact_total` grows by 53 bytes so `body_len < exact_total` again bypasses the MAC check. `salvage_binary` then sets `want1 = n1 * 53`, **parsing the first 53 bytes of SHA-256 record #0 as a bogus SHA-1 record** and **shifting every subsequent 65-byte SHA-256 record by 53 bytes**. Any misaligned chunk whose byte 32 falls in `1..=4` (~1.56% of records) is accepted as a completely fabricated `(GitOid -> B3Digest)` mapping and permanently re-MACed into the active Notebook.
  - Critically, `GBNB` v3 shards are **always written atomically** via `atomic_write_new_file` (temp + `fsync` + `rename`), never appended in-place — so a truncated `GBNB` v3 shard can never result from a normal crash during write.
- **Impact:** **Global user Notebook** — `doctor --repair` silently blesses unverified, corrupted, tampered, or fabricated records with a valid BLAKE3 tag, causing false exit-2 tampering alarms on legitimate repos or poisoning digests in the trust store.
- **Fix Nuances & Design Trade-offs:**
  - **Recommended (strict fail-closed):** Refuse to salvage or re-seal *any* `GBNB` v3 shard whose full-file BLAKE3 MAC cannot be verified (including truncated shards and header/length mismatches), returning `Repair::Refused` with the existing guidance to move the corrupted shard aside and re-run `git bolt scan`.
  - **Trade-off:** A user who suffers genuine mid-disk corruption on a shard containing observations from long-deleted repos loses those historical observations rather than salvaging unverified rows. However, without per-record or per-page MACs, salvaging unverified binary rows can *never* tell a 1-bit digest flip from a real record — silently re-sealing unverified digests undermines the entire purpose of the `GBNB` v3 MAC. If recovery of unverified rows is ever desired, it should require an explicit `--unsafe-salvage-unverified` flag rather than default `--repair`.

---

#### `A06-02` — High — `Sabotage` / `DoS-Disk-Lock` / `DoS-CPU`
**Cross-Repo Global Notebook Bloat & 10-Second Lock-Starvation Sabotage via a Single Hostile Repository**

- **Location:**
  - `src/notebook.rs`: `Notebook::default_path`, `Notebook::merge_and_save_locked_inner`, `Notebook::prepare_merge_with_oids`, `scan_repo_to_path_in_session`
  - `src/fsutil.rs`: `FileLock::acquire`
  ```rust
  // src/notebook.rs — scan_repo_to_path_in_session passes count_all_shards = true:
  Notebook::merge_and_save_locked_inner(notebook_path, &observed, &legacy_h1, read_only, true)

  // Inside merge_and_save_locked_inner (WHILE HOLDING .notebook.lock!):
  for file in notebook_files(path)... {
      if stem_byte.is_some_and(|b| touched_prefixes.contains(&b)) { continue; }
      match Self::load(&file) { // <-- full file read + BLAKE3 MAC + BTreeMap build for ALL 256 shards!
          Ok(nb) => { ... extra += nb.len(); }
  ```
  ```rust
  // src/fsutil.rs — FileLock::acquire:
  for _ in 0..200 {
      match file.try_lock() {
          Ok(()) => return Ok(Self(file)),
          Err(fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(50)), // 10s hard cap
  ```
- **Attacker Model & Trigger:**
  A user with global `git-bolt` hooks enabled runs a throwaway `git clone` / `git fetch` / `git bolt scan` on an **untrusted/hostile remote repository**:
  1. **Permanent global bloat:** Using Git packfile delta/zlib compression, a hostile remote serves a compact (~50–150 MB) packfile containing 5–10 million tiny unique blobs/trees/commits. Scanning this single throwaway repo permanently inserts 5–10 million entries (**265–530 MB** across all 256 shards) into `~/.local/share/git-bolt/notebook/b31`. Because the Notebook is global, append-only, unattributed, and has no pruning/GC or per-scan entry cap, **deleting the throwaway repo does not undo the bloat**.
  2. **Global lock starvation (>10s) amplified by `count_all_shards = true`:** Every `scan_repo_to_path` call holds the global exclusive `.notebook.lock` while executing `Self::load(&file)` (full read + BLAKE3 hash + `BTreeMap` deserialization) on **all 256 untouched shards** just to calculate `ScanReport.total_entries`! Likewise, every WAL checkpoint (every `4096` new entries) rewrites and `fsync()`s up to 256 shards under `.notebook.lock`. Once the global Notebook is bloated (or on HDD/NFS/WSL2 VHDX/macOS APFS), holding `.notebook.lock` exceeds the hard **10-second timeout** in `FileLock::acquire`, causing concurrent `git` operations in **every other repository on the machine** to fail with `LockError::Contention` (exit 1).
  3. **Permanent per-commit slowdown in unrelated repos:** Even on the "fast" WAL append path, `prepare_merge_with_oids` calls `Self::load` (full shard read + BLAKE3 + `BTreeMap`) on every `<xx>.nb` shard touched by a commit's OIDs.
- **Impact:** **Global user Notebook & all other repositories on the machine** — permanent disk/CPU/latency degradation and cascading cross-repo lock timeouts that survive deleting the hostile repo.
- **Fix Nuances & Design Trade-offs:**
  - **Immediate zero-downside fixes:**
    1. In `merge_and_save_locked_inner`, replace the `Self::load(&file)` loop for `untouched_total` with header-only counting (`fast_count_file`, matching `count_entries_header_fast`) or compute `total_entries` *after* dropping `_lock`. There is no integrity reason to deserialize 256 untouched shards under an exclusive write lock solely for a report counter.
    2. Increase `FileLock::acquire` timeout (e.g., 60s, configurable via env/config) and add jittered backoff (or blocking `lock()` with a stderr wait notice after ~2s) so legitimate checkpoints on slow filesystems do not kill concurrent hooks.
  - **Architectural trade-off to discuss with the maintainer:**
    - A shared global Notebook is what enables cross-repo SHA-1 collision detection, so isolating every repo by default weakens that guarantee.
    - Practical mitigations: (a) a configurable per-scan new-entry cap/warning (`GIT_BOLT_MAX_NEW_ENTRIES` — generous enough for `torvalds/linux` on explicit `scan`, tighter on automatic clone/fetch hooks so an untrusted repo cannot silently dump 10M objects into the global store), and/or (b) an easy opt-in `--read-only` / sandboxed Notebook mode for untrusted clones.

---

#### `A06-03` — High — `DoS-Memory` / `DoS-CPU`
**Unbounded `.git/FETCH_HEAD` Memory Read & Un-Deduplicated Ref-Scan Amplification**

- **Location:** `src/notebook.rs`, `read_fetch_head_oids`, `parse_fetch_head_oids`, and `collect_repo_digests_in_session`
  ```rust
  fn read_fetch_head_oids(repo: &GitRepo) -> Result<Vec<GitOid>, String> {
      let fh = repo.git_dir.join("FETCH_HEAD");
      let Some(raw) = read_regular_bytes_opt(&fh, "FETCH_HEAD")? else {
          return Ok(Vec::new());
      };
      Ok(parse_fetch_head_oids(&raw, repo.object_format))
  }
  ```
  ```rust
  // collect_repo_digests_in_session:
  for oid in read_fetch_head_oids(repo)... {
      match repo.object_info_oid(&oid) {
          Ok(_) => refs.push(("FETCH_HEAD".to_owned(), oid)),
          ...
      }
  }
  for (refname, oid) in &refs {
      let (target_kind, target_oid, tree_pin, pin) =
          peel_ref_with_anchors(repo, refname, oid, refname != "FETCH_HEAD")?;
      ...
  ```
- **Attacker Model & Trigger:**
  1. **Hostile remote during `git fetch`:** A hostile Git server advertises 500,000 refs (e.g., `refs/tags/t000001..t500000`) all pointing to a single tiny commit or nested annotated tag chain. Git writes 500,000 lines into `.git/FETCH_HEAD` (~40 MB). Because `parse_fetch_head_oids` does **zero deduplication**, `collect_repo_digests_in_session` calls `repo.object_info_oid(&oid)` 500,000 times, pushes 500,000 copies of `("FETCH_HEAD", oid)` to `refs`, and invokes `peel_ref_with_anchors` + `verify_ref_commit_in_session` **500,000 times** for the exact same OID!
  2. **Malicious cloned/extracted repository archive:** A crafted `.git/FETCH_HEAD` (e.g., multi-GB file or sparse file) is slurped unconditionally into a `Vec<u8>` via `read_regular_bytes_opt`, causing immediate **OOM**.
- **Impact:** **Single command / single repo** — OOM crash or severe CPU/IPC amplification stall on `git fetch` hooks and `git bolt scan`.
- **Fix Nuances & Design Trade-offs:**
  - **Deduplication (pure win):** Deduplicate parsed `FETCH_HEAD` OIDs via a `BTreeSet<GitOid>` (every `FETCH_HEAD` entry passes identical parameters `refname = "FETCH_HEAD"` and `require_tag_name_match = false`, so duplicates are 100% redundant).
  - **Streaming & cap trade-off:** Replace `read_regular_bytes_opt` with streaming `BufReader` line scanning that extracts only the leading `fmt.hex_len()` bytes of each line (discarding long ref descriptions without allocating them) plus a generous total byte/line ceiling (e.g., 64 MiB / 1M lines) so legitimate huge fetches still succeed while crafted multi-GB `FETCH_HEAD` files fail cleanly instead of OOMing.

---

#### `A06-04` — High — `DoS-Disk-Lock` / `Sabotage`
**Crash-Induced Permanent Global Notebook Lockout on Torn `wal.nb` Append & 100 ms Lock-Free Reader False Corruption**

- **Location:** `src/notebook/wal.rs`, `append_frame`, `load_wal_opt`, `parse_wal`; `src/notebook.rs`, `compact_at`, `prepare_merge_with_oids`
  ```rust
  // src/notebook/wal.rs — append_frame:
  let pre_len = file.seek(SeekFrom::End(0))?;
  if let Err(e) = file.write_all(&frame).and_then(|()| file.sync_data()) {
      let rb = file.set_len(pre_len).and_then(|()| file.sync_data());
      ...
  }
  ```
  ```rust
  // src/notebook/wal.rs — load_wal_opt:
  for delay_ms in [5u64, 15, 30, 50, 0] {
      ...
      match parse_wal(&raw) {
          Ok(nb) => return Ok(Some(nb)),
          Err(e) if e.kind() == FailureKind::OwnFiles && delay_ms > 0 => {
              std::thread::sleep(Duration::from_millis(delay_ms));
          }
  ```
- **Attacker Model & Trigger:**
  Despite the file header stating *"while preserving exact crash safety"*, `wal::append_frame` appends frames up to `4095 * 65 + 48 ≈ 266 KB` (65+ 4KB filesystem pages) **in-place**:
  1. **Hard crash / SIGKILL / OOM-kill / power loss:** If a writer process is terminated mid-`write_all` (e.g., OOM-killed while scanning a hostile repo, `SIGKILL`, container stop, or power loss), the userspace `file.set_len(pre_len)` rollback never runs, leaving a truncated trailing frame in `wal.nb`. Every subsequent command across **all repositories** (`verify`, `scan`, `status`, `notebook compact`, and all git hooks) fails closed with exit 3 (`OwnFiles`: truncated frame body) until the user manually runs `git bolt doctor --repair`.
  2. **Lock-free reader false corruption:** `load_wal_opt` retries for only **100 ms total** (`5+15+30+50 ms`). If a concurrent writer's 266 KB `write_all` + flush stalls >100 ms (common on HDDs, NFS, or WSL2 VHDX), a concurrent `--read-only` verifier or `git bolt status` falsely fails with exit 3 (`OwnFiles` WAL corruption).
- **Impact:** **Global user Notebook** — permanent lockout of all repositories after any mid-append crash, or spurious exit-3 corruption alarms under concurrent read-only workloads.
- **Fix Nuances & Design Trade-offs:**
  - **Why naive auto-truncation is dangerous:** Automatically truncating a bad WAL tail on normal reads would allow an attacker with local write access (or silent storage truncation) to drop recent observations without alarming.
  - **Recommended options to discuss with the maintainer:**
    1. **Immutable atomic WAL segment files (`wal-<seq>.nb`)** written via `atomic_write_new_file` (`temp` + `fsync` + `rename` + `sync_dir`): eliminates both in-place torn writes AND lock-free reader tearing races completely, keeping O(1) durability barriers per commit (2 fsyncs instead of 512 on shards) and making crash recovery 100% automatic with zero false corruption!
    2. If keeping single-file `wal.nb`: shrink the single-frame append threshold (checkpoint directly to shards when a single batch exceeds e.g. 128–256 records instead of 4096), lengthen `load_wal_opt`'s retry window (e.g., 1–2s), and include a targeted `git bolt doctor --repair` hint in truncated-tail WAL errors.

---

#### `A06-05` — Medium — `DoS-CPU`
**O(N²) Cryptographic CPU DoS in `wal::salvage_wal` via Crafted `GBWF` Headers**

- **Location:** `src/notebook/wal.rs`, `salvage_wal`
  ```rust
  let mut probe = offset + 1;
  while probe + WAL_FRAME_HEADER_LEN + WAL_FRAME_TAG_LEN <= raw.len() {
      if &raw[probe..probe + 4] == WAL_FRAME_MAGIC && parse_one_frame(raw, probe, frame_no + 1).is_ok() {
          next_valid = Some(probe);
          break;
      }
      probe += 1;
  }
  ```
- **Attacker Model & Trigger:**
  A crafted/corrupted `wal.nb` (e.g., in an untrusted `--notebook` directory or shared Notebook path) passed to `git bolt doctor --repair`:
  - Place 1 invalid byte at offset 0 (so `has_unsupported_future_frame` returns `None` immediately and `parse_one_frame(raw, 0, 1)` fails).
  - Fill the remaining `N` bytes with fake 16-byte headers every 16 bytes: `b"GBWF\x02\x00\x00\x00"` + `n1 = (rem_len - 48) / 53` + `n256 = 0`.
  - For every `probe` (`N / 16` iterations), `parse_one_frame` passes header checks and runs BLAKE3 (`hash_with_context_key`) across `O(N)` bytes before the tag check fails.
  - Total BLAKE3 work is **O(N² / 32)**: a **10 MB** `wal.nb` forces **~3.2 TB** of BLAKE3 hashing (~25–45 minutes at 100% CPU) while holding `.notebook.lock` exclusively!
- **Impact:** **Single command + Global lock starvation** — hangs `git bolt doctor --repair` for minutes to hours on a small crafted `wal.nb`.
- **Fix Nuances & Design Trade-offs:**
  - Cap total bytes hashed (or total failed checksum probes, e.g., `max_failed_probes = 64` or `max_probe_hash_bytes = 4 * raw.len()`) during the resync scan.
  - **Trade-off:** Legitimate corrupted WALs have at most a few thousand real frames and random payload bytes collide with the 8-byte header `GBWF\x02\x00\x00\x00` with probability 2⁻⁶⁴; capping failed full-frame hash attempts has zero effect on real crash salvage while bounding worst-case CPU strictly to O(N).

---

#### `A06-06` — Medium — `DoS-Memory`
**Unbounded Pre-Header Reads (Sparse-File OOM) & ~7× Memory Amplification in `repair_cross_file_conflicts`**

- **Location:**
  - `src/fsutil.rs`: `read_regular_bytes_opt`
  - `src/notebook.rs`: `Notebook::load`, `Notebook::repair_cross_file_conflicts`
  ```rust
  // src/fsutil.rs:
  pub(crate) fn read_regular_bytes_opt(path: &Path, label: &str) -> Result<Option<Vec<u8>>, String> {
      let Some(mut file) = open_regular_file_opt(path, label)? else { return Ok(None); };
      let mut raw = Vec::new();
      file.read_to_end(&mut raw)...
  ```
  ```rust
  // src/notebook.rs — repair_cross_file_conflicts:
  struct LoadedSource { path: PathBuf, kind: FileKind, raw: Vec<u8>, nb: Notebook }
  // Loads ALL 256 shards + wal.nb simultaneously (raw + BTreeMap), THEN builds:
  let mut per_oid: BTreeMap<GitOid, Vec<(usize, ObjKind, B3Digest, bool)>> = BTreeMap::new();
  ```
- **Attacker Model & Trigger:**
  1. **Sparse-file OOM before header validation:** Although `Notebook::load` documents *"validates exact binary length against record counts before allocating"*, it calls `read_regular_bytes_opt` (`read_to_end`) *before* inspecting the 32-byte `GBNB` header. Dropping a 0-disk-byte sparse file (`truncate -s 50G 00.nb` or `wal.nb`) into a Notebook directory causes immediate OOM abort before magic/header checks ever execute.
  2. **~7× memory amplification during `doctor --repair`:** `repair_cross_file_conflicts` runs unconditionally on every `git bolt doctor --repair`. It holds every shard's `raw: Vec<u8>` AND parsed `BTreeMap` simultaneously in `sources`, and then builds `per_oid` with a separate heap-allocated `Vec` per OID across the entire Notebook. On a legitimate 10–20M entry global Notebook (~530 MB–1.1 GB on disk), this consumes **~3.5–7.3 GB of RAM**, causing OOM on 4–8 GB laptops/CI runners/WSL2 VMs right when the user needs repair.
- **Impact:** **Single command / Notebook recovery DoS** — OOM crash on crafted sparse files or large legitimate global Notebooks during `doctor --repair`.
- **Fix Nuances & Design Trade-offs:**
  - In `Notebook::load` (and `wal::load_wal_opt`), read the fixed-size header first from the `File`, validate magic/version/flags/profile and `fstat.len() == expected_len` *before* allocating `Vec::with_capacity(file_len)` (and cap legacy `.tsv` / `wal.nb` sizes generously, e.g., 256 MiB / 64 MiB).
  - In `repair_cross_file_conflicts`, drop `raw: Vec<u8>` from `LoadedSource` (re-read `raw` only for the tiny set of files that actually have conflicts under `.notebook.lock`), and check `.nb` shards one prefix byte at a time against `wal.nb` + `.tsv` (while validating that OIDs in `<xx>.nb` start with `0xXX`), cutting peak memory by >95%.

---

#### `A06-07` — Medium — `Sabotage`
**False Conflict Alarms & Silent Record Deletion in `salvage_wal` / `salvage_binary` for Legitimate Legacy-H1-to-H3 Promotions**

- **Location:**
  - `src/notebook/wal.rs`: `salvage_wal` vs. `ingest_wal_record`
  - `src/notebook.rs`: `Notebook::salvage_binary` vs. `Notebook::overlay_from`
  ```rust
  // src/notebook/wal.rs — salvage_wal (same in Notebook::salvage_binary):
  } else if let Some(&(prev_kind, prev_b3)) = nb.entries.get(&oid) {
      if (prev_kind, prev_b3) != (kind, b3) {
          // Missing symmetric canonical-over-legacy check present in ingest_wal_record & overlay_from!
  ```
- **Attacker Model & Trigger:**
  `parse_wal` (`ingest_wal_record`) and `overlay_from` explicitly allow a legacy H1 commit entry (kind byte `4`, digest `H1`) and a canonical H3 commit entry (kind byte `3`, digest `H3`) for the same `GitOid` to coexist and promote cleanly. Both `salvage_wal` and `salvage_binary` omit this check. If a `wal.nb` containing such a promoted commit suffers a trailing torn write and the user runs `git bolt doctor --repair`:
  - Under `RepairMode::Strict`, repair is **falsely refused with `RefusedConflict`** (false tampering/collision alarm), leaving the Notebook broken.
  - Under `RepairMode::SetAsideConflicts`, `doctor --repair` **deletes the legitimate commit record from the active WAL** and records a false conflict watch note in `evidence/`.
- **Impact:** **Global user Notebook** — false conflict alarms and unintended deletion of valid observations during repair for users with legacy H1 entries.
- **Fix Nuances & Design Trade-offs:**
  - Mirror the exact symmetric canonical-over-legacy logic from `ingest_wal_record` / `overlay_from` inside `salvage_wal` and `salvage_binary`. Zero trade-off / purely aligns salvage with strict parsing.

---

#### `A06-08` — Medium — `Bypass` / `DoS-Disk-Lock`
**Windows Unprivileged NTFS Junction Bypass of `refuse_symlink` & Unix FIFO/Symlink Open Races in `fsutil.rs`**

- **Location:**
  - `src/fsutil.rs`: `refuse_symlink`, `open_regular_file_inner`, `FileLock::acquire`, `atomic_write_new_file_inner`
  - `src/notebook.rs`: `check_notebook_writable`, `notebook_files`, `Notebook::load_dir`
  ```rust
  // src/fsutil.rs — refuse_symlink:
  pub(crate) fn refuse_symlink(path: &Path) -> Result<(), String> {
      if let Ok(meta) = fs::symlink_metadata(path) {
          if meta.file_type().is_symlink() {
              return Err(...);
          }
      }
      Ok(())
  }
  ```
- **Attacker Model & Trigger:**
  1. **Windows NTFS Junction bypass (`mklink /J`):** On Windows, Rust's `FileType::is_symlink()` returns `false` (and `is_dir()` returns `true`) for **NTFS directory junctions** (`IO_REPARSE_TAG_MOUNT_POINT`), which any unprivileged user or malicious repo script can create without Administrator rights. Consequently, `refuse_symlink` and all `is_dir()` checks silently follow NTFS junctions, redirecting Notebook reads, temp-file creation (`check_notebook_writable`), lockfiles, shard writes, and `sweep_orphan_tmp_files_locked` deletions into arbitrary target directories.
  2. **Unix `File::open` TOCTOU without `O_NOFOLLOW | O_NONBLOCK`:**
     - In `open_regular_file_inner`, swapping a regular file with a **FIFO** between `symlink_metadata` and `File::open` (`O_RDONLY`) **blocks the process indefinitely** before `fmeta.file_type().is_file()` can reject it.
     - In `FileLock::acquire`, `opts.open(&lock_path)` uses `create(true)` without `O_NOFOLLOW` and without `(dev, ino)` verification against `lstat`, allowing a symlink swap race in shared/untrusted directories to follow a symlink on open/create.
  3. **Ancestor/parent symlinks:** `atomic_write_new_file_inner` checks `refuse_symlink(path)` but not `parent`, and `check_notebook_writable` follows symlinks via `fs::metadata(cur)` when walking up ancestors.
- **Impact:** **Local filesystem isolation / DoS** — unprivileged directory redirection on Windows via NTFS junctions; indefinite hang (FIFO) or lockfile symlink race on Unix in untrusted directories.
- **Fix Nuances & Design Trade-offs:**
  - **Windows:** Reject `FILE_ATTRIBUTE_REPARSE_POINT` (`meta.file_attributes() & 0x0400 != 0`) on git-bolt's own Notebook directory and leaf files (or specifically check reparse tags for `IO_REPARSE_TAG_SYMLINK` and `IO_REPARSE_TAG_MOUNT_POINT` so enterprise OneDrive/Cloud Files placeholder reparse points on ancestor user-profile directories are not disrupted).
  - **Unix:** Pass `O_NOFOLLOW | O_NONBLOCK` when opening regular files in `open_regular_file_inner` and `O_NOFOLLOW` + `(dev, ino)` check in `FileLock::acquire`. (`O_NONBLOCK` is a no-op for regular file reads on POSIX while preventing FIFO open hangs.)

---

#### `A06-09` — Low — `DoS-CPU` / `Sabotage`
**`find_commits_by_b3_range` & `load_dir` Read `.nb` Shards Before `wal.nb` (Compaction Miss Race) & Full-Notebook Scan Per Lookup**

- **Location:** `src/notebook.rs`, `Notebook::find_commits_by_b3_range` and `Notebook::load_dir`
  ```rust
  // find_commits_by_b3_range:
  for file in notebook_files(path)... { /* reads & BLAKE3-hashes ALL 256 shards */ }
  if !Self::is_single_file_path(path) {
      for pair in wal::find_commits_in_wal(path, fmt, lo, hi)? {
          if !found.contains(&pair) { found.push(pair); } // O(|WAL| * |found|)
      }
  }
  ```
- **Attacker Model & Trigger:**
  1. **Concurrent compaction miss race:** Unlike `count_entries_header_fast` (which explicitly loads `wal.nb` *before* enumerating `.nb` shards so concurrent compaction cannot drop entries), both `find_commits_by_b3_range` and `load_dir` read `.nb` shards *first* and `wal.nb` *last*. If a concurrent writer compacts `wal.nb` into `00.nb` and unlinks `wal.nb` while the reader is scanning `50.nb..ff.nb`, entries moved into `00.nb` are silently missed (false-negative lookup or under-reported `doctor` count).
  2. **Lookup amplification:** Every fallback `b3:` range lookup when `refs/bolt/index` is absent hashes and validates the entire global Notebook across all 256 shards (and uses linear `found.contains(&pair)` for WAL deduplication).
- **Impact:** **Single command** — transient false-negative `b3:` resolution under concurrent compaction, and O(K × Notebook_size) CPU when resolving K unindexed `b3:` references.
- **Fix Nuances & Design Trade-offs:**
  - Load `wal.nb` *before* enumerating `.nb` shards in both `load_dir` and `find_commits_by_b3_range` (matching `count_entries_header_fast`), and deduplicate `found` with a `BTreeSet` when merging WAL hits. Zero downside.