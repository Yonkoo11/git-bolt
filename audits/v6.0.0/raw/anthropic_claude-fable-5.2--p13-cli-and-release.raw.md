# Audit of `git-bolt` v6.0.0, partition p13-cli-and-release

**Verdict: FIX_FIRST.** I found no Critical defect in this partition, but one finding (P13-01) could be a High-severity version-nibble conflation and must be confirmed against `src/base32.rs` before release. Nothing here was compiled or run; every finding is from reading the three files supplied, and where a finding depends on a module outside this partition I say so.

`install.sh` has no concrete defects. The release workflow fails closed where it matters; only hardening notes apply (P13-10).

## Findings

### P13-01 — High if confirmed: index output may print b31 digests as v0 strings
**Location:** `src/main.rs`, `cmd_index_lookup` and `cmd_index_fetch`:
```rust
index_json_str(&git_bolt::base32::to_crockford_32(&res.digest)),
...
let b3_str = format!("b3:{}", git_bolt::base32::to_crockford_32(&res.digest));
```
**Failure mode:** Every other digest print in this file goes through a typed encoder (`B31Digest::to_crockford()`, `H3Digest::to_crockford()`), which is what sets the char #52 version nibble. These three call sites use a raw 32-byte encoder instead. If `to_crockford_32` is the unversioned 256-bit-plus-zero-pad encoder carried over from 5.x, then:
1. `git bolt index fetch origin <b31-id>` prints `OK … (b3:<…0|g>, …)` for a GBIX v3 (b31) digest.
2. The user copies that string into `--expect`, a tag, or a pin.
3. `decode_b3_commit_pin` classifies it as frozen v3 (`H3`), so it either mismatches (false exit 2) or is treated as a v0 claim.

That is exactly the v1/v0 conflation the release forbids. I could not see `src/base32.rs`, so this is unconfirmed.

**Fix:** Print through the typed b31 encoder (for example `B31Digest::from(res.digest).to_crockford()`), or make `IndexLookup.digest` a `B31Digest`. Add a test that `index lookup --json` output round-trips through `decode_b3_commit_pin` as `CommitDigestPin::B31`.

### P13-02 — Medium: frozen-v3 `--expect` flattens every non-mismatch error to exit 1
**Location:** `src/main.rs`, `cmd_verify_history`:
```rust
Err(e) => {
    report.status = if e.kind == git_bolt::chain::ChainErrorKind::Mismatch {
        CommitmentStatus::DigestMismatch { message: e.message }
    } else {
        CommitmentStatus::Malformed { message: e.message }
    };
}
```
**Failure mode:** `git bolt verify history --expect b3:<v0>` hits a `ChainError` from `verify_commit_v3_frozen` that is not `Mismatch`. It becomes `Malformed`, which `check_commitment_status` turns into `BoltError::policy` (exit 1). `cmd_id --profile v3` handles the same error with `BoltError::from(e)`, which keeps the typed class. So the same underlying failure can exit differently depending on the command, and any exit-3 or exit-4 class the conversion carries is masked as exit 1 here.

**Fix:** Do not route frozen-verifier errors through `CommitmentStatus`. Keep `Ok(frozen) if frozen.digest != exp_v3` as the only synthetic `DigestMismatch`. For `Err(e)`, emit the JSON report if requested, then return `capture_with_default_sink(BoltError::from(e), …)`.

### P13-03 — Medium: `migrate` under-reports pre-b31 artifacts and swallows inspection errors
**Location:** `src/main.rs`, `cmd_migrate`:
```rust
match git_bolt::hex::extract_digest_pin_from_refname(&refname) { … Ok(None) | Err(_) => {} }
...
Ok(None) | Err(_) => {}            // inspect_index_version
...
if lock_path.is_file() && let Ok(text) = fs::read_to_string(&lock_path)
```
**Failure mode:**
1. The default `git bolt tag <name>` creates an anchor tag whose digest is only in the `Bolt-Tree`/`Bolt-Commit` trailers; `--digest-name` is opt-in. The inventory only parses refnames, so a 5.x repo full of default anchor tags reports no pre-b31 tags.
2. Tag names with a reserved nibble or malformed suffix (`Err(_)`) are dropped silently.
3. An unreadable `refs/bolt/index`, an unreadable or non-UTF-8 `pins.lock`, and a failed `for_each_ref_oid` all print nothing.

The user sees a clean report and moves to 7.0.0, where the read bridge is gone.

**Fix:** Inspect annotated tag trailers as well as refnames, classifying by nibble. Print an explicit `could not inspect <thing>: <err>` line for every `Err`, and count reserved-nibble or malformed names separately. Exit non-zero if any inspection failed.

### P13-04 — Medium: `git bolt fetch` leaves unverified refs if interrupted
**Location:** `src/main.rs`, `cmd_fetch`:
```rust
.env("GIT_BOLT_SKIP_HOOK", "1").args(["fetch", "--no-recurse-submodules"])
…
match verify_tags_then_scan(&mut repo, &path, verify_sig, true, read_only) { Err(err) => { … snapshot.restore(&repo) …
```
**Failure mode:** The comment says "no post-fetch error can bypass verification or rollback". That holds for returned errors only.
1. The user has `git bolt enable` active (the reference-transaction hook normally rejects before refs commit).
2. `git bolt fetch` suppresses that hook, and stock Git commits the refs.
3. Ctrl-C, SIGTERM, an OOM kill or a panic arrives during the fetch or the scan.
4. The process dies with refs updated, nothing verified, nothing rolled back, and no marker on disk.

In that window the wrapper is weaker than plain `git fetch` with the hook installed.

**Fix:** Before spawning fetch, durably write the snapshot (refs, `FETCH_HEAD`, `shallow`) to `$GIT_DIR/bolt/fetch-pending`. Delete it only after verification succeeds or `restore` completes. On the next `git bolt` invocation, hook run or `doctor`, detect the marker and either roll back or fail with exit 1 until resolved.

### P13-05 — Low/Medium: exit-code misclassification in `doctor` and `migrate`
**Location:** `src/main.rs`, `cmd_doctor` and `cmd_migrate`:
```rust
return if ok { Ok(()) } else { Err(BoltError::policy("doctor found one or more problems")) };
…
Err(e) => return Err(BoltError::own_files(format!("legacy Notebook path {}: {e}", …)))
```
**Failure mode:**
- `doctor`, `doctor --json` and `doctor --repair` return exit 1 for everything. That includes a checksum-corrupt GBNB shard that `--repair` refused (should be 3) and a Git ID under two records (should be 2).
- `migrate --from /typo` returns exit 3 ("damaged own file") for what is a usage error.

**Fix:** Have `doctor_report` and `doctor_repair` return the worst typed class and map it (3 over 2 over 1). In `migrate`, map `NotFound` on an explicit `--from` to `BoltError::policy`.

### P13-06 — Low: `--json --strict` prints a passing report, then exits 1
**Location:** `src/main.rs`, `cmd_verify_history`. `format_inspection_json` is written before the `strict`, `strict_b31`, `require_verified` and submodule checks.

**Failure mode:** `git bolt check --json --strict-b31` on an unstamped commit writes a JSON report with no trace of the strict failure, then exits 1. A consumer reading stdout only sees a pass.

**Fix:** Evaluate the strict checks first and include the result in the JSON (for example `"strict_ok":false,"strict_error":"…"`), or suppress the JSON when a strict check fails.

### P13-07 — Low: `println!` on a closed pipe exits 101
**Location:** every `println!`/`print!` in `src/main.rs`; only stderr and the history JSON path are guarded.

**Failure mode:** `git bolt verify | grep -q OK` under `pipefail`. `grep` exits after the first line, the following `note:` line hits EPIPE, Rust panics, and the exit code is 101, outside the documented 0–4 set, after a successful verification.

**Fix:** Route stdout through a helper like `write_stderr_best_effort` that treats `BrokenPipe` as success, or that maps to a typed code.

### P13-08 — Low: the two tag-verify entry points disagree on shallow clones
**Location:** `src/main.rs`. `cmd_verify_tag` uses `allow_shallow: !no_shallow`; `cmd_tag` (`--verify`, `--verify-all`) uses `allow_shallow: false`.

**Failure mode:** On a shallow clone, `git bolt tag --verify X` refuses (exit 1) while `git bolt verify tag X` can print an OK line for the same tag. Help presents them as equivalent.

**Fix:** Use one default (prefer fail-closed), with an explicit `--allow-shallow` on both.

### P13-09 — Low: dead clause in the `migrate` aliasing guard
**Location:** `src/main.rs`, `cmd_migrate`:
```rust
(l_can == t_can || t_can.starts_with(&l_can) && t_can == l_can || l_can.starts_with(&t_can))
```
**Failure mode:** The middle term reduces to `l_can == t_can`, so "target nested inside legacy" is never checked. The default layout needs `notebook/b31` inside `notebook/`, so I found no data-loss trigger in this file. Safety rests on `load_pre_b31_dir` not recursing and on the shard writer never touching 5.x names. The error text ("ancestor") does not match the logic.

**Fix:** State the intent explicitly: refuse equality, refuse legacy-inside-target, and allow target-inside-legacy only when the target is the immediate `b31` child. Add a test.

### P13-10 — Low: release workflow hardening
**Location:** `.github/workflows/release-artifacts.yml`.
- The build jobs' `actions/checkout` steps omit `persist-credentials: false`, then run `docker run -v "$PWD":/src …` and repo scripts. The token is read-only but sits in `.git/config` inside the container.
- `TAG` is spliced into `install.sh` by `tools/stamp_install.py` (not in this partition). The workflow does not check the tag's character set, and tag names may contain `'`.
- Nothing asserts that the crate version or the binary's `--version` output matches the tag.

**Fix:** Add `persist-credentials: false` to both build checkouts. In the stage job, assert the tag matches `^v[0-9]+\.[0-9]+\.[0-9]+(\+b3-[0-9a-z]{52})?$` and that the crate filename version equals the tag's semver.

## Not confirmable from this partition

These are worth a check by whoever holds the other modules:
- **`--expect b3:<v1>` on a partial history:** `cmd_verify_history` never checks that the b31 expectation was actually compared. If `inspect_revision_links` returns a non-failure status with `links.digest == None`, the command exits 0 without `--strict`. A cheap guard in `main.rs`: if `expected_b31.is_some()`, require `links.digest == expected_b31`.
- **`id --profile v3` and shallow history:** it hard-codes `allow_shallow = true` and prints `res.digest` unconditionally, unlike the b31 and h1 paths, which fail when the digest is unavailable. Confirm the frozen verifier errors at an unstamped shallow boundary.
- **Cross-profile Notebook merge:** `migrate` merges legacy blob and tree records into `notebook/b31/`. Confirm Notebook tree digests are profile-independent; if not, this produces false exit 2 or cross-profile conflation.