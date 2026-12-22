# Audit of `git-bolt 6.0.0`: `src/hooks/events.rs` and `src/main.rs`

**Verdict: FIX_FIRST.** I found no confirmed way to forge a passing verification in these two files. The blockers are a probable v0/v1 nibble mislabel on `index` output (finding 1), three `git bolt migrate` gaps (findings 2–4), and two CLI regressions from the `v3` → `b31` rename (findings 5–6).

Only these two files were provided, so findings that depend on unseen modules are marked **[confirm]**. Nothing was compiled or run. The paste has no line numbers, so `≈L` values are estimates; the function name and quoted code are the reliable anchors.

## HIGH

**1. `index lookup` / `index fetch` print the digest through an untyped encoder, so the version nibble is probably lost [confirm in `base32.rs`]**
- **Where:** `src/main.rs`, `cmd_index_lookup` (≈L1675) and `cmd_index_fetch` (≈L1752, ≈L1760): `git_bolt::base32::to_crockford_32(&res.digest)`.
- **Problem:** Every other output site uses a typed `B31Digest`/`H3Digest::to_crockford()`. This one encodes a raw 32-byte value. If `to_crockford_32` is the plain 5.x encoder (zero pad bits), char #52 comes out as `0`/`g`, which marks a b31 digest from a GBIX v3 index as frozen v0.
- **Trigger:** Run `git bolt index lookup <prefix> --json`, then feed the `"b3"` value to `git bolt verify history --expect b3:<that>`. `decode_b3_commit_pin` returns `H3`, the frozen verifier runs, and the result is "frozen v3 digest mismatch" with exit 2. `capture_with_default_sink` then saves evidence for a false alarm. `index fetch` similarly prints an ID whose last character differs from what the user typed.
- **Fix:** Make `LookupResult`/`FetchResult.digest` a `B31Digest` (or carry the profile) and print with `.to_crockford()`. Make the raw encoder `pub(crate)`. Add a test that `index lookup --json | verify history --expect` round-trips.

## MEDIUM

**2. `git bolt migrate` does not report pre-b31 tags, although its help says it does**
- **Where:** `src/main.rs`, `subcommand_help("migrate")` (≈L103) versus `cmd_migrate` (≈L1225–1305).
- **Problem:** Help promises to "report any `.bolt/pins.lock` (v2/v3), `refs/bolt/index` (v2), or pre-b31 tags to upgrade". The code never enumerates tags. A user with `+b3-<52>` v0 or `+blake3-<64>` tags gets a clean report and finds out at 7.0.
- **Fix:** Scan `refs/tags/*` for ref-name pins that decode as `H3`/`LegacyH1` and for v0 `Bolt-Tree`/`Bolt-Commit` trailers; print one action line per tag. Otherwise remove the claim.

**3. `migrate` discards legacy commit records without checking them against the repositories it scans**
- **Where:** `cmd_migrate` (≈L1247–1262, ≈L1272).
- **Problem:** Only blob/tree rows are merged. Commit rows are counted and left behind, and each repo is then scanned straight into `notebook/b31/` on first sight. A commit whose bytes changed since the 5.x observation is recorded as good, so the upgrade resets commit-level history.
- **Related:** The hook path already computes legacy digests (`computed_legacy_h1_commits`, "legacy commit rows for on-sight promotion").
- **Fix:** For each legacy commit row whose OID exists in a scanned repo, recompute the legacy digest and compare before writing the b31 row. Alternatively import the rows as un-upgraded legacy rows. Fail with exit 2 and evidence on disagreement.

**4. `migrate --from <missing or unreadable path>` succeeds silently**
- **Where:** `cmd_migrate` (≈L1243): `if legacy_path.exists() { … } else { (Notebook::default(), 0) }`.
- **Problem:** `Path::exists()` returns false for typos, permission errors and dangling symlinks. The command prints "no pre-b31 Notebook records found" and exits 0.
- **Fix:** Use `symlink_metadata`. Treat `NotFound` as empty only for the default path; an explicit `--from` that is missing, or any other error, should fail with exit 3.
- **Also:** Reject `--from` equal to or inside `--notebook`. Nothing currently stops the "old Notebook left untouched" promise being broken that way.

**5. `git bolt verify --strict-b31` is rejected as an unknown option**
- **Where:** `cmd_verify_all` (≈L598): `"--expect" | "--strict" | "--strict-v3" | "--verify-submodules" | "--all-refs"`.
- **Problem:** The removed `--strict-v3` is still forwarded to history mode, but its replacement was not added. `git bolt verify --strict` works; `git bolt verify --strict-b31` and `git bolt verify --strict-b31 HEAD` fail. It only works when a revision comes first.
- **Fix:** Add `"--strict-b31"` to that arm.

**6. `--expect b31:<52>` is advertised but not accepted**
- **Where:** Help for `verify` and `verify history` (≈L70, ≈L112) and the usage error in `cmd_verify_history` (≈L800) say `--expect <b31:52|b3:52|blake3:64>`. The parser (≈L748–785) strips only `blake3:` and `b3:`.
- **Problem:** `b31:<52>` reaches `decode_b3_commit_pin` as a 56-character string and fails. It also contradicts the release rule that the user-facing form stays `b3:<52>`, and the `check` help that lists only `b3:52`.
- **Fix:** Remove `b31:52` from the three strings (preferred). Otherwise accept `b31:` and require the decoded nibble to be 1.

**7. `bolt.missing` is not enforced for `refs/heads/*` in non-bare repositories, even when commits arrive from outside**
- **Where:** `src/hooks/events.rs`, `is_local_operational_ref` (≈L181–193), used in `verify_single_ref_located` (≈L226).
- **Problem:** The exemption assumes these refs are only updated locally. Three cases bring remote commits in without that being true:
  - `git push` into a non-bare repo (including `receive.denyCurrentBranch=updateInstead`);
  - `git fetch origin x:refs/heads/x`;
  - `git pull <url> <branch>`, where only `FETCH_HEAD` is written and no remote-tracking ref is checked.
- **Effect:** All three bypass `bolt.missing=error|warn`. `refs/notes/*` has the same gap.
- **Fix:** Apply the exemption only when the new tip is not incoming (for example, skip it when `GIT_PUSH_OPTION_COUNT` or the receive-pack quarantine environment is present, or when the tip is absent from the pre-transaction object set). At minimum, document the hole.

**8. `git bolt fetch` leaves unverified refs live while it verifies, and its rollback is incomplete**
- **Where:** `src/main.rs`, `cmd_fetch` (≈L1120–1165) and `FetchSnapshot` (≈L1000–1090).
- **Exposure window:** The fetch runs with `GIT_BOLT_SKIP_HOOK=1`, then the whole repository is scanned. Until that finishes, the new refs are visible to concurrent `merge`/`checkout`, IDE auto-pull and background maintenance.
- **Pruned branches:** In a non-bare repo, a local branch deleted by `--prune` under a `refs/heads/*:refs/heads/*` refspec has `cur == None`, so it is never restored. It is only reported as "changed and were not overwritten".
- **Symbolic refs:** `for_each_direct_ref_oid` skips symrefs, so `refs/remotes/<r>/HEAD` created or retargeted by the fetch is not rolled back.
- **Fix:** Fetch into a private namespace (`refs/bolt/incoming/*` via rewritten refspecs, or `--dry-run` plus quarantine), verify, then promote in one transaction. Short of that, snapshot symrefs and restore a pruned work ref when the pre-fetch OID still exists.

**9. `git bolt verify` and `git bolt fetch` count anchored tags without checking signatures, and the OK line does not say so**
- **Where:** `verify_tags_then_scan` (≈L232), `cmd_verify_all`, `cmd_fetch`. `verify_sig` defaults to false here.
- **Problem:** `tag --verify` and `--verify-all` default to checking signatures and print "(unsigned allowed, signatures not checked)" when told not to. `verify: OK (…; N anchored tag(s))` prints no such note, and an unsigned annotated tag with matching trailers counts.
- **Fix:** Default to checking signatures, or append "signatures not checked" to the summary.

**10. `migrate` and `scan` record to the Notebook without verifying anchor tags first**
- **Where:** `cmd_migrate` (≈L1272) and `cmd_scan` (≈L905) call `scan_repo_to_path` directly.
- **Problem:** `verify_tags_then_scan` says tags must "always" be verified before recording so rejected objects never enter the Notebook. These two paths skip that, and `migrate` is where the whole b31 Notebook is first populated.
- **Fix:** Route both through `verify_tags_then_scan`.

**11. Shallow handling is inconsistent across entry points [confirm in `anchor.rs` / `chain.rs`]**
- **Tag verification:** `git bolt verify tag` uses `allow_shallow: !no_shallow`, so shallow is allowed by default (≈L700). `git bolt tag --verify` and `--verify-all` hard-code `allow_shallow: false` (≈L1560, ≈L1567). If shallow mode falls back to tree-only checking, `verify tag` is a silent downgrade.
- **Frozen v3 ID:** `cmd_id --profile v3` calls `verify_commit_v3_frozen(.., true)` and prints the digest unconditionally (≈L500). The `h1` and b31 paths refuse on incomplete history.
- **Fix:** Use one default, and refuse to print an ID from truncated ancestry.

## LOW

**12. `migrate` looks for `pins.lock` in the wrong place for explicit repo arguments**
- **Where:** ≈L1278: `repo_opt.clone().unwrap_or_else(repo_worktree_root)`.
- **Problem:** The CLI path is used as the root, not the repo's worktree. A subdirectory or `.git` path means no "run `git bolt lock`" action is printed.
- **Also:** The header test misses CRLF files and silently skips unreadable ones; `!starts_with(v4)` is redundant.
- **Fix:** Use `repo.work_tree()`.

**13. `migrate` prints notes that never clear, and may miscount records**
- The `refs/bolt/index` note prints whenever the ref exists, without reading the GBIX version (`let _ = idx_oid;` is dead code).
- The "N pre-b31 commit record(s)… re-run migrate" note prints on every run.
- `legacy_commits = len − blob/tree` counts any tag-kind rows as commits.

**14. `migrate` assumes legacy blob/tree Notebook digests are bit-identical to b31 ones [confirm]**
- **Where:** `merge_and_save_locked(&target_path, &blob_tree_obs, false)` (≈L1254).
- **Risk:** The chain module has three distinct tree-digest functions (h1, v3, b31). If Notebook tree rows are profile-dependent, every migrated tree will later be flagged as "record disagrees with bytes".
- **Fix:** Add a known-answer test.

**15. A user-reachable `unreachable!()`**
- **Where:** `cmd_verify_history` (≈L783): `CommitDigestPin::LegacyH1(_) => unreachable!()`.
- **Trigger:** `--expect b3:<64-hex>`, if `decode_b3_commit_pin` ever accepts 64-hex.
- **Fix:** Return a policy error.

**16. `stamp_head` reports frozen-verifier errors as a digest mismatch**
- **Where:** `events.rs` ≈L45: `.ok().map(|f| f.digest)`.
- **Problem:** I/O, shallow and malformed-object errors all become "`<unavailable>`" and are raised as `stated_digest` (exit 2, "bytes disagree").
- **Fix:** Propagate anything that is not a mismatch as a policy error.

**17. `println!` / `eprintln!` panic on a broken pipe (exit 101, not a documented code)**
- **Where:** All CLI output except the JSON path in `cmd_verify_history`; also `print_warning` in the `reference-transaction` hook (`events.rs` ≈L262).
- **Trigger:** A `bolt.missing=warn` warning with a closed stderr pipe aborts the ref transaction.
- **Fix:** Use best-effort writers like `write_stderr_best_effort` everywhere.

**18. `--json` output is written before the strict checks**
- **Where:** `cmd_verify_history` (≈L820–850).
- **Problem:** `--strict` / `--strict-b31` failures exit 1 after printing JSON that carries no strict-failure field.
- **Fix:** Add `"strict_ok": false`, or evaluate strict before emitting.

**19. Minor**
- `head_on_remote` and the fetch-restore error strings embed git stderr without `sanitize_for_tty`.
- `cmd_fetch` drops `--` before invoking git, so a dash-leading remote or refspec cannot be protected.
- `cmd_tag` parses `--verify-sig` but it has no effect.
- Doc comments in `events.rs` still mention only `+blake3-` pins.

## Checked and found sound

- **`FetchSnapshot::restore` script framing:** The NUL-delimited `update`/`create`/`delete` records have the new and old OIDs in the right order and use compare-and-swap; deletions run before upserts to avoid directory/file conflicts.
- **Reference-transaction parsing:** Strict on spaces, hex and format; rejects mixed SHA-1/SHA-256 and compares against the repository storage format, which is the correct behaviour under `extensions.compatObjectFormat`.
- **Skipping `old == new` updates:** Not exploitable, because Git has already checked the old value under lock by the `prepared` phase.
- **`stamp_head` update:** Uses compare-and-swap on the old HEAD OID with `--no-deref`.
- **Batch retry loop in `verify_ref_batch`:** Fails closed after the second pass.