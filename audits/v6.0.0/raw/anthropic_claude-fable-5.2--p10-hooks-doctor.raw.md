# Audit of partition p10-hooks-doctor (`src/hooks/mod.rs`, `events.rs`, `doctor.rs`)

**Verdict: FIX_FIRST.** I found no Critical or High defect and no fail-open in `reference-transaction` verification itself. There are five Medium and seven Low findings, concentrated in `doctor --json`, `bolt.ignorePaths` validation, and the `bolt.missing` exemption.

This was a read-only review of the three files supplied; nothing was compiled or run. Where a finding depends on code outside the partition (`notebook.rs`, `chain/*`, `git.rs`, `main.rs`), I say so.

---

## Medium

### P10-01 — `doctor --json` code table is out of sync with the codes `diagnose` emits

**Location:** `src/hooks/doctor.rs`, `doctor_code_meta` versus the `push(...)` calls in `diagnose`.

```rust
push("git.native_hooks", CheckLevel::Fail, ...)        // meta only knows "git.version"
push("hooks.review" | "hooks.off" | "hooks.verify" | "hooks.stamp", ...)  // meta only knows "hook.mode"
push("notebook.pre_b31", CheckLevel::Warn, ...)        // not in meta
push("repository.partial", ...), push("repository.unavailable", ...)      // not in meta
...
_ => ("Diagnostic check", None),
```

**Failure mode:**
1. On Git older than 2.54, `doctor --json` emits `{"code":"git.native_hooks","level":"FAIL","summary":"Diagnostic check","remediation":null}`. The JSON deliberately omits the human message, so the only FAIL has no explanation or fix.
2. The same generic entry is produced for the pre-`b31` notice (`notebook.pre_b31`), for partial clones, and for every `hooks.review` case (edited command, `enabled=false`, mixed scope).
3. `push("policy.ignore_paths", CheckLevel::Warn, ...)` on a read failure yields the summary "Global/system bolt.ignorePaths exclusions are active", which is the opposite of what happened.
4. `git.version`, `hook.mode`, `head.unborn` and `head.unavailable` are in the table but never emitted.

**Fix:**
- Add entries for every emitted code, and make `policy.ignore_paths` level-sensitive.
- Remove the dead entries.
- Replace the `_ =>` fallback with a `debug_assert!(false)`.
- Add a unit test asserting that no code emitted by `diagnose` resolves to "Diagnostic check".

### P10-02 — `head.carrying` reports "verified" but nothing is verified

**Location:** `src/hooks/doctor.rs`, `doctor_code_meta` and `inspect_head_state`.

```rust
"head.carrying" => ("HEAD commit carries verified BLAKE3 commitment headers", None),
...
Ok((p, records)) => HeadState::Commit { oid: commit_oid, carrying: is_carrying_commit(&p, &records) },
```

**Failure mode:** `inspect_head_state` only parses headers; no digest is recomputed. A HEAD whose `bolt-links b31 ...` header is syntactically valid but wrong gets `{"code":"head.carrying","level":"PASS","summary":"...carries verified BLAKE3 commitment headers"}`. The comment on `status_report_json` in the same file states the opposite contract: "header presence only, never an integrity verdict".

**Fix:** Change the summary to "HEAD commit carries BLAKE3 commitment headers (presence only; not verified)". Consider level `INFO` rather than `PASS`.

### P10-03 — `bolt.missing=error` is bypassed for commits that arrive directly on `refs/heads/*` or `refs/notes/*`

**Location:** `src/hooks/events.rs`, `is_local_operational_ref` and `verify_single_ref_located`.

```rust
|| refname.starts_with("refs/heads/")
|| refname.starts_with("refs/notes/")
...
if !report.tip_carries_lines() && !is_local_ref { /* only here is bolt.missing enforced */ }
```

**Failure mode:** The doc comment assumes these refs are updated "locally without incoming remote commits". That is false for:
- `git pull <url> <branch>`, where FETCH_HEAD is not a ref transaction and the fast-forward lands on `refs/heads/*`;
- `git fetch origin main:main`;
- `git fetch origin 'refs/heads/*:refs/heads/*'`;
- `git fetch origin 'refs/notes/*:refs/notes/*'`.

In each case, plain foreign history is accepted in a non-bare repository with `bolt.missing=error`, with no warning. Carrying chains are still verified, so this is a missing-header policy bypass only.

**Fix:** For local operational refs, exempt the tip only if it is not newly introduced foreign history. For example, when the transaction also contains no remote-tracking update and `GIT_REFLOG_ACTION` starts with `pull` or `fetch`, apply the policy. At minimum, downgrade `Error` to an emitted warning for these refs instead of silence, and document the gap in `SPEC.md`.

### P10-04 — `bolt.ignorePaths` accepts `~`, `~/` and ancestors of the home directory

**Location:** `src/hooks/mod.rs`, `resolve_ignore_prefix`, used by `add_ignore_path` and `parse_ignore_paths_output`.

```rust
let expanded = if trimmed == "~" { home_dir_for_tilde()? } else if let Some(rest) = trimmed.strip_prefix("~/")... {
    ... home_dir_for_tilde()?.join(rel)      // rest == "" → $HOME
...
if !normalized.components().any(|c| matches!(c, Component::Normal(_))) { return None; }
```

**Failure mode:** `git bolt policy --ignore-path "~/"` (for example a truncated `~/tmp`, or an empty shell variable in `~/$SCRATCH`) passes validation. So do `~`, `/home`, `/Users` and `C:\Users`. Every repository the user owns then matches `canon_git_dir.starts_with(home)`, and all four hooks return `Ok(())` silently. The only signal is a per-repository WARN in `doctor`. The stated intent ("a typo can never silently disarm hooks across an entire filesystem"; `~//` is rejected in tests) is not met.

**Fix:** After normalisation, reject any prefix `p` for which `home.starts_with(&p)`, i.e. the home directory itself or any ancestor. Apply this both in `add_ignore_path` and at match time, classifying such entries as `invalid`.

### P10-05 — `doctor` stays `ok=true` and reports `hook.binary PASS` when the hook is neutralised or points at a foreign binary

**Location:** `src/hooks/doctor.rs`, `extract_hook_exe_path` and `diagnose`.

```rust
if let Some(rest) = cmd.trim().strip_prefix("[ -x ") { ... if tail.starts_with(" ] ||") { return Some(path); } }
...
Some(exe) if is_executable_file(Path::new(&exe)) => push("hook.binary", CheckLevel::Pass, ...)
...
OnboardingState::Review => push("hooks.review", CheckLevel::Warn, ...)
```

**Failure mode:**
1. The path is taken from the `[ -x '…' ]` guard, not from the `exec` target. A command `[ -x '/real/git-bolt' ] || {…}; exec /usr/bin/true` yields `hook.binary PASS`.
2. `hook.bolt-reference-transaction.command = /usr/bin/true` also passes, because any executable passes.
3. A stray `hook.bolt-reference-transaction.enabled = false` is detected only as `Review`, which is WARN.
4. In all three cases verification is off, yet `DoctorReport.ok == true`. Combined with P10-01, the JSON carries only "Diagnostic check".

**Fix:**
- Parse the `exec` target, and require the guard path to equal it.
- Emit `PASS` only when the target equals `current_exe_str()`; otherwise WARN or FAIL "hook does not invoke this git-bolt".
- When any `hook.bolt-*` key exists but the state is `Review` or `Partial`, emit `FAIL`, since the hooks are not confirmed to run.

---

## Low

### P10-06 — Exit-code masking in the stamping hooks

**Location:** `src/hooks/events.rs`, `stamp_head` and `run_post_merge_hook`.

```rust
let got = crate::chain::verify_commit_v3_frozen(repo, &ContextKeys::new(), &new_oid, true).ok().map(|f| f.digest);
if got != Some(exp) { Some(format!("frozen v3 b3:{} (stamped commit has {})", ..., "<unavailable>")) }
→ BoltError::stated_digest(...)
```
```rust
repo.read_object_oid(&head_oid).map_err(|e| BoltError::policy(e.message))?
```

**Failure mode:** On a ref pinned to a `v0` digest, any failure of the frozen verifier is discarded by `.ok()` and reported as exit `2` (stated-digest disagreement, "has <unavailable>"). That includes shallow or policy failures (exit 1), a damaged own file (exit 3) and a collision proof (exit 4). In post-merge, the read error is flattened to exit 1 the same way; I could not confirm from this partition whether that error carries a kind.

**Fix:** Use `match verify_commit_v3_frozen(..) { Err(e) => return Err(e.into()), Ok(f) if f.digest != exp => stated_digest, _ => {} }`. Convert the object-read error with the kind-preserving `From` rather than `BoltError::policy(e.message)`.

### P10-07 — Pre-`b31` Notebook notice has blind spots

**Location:** `src/hooks/doctor.rs`, `diagnose`, the `Ok(None)` notebook branch.

```rust
s.ends_with(".nb") || s.ends_with(".tsv")
```

**Failure mode:**
1. A 5.x Notebook whose records are still only in the `GBWF` v1 WAL has no `.nb` or `.tsv` file, so there is no notice. The user is told nothing before 7.0.0 drops that data. This depends on the WAL file name in `notebook/wal.rs`; please confirm.
2. The check sits only in the notebook-enabled branch. With `bolt.notebook=false` or `GIT_BOLT_NO_NOTEBOOK=1` the notice never appears, although the old data still exists.
3. `git bolt status` never shows it, and JSON drops it (P10-01).

**Fix:** Move the check outside the `match notebook_disabled_reason`, include the retired WAL file name or magic in the predicate, and add the code to `doctor_code_meta`.

### P10-08 — `resolve_ignore_prefix` folds `..` lexically, contradicting the rule stated in `match_ignored_path`

**Location:** `src/hooks/mod.rs`, `normalize_lexical`, `resolve_ignore_prefix`, `canonicalize_safe_ignore_prefix`.

**Failure mode:**
- An entry `/srv/build/current/../scratch`, where `current` is a symlink, is folded to `/srv/build/scratch`. That is a different directory from the one the OS resolves, so a different tree is ignored.
- The symlink `current` is never inspected by `canonicalize_safe_ignore_prefix`.
- Separately, the `meta.uid() != 0` exemption makes the symlink refusal a no-op when git-bolt runs as root (CI containers); the unit test acknowledges this.

**Fix:** Reject entries containing `Component::ParentDir` outright; a typed error is better than guessing. As root, refuse all symlinked prefixes except an allow-list (`/tmp`, `/var`, `/etc` on macOS), or compare ownership against the parent directory's owner.

### P10-09 — WAL read errors are rendered as a clean PASS

**Location:** `src/hooks/doctor.rs`, `diagnose` and `status_report`.

```rust
let (wal_entries, wal_limit) = crate::notebook::wal_stats_at(&nb_path).unwrap_or((0, 4096));
push("notebook.stats", CheckLevel::Pass, ...)
```
```rust
_ => format!("{} ({n} entries)", nb_path.display()),   // Err(_) swallowed
```

**Failure mode:** If `wal_stats_at` fails (unreadable or torn `GBWF` v2, or a retired v1 file) while `count_entries_at` succeeds, doctor prints `PASS notebook: N entries (WAL: 0/4096)`. This matters only if `count_entries_at` does not itself replay the WAL; confirm in `notebook.rs`.

**Fix:** On `Err(e)`, push `notebook.integrity` as FAIL or WARN with `e`. In `status`, print `WAL unreadable`.

### P10-10 — Unset `bolt.notebook` is treated inconsistently, and "read-only" doctor probes for writability

**Location:** `src/hooks/doctor.rs`, `notebook_disabled_reason` (`Some(true) | None => Ok(None)`) versus `bolt_notebook_enabled` (default `false`).

**Failure mode:**
1. With the key unset (zero-hook mode), `status` prints an active notebook line while `status --json` prints `"notebook":false`.
2. `doctor`, documented as "Read-only environment diagnostics", takes the enabled branch and calls `check_notebook_writable(&nb_path)`. The comment in the disabled branch ("without creating files or testing writability") implies this creates files. `doctor_report()` takes no read-only parameter, so a global `--read-only` cannot suppress it.

**Fix:** Derive both outputs from one tri-state (`hook-recording` / `available` / `disabled`). Skip the writability probe unless hook recording is on, or thread a `read_only` flag through and use a non-creating check.

### P10-11 — The hook command pins the canonicalised executable path

**Location:** `src/hooks/mod.rs`, `current_exe_str` (`fs::canonicalize(&exe).unwrap_or(exe)`).

**Failure mode:** With a Homebrew, Nix or other symlink-farm install, the stored path is the versioned store path (for example `/opt/homebrew/Cellar/git-bolt/6.0.0/bin/git-bolt`). After an upgrade or garbage collection, `[ -x … ]` fails and every ref-updating Git command in every repository is blocked (global scope) until the user runs the printed `git config --remove-section`. This fails closed, but it is a predictable self-inflicted outage on each upgrade.

**Fix:** Prefer the non-canonical `current_exe()` path when it is absolute and executable. Strip only the Windows verbatim prefix. Make `doctor` accept either form.

### P10-12 — `doctor` unconditionally executes `/usr/bin/git` on Unix

**Location:** `src/hooks/doctor.rs`, `diagnose`, the `#[cfg(unix)]` IDE check (`supports_native_config_hooks(sys_git)`, `git_version_line(sys_git)`).

**Failure mode:** On macOS without the Command Line Tools, `/usr/bin/git` is the `xcrun` shim. `is_executable_file` is true, so doctor runs it. That triggers the "install developer tools" GUI prompt and can block, even though the user's real Git is elsewhere.

**Fix:** On macOS, skip the check unless `xcode-select -p` succeeds, or only stat the file and report without executing it.

---

## Checked and found sound

- **Retry loop:** `verify_ref_batch` (`for reuse in [true, false]`) fails closed on every `continue` path.
- **Stamp CAS:** `stamp_head` uses `update-ref --no-deref <ref> <new> <old>`.
- **Transaction parsing:** `parse_ref_transaction_lines` is strict on spaces and rejects mixed OID lengths.
- **Phase handling:** unknown `reference-transaction` phases are rejected.
- **Scope filtering:** `parse_ignore_paths_output` matches Git's `scope\0value\0` framing and ignores local, worktree and command scopes.
- **Shell quoting:** `hook_command_for` passes the path as a `printf` argument and single-quotes it correctly.
- **Inventory framing:** `parse_hook_inventory` handles valueless keys, duplicates and mixed scopes.

## Outside this partition — please confirm

- **`git.rs`:** `repo.symref_chain_targets(s, …)` receives an attacker-influenced symref target from hook stdin. Confirm it uses `--` or validates a `refs/` prefix.
- **`migrate`:** If it leaves the frozen 5.x Notebook in place, the `notebook.pre_b31` WARN can never be cleared. It would need a "migrated" marker.