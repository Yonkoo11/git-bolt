# Audit: `git-bolt` v5.0.0, partition p07-hooks-doctor

**Result: 8 concrete defects — 0 Critical, 0 High, 2 Medium, 6 Low.**

This is a source review of the four files only; nothing was compiled or run. Callees in other partitions (`anchor.rs`, `chain/*`, `cache/*`, `notebook.rs`, `evidence.rs`, `git.rs`, `index.rs`) were treated as opaque. Findings that depend on their behaviour say so.

---

## P07-01 — Medium — `bolt.missing=error` is bypassed for fetched content landing on "local operational" refs

**Location:** `src/hooks/events.rs`, `is_local_operational_ref` and `verify_single_ref_located`

```rust
matches!(refname, "HEAD" | "AUTO_MERGE" | "refs/stash")
    || (refname.ends_with("_HEAD") && !refname.contains('/'))
    || refname.starts_with("refs/heads/")
    || refname.starts_with("refs/notes/")
    ...
if !report.tip_carries_lines() && !is_local_ref {   // whole policy block skipped
```

The doc comment assumes these refs are updated "locally without incoming remote commits". That does not hold in a non-bare repo.

**Failure mode:**
1. `git config bolt.missing error` in a non-bare clone.
2. Run any of:
   - `git pull https://host/repo main` (fast-forward; no remote-tracking ref is touched);
   - `git fetch origin main:topic`;
   - `git fetch origin 'refs/notes/*:refs/notes/*'`;
   - a non-bare mirror refspec `+refs/heads/*:refs/heads/*`.
3. Each arrives as an `Object` update on `refs/heads/*` or `refs/notes/*`, so `is_local_ref == true`.
4. Both `enforce_missing_policy` and the "current v3 record has incomplete coverage / copied v3 observations" check are skipped. Plain or partially covered remote history is accepted with exit 0 and no warning.

Tamper and pin verification still run; only the missing-header policy is silently void.

**Fix:**
- Drop `refs/notes/` from the exemption; it is routinely fetched.
- For `refs/heads/*`, exempt only when the incoming commits are provably local. A cheap sound test is that the tip is plain *and* already reachable from the old value (reset/rewind).
- Alternatively, keep the exemption only for `HEAD`, pseudo-refs, `refs/stash`, `refs/bisect/`, `refs/rewritten/`, `refs/jj/`, and downgrade `Error` to `Warn` on `refs/heads/*` instead of saying nothing.
- At minimum, never skip the `links.records > 0` incomplete-coverage branch for local refs.

---

## P07-02 — Medium — `enable` reports success and `doctor` reports `ok` while hooks are neutralised

**Location:** `src/hooks/mod.rs::configure_hooks`; `src/hooks/doctor.rs::diagnose`, `parse_hook_inventory`, `extract_hook_exe_path`

```rust
run_git_config(&real_git, global, &["--replace-all", &ev_key, event], &[])?;
run_git_config(&real_git, global, &["--replace-all", &cmd_key, &hook_command(..)], &[])?;
// no other hook.bolt-<event>.* key is touched
...
OnboardingState::Review => push("hooks.review", CheckLevel::Warn,
    "... run `git bolt enable` to repair)")
...
Some(exe) if is_executable_file(Path::new(&exe)) => push("hook.binary", CheckLevel::Pass, ...)
```

**Failure mode A (stray keys survive `enable`):**
1. `hook.bolt-reference-transaction.enabled=false` is left in the scope (for example from debugging). This assumes Git's native config hooks honour `hook.<name>.enabled`; confirm against the Git version you target. A higher-precedence empty `event =` reset has a similar effect.
2. `git bolt enable` exits 0, but only `.event` and `.command` were rewritten. Git still does not run the hook.
3. `doctor` sees the extra key (`config.is_empty()` is false) and reports `Review`. That is a `WARN`, so `ok == true`, exit 0, and `doctor --json` says `"ok":true`.
4. The advice "run `git bolt enable` to repair" cannot repair it.

**Failure mode B (edited command passes the binary check):**
1. The command is edited to `[ -x '/real/git-bolt' ] || true; exit 0`.
2. `extract_hook_exe_path` returns the path from the `[ -x … ]` guard, not the exec target.
3. Doctor prints `PASS hook.reference-transaction (local): /real/git-bolt` followed by a `WARN`. `ok` stays true.

**Fix:**
- When enabling, remove the whole section first (`git config <scope> --remove-section hook.bolt-<event>`, tolerating "no such section"), then write the two keys.
- In `diagnose`, treat `Review` and `Partial` as `Fail` when any `hook.bolt-reference-transaction.*` key exists. At least do so when a `.command` is present but not byte-exact.
- Emit `hook.binary PASS` only when the command equals `hook_command(exe, event, scope)`; otherwise emit `WARN`/`FAIL` "edited command".

---

## P07-03 — Low — reference-transaction fast path diverges from `check_updates` on indirect symrefs to `refs/bolt/index`

**Location:** `src/hooks/events.rs::run_reference_transaction_hook` versus `check_updates`

```rust
// fast path
RefTarget::Symbolic(sym) if u.refname.contains(B3_PREFIX) || u.refname.contains(BLAKE3_PREFIX)
    || sym == crate::index::INDEX_REF.as_bytes() || crate::index::is_index_ref(&u.refname)
// slow path additionally rejects:
|| std::str::from_utf8(sym).ok().and_then(|s| repo.resolve_full_refname(s).ok().flatten())
       .is_some_and(|r| crate::index::is_index_ref(&r))
```

**Failure mode:**
1. `refs/heads/b` is already a symref to `refs/bolt/index` (created with `GIT_BOLT_SKIP_HOOK=1`, before enabling, or by a direct file write).
2. `git symbolic-ref refs/heads/x refs/heads/b` produces a symbolic-only transaction.
3. `needs_repo == false`, so the hook returns `Ok` without opening the repo.
4. The same update batched with any object update is rejected. The isolation rule depends on what else is in the transaction.

A related gap, assuming `is_index_ref` is a case-sensitive match (not visible in this partition): on case-insensitive filesystems with loose refs, `ref:refs/bolt/INDEX` fails both the literal comparison and the resolved-name check.

**Fix:** Set `needs_repo = true` for every `Symbolic` target that is not `old_target`; opening the repo is cheap compared with the divergence. Compare index-ref names ASCII case-insensitively when `core.ignorecase=true`.

---

## P07-04 — Low (confirm in `git.rs`) — `fsck_repo` does not skip `refs/bolt/index`

**Location:** `src/hooks/inspect.rs::fsck_repo`

```rust
let refs = repo.refs_with_detached_head(allow_shallow)...;
for (refname, oid) in &refs {
    let carries = match verify_single_ref_located(repo, &ctx, refname, oid, missing_policy, ...)
```

`coverage_report` has an explicit `if crate::index::is_index_ref(refname) { continue; }`, and the hook path skips index-ref updates. `fsck_repo` has neither.

**Failure mode:** If `refs_with_detached_head` does not filter the index ref itself, then in a repo with `bolt.missing=error` and a lookup index, `git bolt fsck` verifies the untrusted index commit as an ordinary non-local ref. It fails with "ref refs/bolt/index has no BLAKE3 bolt headers (bolt.missing=error)", or warns under `warn`. That is a false failure caused by an artifact the tool wrote, and it inflates `checked`.

**Fix:** Add the same `is_index_ref` `continue` at the top of the `fsck_repo` loop, or make the filter a documented property of `refs_with_detached_head` and remove the duplicate in `coverage_report`.

---

## P07-05 — Low — `bolt.notebook` default differs between hook, `status`, `status --json` and `doctor`

**Location:** `src/hooks/mod.rs::bolt_notebook_enabled` versus `src/hooks/doctor.rs::notebook_disabled_reason`

```rust
repo_config_bool(repo, "bolt.notebook", false)          // hook + status --json: unset => OFF
...
Some(true) | None => Ok(None),                           // status text + doctor: unset => ON
```

**Failure mode:**
1. Hooks are enabled, then `bolt.notebook` is unset (manually, or by `git bolt disable` in the scope that held it while the hook entries live in the other scope).
2. The hook runs with `Scope::Storage` and records nothing.
3. `git bolt status` prints "read-only (reference-transaction + local notebook …)" and an entry count.
4. `git bolt status --json` prints `"notebook":false`.

This breaks the stated invariant that text and machine reports cannot disagree, and it over-reports protection to the user.

**Fix:** Use one helper for all four call sites. Have `notebook_disabled_reason` return `Some("bolt.notebook unset")` for `None` when describing hook recording.

---

## P07-06 — Low — watch-list check and evidence capture are skipped when Notebook recording is off or the hook is self-suppressed

**Location:** `src/hooks/events.rs::verify_ref_batch`, `stamp_head`

```rust
if let Some(path) = &nb_path { evidence::check_watched_in_repo(repo, path, false)?; }
...
if let Some(path) = &nb_path && err.kind() == FailureKind::StatedDigest { ...capture... }
return Err(err);
```

**Failure mode:**
1. `doctor --repair --set-aside-conflicts` promises to "keep watching the conflicting Git ID(s)".
2. With `GIT_BOLT_NO_NOTEBOOK=1`, or `bolt.notebook` false or unset (see P07-05), `nb_path == None`.
3. A transaction that re-introduces a watched ID is not checked.
4. A stated-digest failure returns without preserving the disagreeing objects, which may then be pruned.

Separately, the `update-ref` in `stamp_head` runs with `GIT_BOLT_SKIP_HOOK=1`, so that ref move never hits the watch check either.

**Fix:** Resolve `Notebook::default_path()` regardless of `record_notebook`, and gate only the *recording* on it. Run `check_watched_in_repo` and stated-digest capture unconditionally. If "no writes at all" is intended for `GIT_BOLT_NO_NOTEBOOK`, at least keep the read-only watch check.

---

## P07-07 — Low — unsanitised config-derived strings reach the terminal; `json_escape` passes DEL and C1 controls

**Location:** `src/hooks/doctor.rs::diagnose`; `src/hooks/inspect.rs::json_escape`

```rust
push("hook.binary", CheckLevel::Pass, format!("hook.{event} ({scope}): {exe}"))
push("hook.binary", CheckLevel::Fail, format!("... not executable: {exe} ({hint})"))
...
c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
```

**Failure mode:**
- `exe` comes verbatim from any-scope `hook.bolt-*.command`. A value containing `\x1b[…` rewrites the doctor output, for example turning a `FAIL` line into `PASS`. Every other dynamic string in this file goes through `sanitize_for_tty`.
- In `--json` output, U+007F and U+0080–U+009F (including the 8-bit CSI U+009B) are emitted raw. Whether the JSON inputs here (`status_detail`, `unknown_companion_algorithms`) can actually carry such characters depends on upstream parsing and sanitisation outside this partition.

**Fix:** Wrap `exe` in `sanitize_for_tty`. In `json_escape`, also `\u`-escape `0x7f..=0x9f`.

---

## P07-08 — Low — `doctor` and `status` mask repository and HEAD failures as benign states

**Location:** `src/hooks/doctor.rs::diagnose`, `inspect_head_state`

```rust
let mut opened_repo = GitRepo::open(None).ok();
... else { push("repository.unavailable", CheckLevel::Info, "repo: not inside a Git repository ...") }
...
Err(_) => return if repo.head_symref().ok().flatten().is_some() { HeadState::Unborn } else { HeadState::Unavailable };
...
HeadState::Unborn | HeadState::Unavailable => {}
```

**Failure mode:**
- Any `GitRepo::open` error (unsupported object format or extension, unreadable config, permissions) is reported as INFO "not inside a Git repository" with `ok == true`.
- Any `rev-parse HEAD` failure while HEAD is symbolic (corrupt loose ref, dangling or garbage target) is classified `Unborn` and produces no line.
- A broken repo therefore gets a clean doctor run and `"head":"unborn"` in `status --json`.

**Fix:** Distinguish "not a repository" (for example via `rev-parse --git-dir` exit status) from other open errors and push `Fail` for the latter. Return `Unborn` only when the symref target ref genuinely does not exist; otherwise return `HeadState::Invalid`.

---

## Could not be judged from this partition

These are not findings; they need a look alongside the other partitions.

- **Retry loop exhaustion.** In `verify_ref_batch`, `memo.needs_replay()`, `HookMerge::Recheck` and `!f.current()` all fall through to "object store changed during verification" after the second pass. If `needs_replay()` can be deterministically true with `reuse=false` (detached v3 claims), every such ref update fails permanently with a misleading message.
- **First-pass errors with a reused cache.** A failure on the `reuse=true` pass returns immediately, with evidence capture, and is never re-derived cold. Soundness depends on the Frontier cache never producing a false stated-digest error.
- **`stamp_head` cache gating.** It uses `DigestCache::for_hook(.., reuse=true)` and `persist_stamp()` without the `current()` / `needs_replay()` gating visible in `verify_ref_batch`. Confirm the gating is internal.
- **Lossy refnames.** Refnames are passed to `peel_ref_with_anchors` after lossy UTF-8 decoding. Confirm it never resolves the name through Git again.