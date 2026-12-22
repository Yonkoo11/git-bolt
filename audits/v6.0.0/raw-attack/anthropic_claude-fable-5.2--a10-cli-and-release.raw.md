# Adversarial audit of `git-bolt` 6.0.0 candidate: partition a10-cli-and-release

**Verdict: not resilient.** I found 10 concrete vectors in `src/main.rs`, `install.sh` and `release-artifacts.yml`: two High, four Medium, four Low. I read the code only and ran nothing. Library modules (`anchor`, `notebook`, `pins`, `evidence`, `git`) are outside this partition, so where a finding depends on their behaviour I say so.

Before tagging, A10-01, A10-03 and A10-05 are the ones I would fix; A10-02 and A10-04 need a design decision from you.

---

## A10-01 — High — Bypass (DoS → integrity chain)

**Location:** `src/main.rs`, `cmd_fetch`

```rust
let snapshot = FetchSnapshot::capture(&repo).map_err(BoltError::policy)?;
...
let status = scrubbed_git_cmd(&real_git, None).current_dir(&cwd)
    .env("GIT_BOLT_SKIP_HOOK", "1").args(["fetch", "--no-recurse-submodules"])...
...
match verify_tags_then_scan(&mut repo, &path, verify_sig, true, read_only) {
    Err(err) => { let rollback_note = match snapshot.restore(&repo) { ...
```

**Attacker and trigger:** A hostile remote.
- Stock `git fetch` writes the live refs with git-bolt's own hook suppressed. The only undo record is the in-memory `FetchSnapshot`.
- If the process dies between fetch and verdict, nothing rolls back. Causes include Ctrl-C, a CI timeout, the OOM killer, or a panic on attacker bytes.
- The remote can provoke this with any graph that makes the scan slow or memory-hungry.
- Refs are also live to concurrent readers (IDE, `git pull` in another terminal) for the whole verification window.

**Impact:** Single repo.
- Unverified refs stay in place, contradicting the comment "no post-fetch error can bypass verification or rollback".
- On the next `git bolt fetch`, the poisoned refs become the pre-fetch baseline. A failure then prints "Pre-fetch refs were restored" while restoring attacker state.
- Users on older Git have no hook as a backstop.

**Fix nuances:**
- **Intent journal (recommended):** write and fsync the snapshot to `$GIT_DIR/bolt/fetch-journal` before fetching, and delete it after the verdict. Every entry point (and the hook) completes or refuses on a stale journal. Replay must compare-and-swap against what the fetch wrote, or a week-old journal clobbers later legitimate work. Cost: hundreds of MB on mirror-sized ref sets.
- **Signal handler for SIGINT/SIGTERM:** cheap, but does not cover SIGKILL or OOM.
- **Quarantine namespace** (fetch into `refs/bolt/quarantine/<nonce>/*`, promote atomically): strongest, but it collides with arbitrary user refspecs, `--prune`, tag auto-follow and `FETCH_HEAD` semantics.
- **Leave the hook active on Git ≥ 2.54** for a native abort in the `prepared` phase: this reintroduces the Notebook-before-tags ordering problem unless `--atomic` is forced.

---

## A10-02 — High — Sabotage (poison pill)

**Location:** `src/main.rs`, `verify_tags_then_scan`, `cmd_fetch`, `cmd_verify_all`

```rust
let opts = VerifyTagOpts { verify_sig, mode: VerifyTagMode::Commit { require_carrying: false }, allow_shallow };
let tags = verify_all_anchor_tags_in_session(repo, TagFilter::Anchored, opts, &mut session, Some(&sink))?;
```

`verify_sig` defaults to `false` in both `verify` and `fetch`.

**Attacker and trigger:** Anyone who can get one tag into the user's `refs/tags`. That includes an upstream contributor with tag push, or a fork added as a remote, because tags auto-follow.
- The tag carries a wrong `Bolt-Commit:` trailer, or (if `TagFilter::Anchored` includes them — confirm in `anchor.rs`) is a lightweight `x+b3-<wrong>` name.
- No signature is needed, since signatures are not checked by default.
- The first failing tag aborts everything via `?`.
- In `cmd_fetch`, any `Err` rolls back every ref from that fetch. This includes exit-3 Notebook damage and lock errors.

**Impact:**
- A persistent tampering alarm (exit 2, if `anchor.rs` classifies it as a stated-digest mismatch), plus evidence written on each run.
- All legitimate upstream updates are rolled back on every fetch until the tag is removed upstream.
- If the tag arrived through a path with no rollback (plain `git fetch`, `git clone`), it is sticky: every later `git bolt fetch` from any remote fails and rolls back.
- `cmd_migrate` aborts at the first failing repo, so one hostile repo in the list blocks the rest.
- A damaged global Notebook has the same effect in every repo.

**Fix nuances:**
- **Per-ref quarantine:** roll back only refs whose new closure contains the failing object, and report pre-existing failures without touching unrelated refs. More complex, and partial acceptance weakens "all or nothing".
- **Authority for alarms:** an unsigned or lightweight claim has no authority, yet it can fail the run. Downgrading these to warnings invites signature-stripping as a downgrade attack. Mitigate by remembering per tag name that it was once seen signed, or with a `requireSignedAnchors` policy.
- **Alarm fatigue:** recording the (ref, oid) pair once stops repeat alarms, at the cost of forgetting a real one.
- **Error class:** exit-3 or lock failures could leave refs in a quarantined state rather than roll back, so the global Notebook is not a single point of failure for every repo.

---

## A10-03 — Medium (High where `git bolt verify` gates PRs) — Bypass

**Location:** `src/main.rs`, `cmd_verify_all`

```rust
if !configured {
    if wf_files.is_empty() { "0 pin files".to_owned() } else { "pins not configured (no .bolt/policy or .bolt/pins.lock)".to_owned() }
```

**Attacker and trigger:** A PR author or upstream contributor. Policy, lockfile and workflows are all read from the working tree being verified. The PR deletes `.bolt/policy` and `.bolt/pins.lock` and swaps a `uses:` SHA.

**Impact:** `configured` is false, pin verification is skipped, and the command prints `git-bolt verify: OK (…; pins not configured …)` with exit 0. The extra "note:" line is suppressed whenever any anchored tag exists. Single repo, silent.

**Fix nuances:**
- Failing on "workflows present, no pin config" breaks every repo that never adopted pins.
- **Remember adoption:** record in `$GIT_DIR/bolt` or the Notebook that this repo once had pins, and fail if they vanish. This does not help fresh CI checkouts.
- **`--require-pins` flag:** explicit and CI-friendly.
- **Document now:** `--unlisted error`, `--policy <out-of-tree>` or `--personal` already force `configured = true`. CI should use one of them.

---

## A10-04 — Medium — Sabotage (rollback clobbers concurrent work)

**Location:** `src/main.rs`, `FetchSnapshot::restore`

```rust
let after: BTreeMap<String, GitOid> = repo.for_each_direct_ref_oid(None)?.into_iter().collect();
...
if is_local_work_ref(name) && !repo.is_bare && !cur.is_some_and(|oid| post_fetch_oids.contains(oid)) {
    unrestored_work_refs.push(name.clone());
```

**Attacker and trigger:** A hostile remote controls both the window length (slow transfer, heavy graph) and the failure (A10-02). The diff is taken against live state at restore time, not against what the fetch wrote.

**Impact:**
- **Bare or mirror repos:** every ref changed in the window is rewound, including pushes from other users. Their objects become unreachable.
- **Non-bare repos:** tags, notes, `refs/replace` and `refs/bolt/index` created in the window are deleted.
- **Pruned work refs:** if the fetch deleted a local branch (`cur == None`), it is deliberately not recreated.
- **Partial rollback:** deletes and upserts are two transactions. One stale expected value aborts all upserts after the deletes have landed, leaving most unverified refs in place behind a warning.

**Fix nuances:**
- **Attribute changes exactly:** use `git fetch --porcelain` (Git ≥ 2.41) and compare-and-swap with expected = fetched value. This conflicts with "works on any Git version" and with users who want stdout.
- **Fallback for older Git:** take the `after` snapshot immediately after the fetch returns, before verification. That shrinks the window to the fetch duration.
- **Deleted work refs:** `create` fails safely if the ref exists, so recreating is low risk. It may resurrect a branch the user deleted on purpose.
- **Single transaction:** would fix partial rollback, but the D/F conflict ordering that motivated the split needs another solution.

---

## A10-05 — Medium — DoS-Memory

**Location:** `src/main.rs`, `cmd_migrate`

```rust
if lock_path.is_file()
    && let Ok(text) = fs::read_to_string(&lock_path)
{
    let first = text.lines().next().unwrap_or("");
```

**Attacker and trigger:** A repo author commits `.bolt/pins.lock` as a multi-GB blob of zeros, which costs a few MB in the pack. Alternatively it is a symlink to any large local file, since `is_file()` follows symlinks. The whole file is read into memory to inspect one line.

**Impact:** OOM kill or swap storm in `git bolt migrate`, after the scan has already written to the Notebook. Remaining repos are not migrated.

**Fix nuances:** There is no real trade-off. Open with no-follow, require a regular file, and read at most 64 bytes.

---

## A10-06 — Medium — Sabotage (cross-repo Notebook writes without the tag gate)

**Location:** `src/main.rs`, `cmd_scan`, `cmd_migrate`

```rust
let report = scan_repo_to_path(&mut repo, &path, !no_shallow, read_only)?;      // cmd_scan
let scan = scan_repo_to_path(&mut repo, &target_path, true, false)?;            // cmd_migrate
```

**Attacker and trigger:** The author of a repo the user scans or migrates.
- `verify_tags_then_scan` documents the invariant: verify anchor tags first "so objects rejected by a signed anchor tag never poison the local notebook". These two paths skip it.
- `migrate` also scans the current directory's repo implicitly, with no read-only option.
- `install.sh` tells older-Git users to run `git bolt scan` first.

**Impact:** The shared global Notebook. First-contact observations from a hostile repo are recorded even when a tag would have rejected them. The practical harm depends on whether `notebook.rs` re-derives the Git OID from the bytes before recording (see the unconfirmed list).

**Fix nuances:**
- Routing both through `verify_tags_then_scan` is consistent, but makes `migrate` fail on old repos with stale tags, which is A10-02 again.
- Alternative: record observations from unverified-tag repos as provisional.
- Drop the implicit current-directory scan in `migrate`, or require confirmation.

---

## A10-07 — Medium — DoS-Disk / Sabotage (global evidence writes from inspection commands)

**Location:** `src/main.rs`, `capture_with_default_sink` and every `EvidenceSink::default_for_cli(false)` call site. These are `id`, `check`, `verify history`, `verify tag`, `tag --verify[-all]`, `fsck`, `coverage`, `verify pins` and `lock`.

**Attacker and trigger:** The author of a repo the user merely inspects, for example with `git bolt check` or `fsck` in a throwaway clone. These commands have no `--read-only` or `--notebook` option. On a stated-digest failure they capture into the default global store. I am assuming the `false` argument means "not read-only", as it does in `from_notebook`.

**Impact:** Attacker-chosen content and watch notes persist in the user's global evidence directory. Volume is attacker-controlled if `evidence.rs` has no dedupe or cap, for example via `verify history --all-refs` over many bad stamps.

**Fix nuances:**
- Evidence is most valuable on first contact with tampering, so default-off loses forensics.
- Options: honour `--read-only` and `--notebook` everywhere, cap bytes per run and per store, dedupe by object ID, and give `bolt.ignorePaths` repos a no-capture mode.

---

## A10-08 — Low — Bypass (assurance overstated)

**Location:** `src/main.rs`, `format_scan_tag_summary`, `cmd_verify_all`

**Attacker and trigger:** Anyone who can push a tag pushes a self-consistent unsigned anchor tag.

**Impact:**
- `verify` and `fetch` report "N anchored tag(s)" and suppress the "no anchored tags" note, with no mention that signatures were not checked.
- `tag --verify-all` checks signatures by default and prints a caveat when it does not. The defaults are inconsistent.

**Fix nuances:**
- Making `--verify-sig` the default breaks users without keyrings and widens A10-02.
- Minimum fix: print "(signatures not checked)" and count only signed tags toward suppressing the note.

---

## A10-09 — Low — Injection / DoS-Memory (fetch plumbing)

**Location:** `src/main.rs`, `cmd_fetch`, `is_forbidden_fetch_arg`, `read_optional_git_file`

- **`--` is swallowed.** `"--" => { passthrough = true; continue; }` consumes the separator, so everything after it is still parsed by Git as options. A wrapper running `git bolt fetch -- "$REMOTE" "$REF"` with untrusted values gets `--prune`, `--force`, `--refmap=`, `--update-shallow`, `--depth=1`, `-k` or `-u` injected. A second literal `--` does pass through, but that is undocumented.
- **The denylist is brittle.** New Git flags need new entries. It also does not cover an `ext::` positional or `remote.<name>.uploadpack` in config.
- **Unbounded reads.** `fs::read(path)` on `FETCH_HEAD` and `shallow` has no size cap and accepts non-regular files, so a FIFO planted in `.git` hangs it. A remote advertising millions of refs makes git-bolt hold two ref maps, the raw `FETCH_HEAD` and the restore scripts on top of Git's own usage.

**Fix nuances:**
- An allowlist is safer but lags Git releases and frustrates power users.
- Emitting a real `--` requires knowing which options take values.
- Size caps must clear mirror-scale repos; a regular-file check costs nothing.

---

## A10-10 — Low — Release and installer hardening

**Location:** `install.sh`, `.github/workflows/release-artifacts.yml`

- **No transfer limits.** `curl … -o "$tmp/git-bolt" "$url"` has no `--max-time` or `--max-filesize`. A stalled or endless response hangs the install or fills `~/.local/bin`'s filesystem.
- **Same-origin trust.** The digests live in the same release as the binary, so they detect corruption but not asset replacement. Artifact attestations or a signature would fix this, at the cost of `id-token` and `attestations` permissions and a verifier on the user's side.
- **Tag quoting.** `TAG` reaches `stamp_install.py` unvalidated in the workflow, and `sh -n` only checks syntax. A tag containing `'` would inject into a script users pipe to `sh` unless the stamper rejects it. Add a strict tag regex in the workflow.
- **Mutable ref.** Builders check out the tag name. The `SOURCE_SHA` comparison catches a moved tag, but only by failing the release. Use `github.sha` on release events.
- **Minor.** The macOS toolchain is version-pinned, not hash-pinned. Build checkouts persist the read token into a workspace mounted into the container.

---

## Not confirmable from this partition

- **OID re-hash before recording.** If `notebook.rs` does not recompute the Git OID from object bytes, a locally crafted repo (tarball or local clone, which Git does not re-hash) can record a wrong digest for a legitimate OID. That would raise false alarms in other repos and makes A10-06 High.
- **`GIT_BOLT_SKIP_HOOK=1`.** This is a static value from the environment, so anything that sets the environment disables verification. Consider a per-invocation token.
- **`scrubbed_git_cmd` and `ext::`.** Does it restrict transports for `fetch`, `index fetch <remote-or-url>`, `--github-base` and `--map`?
- **`GitRepo::open` versus the scrubbed fetch under `git --git-dir=X bolt fetch`.** If they resolve different repos, the snapshot and the fetch diverge.
- **Symlinked `.bolt` directory.** `default_path_present` only checks the final path component. Does `pins.rs` stop `git bolt lock` writing through a committed `.bolt` symlink?
- **Terminal escapes.** Is `err.report()` sanitised before `main` prints it?

## Checked and held up

- `run_update_ref` cannot pipe-deadlock: `update-ref` dies on the first error and does not write while reading.
- The delete-before-upsert ordering handles D/F conflicts.
- The workflow has no `${{ }}` interpolation inside `run:` blocks, and all actions are SHA-pinned.
- `install.sh` is safe against truncated download (`main "$@"` is the last line), and `--proto '=https'` also constrains redirects.