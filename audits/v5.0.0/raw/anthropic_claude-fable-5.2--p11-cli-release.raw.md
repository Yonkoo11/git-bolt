# Audit of `git-bolt` v5.0.0, partition p11-cli-release

**Result: not a PASS.** I found no Critical or High defects in this partition, but there are 2 Medium and 9 Low findings. Nothing was compiled or run; this is a read of the four files only. Findings that depend on code outside this partition (`anchor.rs`, `index.rs`, `hooks/*`, `chain/*`) are marked "confirm".

| ID | Severity | File | Summary |
|---|---|---|---|
| P11-01 | Medium | `src/main.rs` | A post-fetch error or abort skips both verification and rollback |
| P11-02 | Medium (confirm) | `src/main.rs` | `index fetch` does not enforce a full 52-char digest at the CLI |
| P11-03 | Low | `src/main.rs` | Rollback clobbers concurrent non-branch ref changes |
| P11-04 | Low (confirm) | `src/main.rs` | `verify tag` and `tag --verify` disagree on OK line and shallow default |
| P11-05 | Low | `src/main.rs` | `git bolt verify` exits 0 when workflows exist but pins are unconfigured |
| P11-06 | Low | `src/main.rs`, `src/error.rs` | Typed exit codes collapse to 1 in `doctor` and error conversions |
| P11-07 | Low | `src/main.rs` | `println!`/`eprintln!` panic turns exit 2/3/4 into 101 |
| P11-08 | Low | `src/main.rs` | `policy --missing` and `tag -m` take unvalidated values |
| P11-09 | Low | `src/main.rs` | `tag --verify-all` succeeds with zero tags |
| P11-10 | Low | `src/error.rs` | Proof witness is copyable; proof messages can be edited |
| P11-11 | Low | workflow | Build jobs persist the checkout token into a mounted container |

`install.sh` has no concrete defects. `release-artifacts.yml` has only the hardening note P11-11.

---

## P11-01 — Medium — Post-fetch error path skips both verification and rollback

**Location:** `src/main.rs`, `cmd_fetch`

```rust
let status = scrubbed_git_cmd(&real_git, None) ... .env("GIT_BOLT_SKIP_HOOK", "1") ... .status()...?;
repo.refresh_state().map_err(BoltError::policy)?;          // <-- early return
match verify_tags_then_scan(&mut repo, &path, verify_sig, true, read_only) {
    Err(err) => { ... snapshot.restore(&repo) ... }
```

**Failure mode:**
1. `git fetch` runs with the bolt `reference-transaction` hook suppressed, so refs are updated with no verification.
2. `refresh_state()` fails (for example the `cat-file --batch` respawn hits fd/process limits, or `shallow` is unreadable after `--depth`/`--unshallow`).
3. `?` returns exit 1 without calling `verify_tags_then_scan` or `snapshot.restore`.
4. Fetched refs stay in place, unverified, and the message says nothing about that.

This contradicts the comment a few lines above ("no post-fetch error can bypass verification or rollback"). The same window exists for a panic or SIGINT/SIGTERM during the verification walk, because the rollback is not unwind- or signal-safe.

**Fix:**
```rust
if let Err(e) = repo.refresh_state() {
    let note = match snapshot.restore(&repo) { Ok(()) => "Pre-fetch refs were restored…", Err(rb) => … };
    return Err(BoltError::policy(e).with_note(note));
}
```
Additionally, put the rollback in a `Drop` guard that is disarmed only on verified success, or write a `bolt/fetch-pending` marker before the fetch that `status` and the next hook run surface.

---

## P11-02 — Medium (confirm against `index.rs`) — `index fetch` does not enforce a full digest at the CLI

**Location:** `src/main.rs`, `cmd_index_fetch`

```rust
let query = IndexQuery::parse(positionals[1])?;      // same parser as `index lookup <8..=52-crockford>`
let res = fetch_index(&mut repo, positionals[0], &query, &opts)?;
```

**Failure mode:** The usage string promises `<52-crockford>`, but the CLI uses the parser that `lookup` uses for 8..=52-char prefixes. Unlike `lookup`, the fetch output has no `exact` field. If `fetch_index` does not itself reject non-exact queries:
1. A user runs `git bolt index fetch <remote> <8-char-prefix> --into <ref>`.
2. The untrusted remote index offers a commit whose H3 matches only that 40-bit prefix, which is grindable.
3. The candidate "verifies", `--into` writes the ref, and the CLI prints `OK`.

**Fix:** In `cmd_index_fetch`, require an exact query (for example `if !query.is_exact() { return Err(BoltError::policy("index fetch requires the full 52-character ID")) }`). Assert the same inside `fetch_index`.

---

## P11-03 — Low — Rollback clobbers concurrent non-branch ref changes

**Location:** `src/main.rs`, `FetchSnapshot::restore` and `is_local_work_ref`

```rust
fn is_local_work_ref(name: &str) -> bool {
    name.starts_with("refs/heads/") || name == "refs/stash" || name.starts_with("refs/bisect/")
}
...
if is_local_work_ref(name) && !repo.is_bare && !cur.is_some_and(|oid| post_fetch_oids.contains(oid)) {
    unrestored_work_refs.push(name.clone()); continue;
}
```

**Failure mode:** Only heads, stash and bisect refs get the "did this fetch cause it?" test against `FETCH_HEAD`.
1. During the fetch-plus-verify window (which can be long on a cold walk), the user or a hook creates a local tag, adds a note, adds a replace ref, or `index update` advances `refs/bolt/index`.
2. Verification fails.
3. Restore emits `delete <ref>\0<cur>` or `update <ref>\0<old>\0<cur>` for those refs, even though the fetch never touched them.
4. A new local annotated tag is silently deleted; tags have no reflog.

Separately, `capture` uses `for_each_direct_ref_oid`, so symrefs the fetch creates (for example `refs/remotes/<r>/HEAD` on Git ≥ 2.48) are not rolled back and can be left dangling.

**Fix:** For created or updated refs in every namespace, roll back only when the current OID appears in this fetch's `FETCH_HEAD`; report the rest as unrestored. Snapshot and restore symrefs too, or at least delete symrefs created during the window whose target was rolled back.

---

## P11-04 — Low (confirm against `anchor.rs`) — `verify tag` and `tag --verify` disagree

**Location:** `src/main.rs`, `cmd_verify_tag` versus `cmd_tag`

```rust
// cmd_verify_tag
verify_sig: !allow_unsigned, ... allow_shallow: !no_shallow
println!("{}", v.format_ok_line(true));

// cmd_tag / VerifyOne
VerifyTagOpts { verify_sig, ..., allow_shallow: false }
println!("{}", v.format_ok_line(allow_unsigned));
```

**Failure mode:**
- **OK line:** whatever the boolean means, one call site is wrong. If it means "signature checked", `verify tag --allow-unsigned` prints a signature-verified line for an unsigned tag. If it means "unsigned allowed", `verify tag` always prints the unsigned note even after a real signature check.
- **Shallow default:** `verify tag` allows shallow history by default, while `tag --verify` forbids it. The release notes say the two match (they say so for signatures only). In a shallow clone the two commands can give different verdicts on the same tag, and `verify tag` may print OK without the history-bound `Bolt-Commit` check, unless `anchor.rs` refuses or caveats this.

**Fix:** Pass the actual signature state at both sites (ideally stored in the verified-tag value so the caller cannot get it wrong). Use the same `allow_shallow` default in both commands.

---

## P11-05 — Low — `git bolt verify` exits 0 when workflows exist but pins are unconfigured

**Location:** `src/main.rs`, `cmd_verify_all`

```rust
if !configured {
    if wf_files.is_empty() { "0 pin files".to_owned() }
    else { "pins not configured (no .bolt/policy or .bolt/pins.lock)".to_owned() }
}
...
println!("git-bolt verify: OK ({}; {pin_summary})", ...);
```

**Failure mode:**
1. A repo has `.github/workflows/*.yml` with `uses:` pins.
2. A change removes or renames `.bolt/policy` and `.bolt/pins.lock`.
3. CI running `git bolt verify` prints `OK` and exits 0 with all pin checks skipped.

`git bolt verify pins` on the same tree does call `verify_pins`. The usage text documents exit 1 for "missing pin / policy".

**Fix:** When `wf_files` is non-empty and nothing is configured, call `verify_pins` with empty layers so the default unlisted policy decides. Alternatively return `BoltError::policy` unless `--skip-pins` is given.

---

## P11-06 — Low — Typed exit codes collapse to 1 in several places

**Location:** `src/main.rs`, `cmd_doctor`; `src/error.rs`, `From` impls

```rust
return if report.ok { Ok(()) } else { Err(BoltError::policy("doctor --repair left one or more Notebook files as they were (see above)")) };
```
```rust
impl From<ChainError> for BoltError { ... ChainErrorKind::Mismatch => Self::stated_digest(e.message), _ => Self::policy(e.message) }
impl From<StoreError> for BoltError { fn from(e: StoreError) -> Self { Self::policy(e.message) } }
```

**Failure mode:**
- `doctor` and `doctor --repair` exit 1 for an unreadable Notebook file (documented as 3) and for a file holding one Git ID under two records (`TwoRecords`, documented as 2). Automation keyed on 2/3 misreads these.
- The wildcard `_` arm means any current or future `ChainErrorKind` other than `Mismatch` (for example a seen-twice or detector-refusal kind, if those travel as `ChainError`) is silently downgraded to exit 1.

**Fix:** Have `DoctorReport`/`doctor_repair` carry `Vec<BoltError>` and return `BoltError::join(..)`. Make the `ChainErrorKind` match exhaustive with no `_` arm.

---

## P11-07 — Low — `println!`/`eprintln!` panic turns exit 2/3/4 into 101

**Location:** `src/main.rs`, `main` and every `println!` call site

```rust
eprintln!("git-bolt: error: {}", err.report());
ExitCode::from(err.exit_code())
```

**Failure mode:** Rust ignores SIGPIPE and stderr is unbuffered, so this `eprintln!` issues at least three `write(2)` calls.
1. Run `git bolt verify 2>&1 | grep -q 'PROOF'` under `pipefail`, or redirect to a full disk.
2. The reader exits after the match; the next write returns EPIPE (or ENOSPC).
3. `eprintln!` panics and the process exits 101 instead of 4, 2 or 3.

On the success side, large stdout output (`verify pins`, `evidence list`, `coverage -v`) piped to `head` turns a pass into 101. Conversely, `cmd_verify_history --json` uses `let _ = writeln!(…)`, so truncated JSON still exits 0.

**Fix:** Emit the final report with one `write_all` on a locked handle and ignore the error, then return the typed code. Route stdout through a helper that maps `BrokenPipe` to a clean exit and other I/O errors to a defined non-zero code. Do not swallow the JSON write error.

---

## P11-08 — Low — `policy --missing` and `tag -m` take unvalidated values

**Location:** `src/main.rs`, `cmd_policy` and `cmd_tag`

```rust
"--missing" => missing = Some(it.next().ok_or_else(...)?.as_str()),
...
set_missing_policy(global, pol)
```
```rust
create.message = Some(it.next().ok_or_else(|| BoltError::policy("-m/--message requires a tag message"))?.clone());
```

**Failure mode:**
- `cmd_enable_disable` validates with `MissingPolicy::parse`; `cmd_policy` does not. `git bolt policy --missing --global` (or `--unset`, `--file=…`, `bogus`) passes that raw string to `set_missing_policy`. Unless that function re-validates and uses `--` when calling `git config`, this is either option injection into `git config` or a junk `bolt.missing` value that later readers must interpret.
- `git bolt tag v1 -m --unsigned` records `--unsigned` as the message and signs the tag. This is exactly what `next_value_arg` was written to prevent.

**Fix:** Call `MissingPolicy::parse(raw)?` in `cmd_policy` and pass `.as_str()`. Use `next_value_arg` for `--missing`, `--expect` and `-m` (with `-m=<msg>` or `./` as the escape for a message starting with `-`).

---

## P11-09 — Low — `tag --verify-all` succeeds with zero tags

**Location:** `src/main.rs`, `cmd_tag`, `TagMode::VerifyAll`

```rust
println!("OK: verified {count} anchored tag(s){sig_note}.");
```

**Failure mode:** A CI checkout without tags (the `actions/checkout` default) runs `git bolt tag --verify-all`, which prints "OK: verified 0 anchored tag(s)" and exits 0.

**Fix:** For the explicit `--verify-all` command, return `BoltError::policy("no anchored tags found")` when `count == 0`, or add an `--allow-empty` flag.

---

## P11-10 — Low — Proof witness is copyable and proof messages can be edited

**Location:** `src/error.rs`, `FailureKind`, `BoltError::kind`, `prefix`, `with_note`, `join`

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind { ... CollisionProof(ProofWitness), ... }
pub const fn kind(&self) -> FailureKind { self.kind }
pub fn prefix(mut self, label: impl fmt::Display) -> Self { self.message = format!("{label}: {}", self.message); self }
```

**Failure mode:** The doc comment says witness-gated details "cannot … be overwritten after construction". In practice:
- `kind()` hands out a `Copy` of the `ProofWitness`, so any in-crate code can write `BoltError::of(e.kind(), "other text")` and reuse a real witness for unrelated details.
- The public `prefix`, `with_note` and `join` put arbitrary text under the "PROOF OF A HASH COLLISION" header. `cmd_fetch` already does this with its rollback note.

The witness is not bound to the objects it proves.

**Fix:** Make the witnesses non-`Copy`/non-`Clone`. Have `kind()` return a witness-free discriminant. Store proof details inside the witness (OID plus both object digests) and render from there, keeping notes in a separate field printed after the closing sentence.

---

## P11-11 — Low — Build jobs persist the checkout token into a mounted container

**Location:** `.github/workflows/release-artifacts.yml`, `build-linux-and-windows` and `build-macos`

```yaml
- uses: actions/checkout@de0fac2e... # v6.0.2
  with:
    ref: ${{ github.event.release.tag_name || inputs.ref || github.ref }}
    fetch-depth: 2
...
docker run --rm -v "$PWD":/src -w /src "$IMAGE" sh tools/git-bolt-release-container.sh
```

**Failure mode:** Only the stage job sets `persist-credentials: false`. The build jobs leave `GITHUB_TOKEN` in `.git/config`, and the whole checkout is bind-mounted read-write into the build container and exposed to build scripts. The token is `contents: read`, so impact is small, but it is unnecessary exposure in a release pipeline.

**Fix:** Add `persist-credentials: false` to both build checkouts. Mount the source `:ro` with a separate writable `dist/` if the container script allows it.

---

## Checked and found sound

- **`FetchSnapshot::restore`:** the `update-ref --stdin -z` command syntax and old/new ordering are correct, and deleting before upserting handles directory/file ref conflicts.
- **`is_forbidden_fetch_arg`:** the prefix test covers git's long-option abbreviations and negations, and none of the forbidden options has a short form in `git fetch`.
- **Help keys:** every `print_help` key exists, so the `expect` cannot panic.
- **`FailureKind::rank`:** matches its documented order.
- **`install.sh`:** the `main "$@"` wrapper protects against a truncated download; `--proto '=https'` also constrains redirects; the SHA-256 check is mandatory before the binary is executed; the final install is a same-directory rename.
- **Workflow:** no `${{ }}` interpolation into `run:` bodies; all actions are SHA-pinned; the staged SOURCE_SHA is checked against `github.sha` on release events, and the remaining builders are tied to it by SOURCE_SHA or byte-for-byte comparison.