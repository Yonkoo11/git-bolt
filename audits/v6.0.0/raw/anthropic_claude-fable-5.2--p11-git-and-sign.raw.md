# Audit of partition p11-git-and-sign (`src/git/temp.rs`, `src/git.rs`, `src/sign.rs`), `git-bolt` v6.0.0 @ 6287c84

**Verdict: `FIX_FIRST`.** I found no Critical or High defects: nothing in these three files alters a digest, conflates `b31`/`v3`/`H1`, or lets a foreign key be laundered through re-signing. There are two Medium fail-closed gaps at the Git boundary and four Low items.

This is a source read only; nothing was compiled or run. Where a finding depends on code outside this partition, I say so.

---

## Findings

### G-01 — Medium — `read_object_oid` does not enforce the metadata size cap

**Location:** `src/git.rs`, `GitRepo::read_object_oid`. `MAX_METADATA_OBJECT_BYTES = 64 << 20` is declared in this file but never used in it.

```rust
let target = usize::try_from(size).ok().filter(|&n| n <= isize::MAX as usize)
    .ok_or_else(|| StoreError::failed("object size exceeds maximum buffer capacity"))?;
...
buf.try_reserve(n).map_err(|_| StoreError::failed("out of memory reading git object"))?;
```

**Failure mode:**
1. A hostile repository contains a commit or annotated tag whose message is many GiB of constant bytes. It deflates to a few MB in the pack, so it clones cheaply.
2. Any walk that reaches it calls `read_object_oid`, which accepts any size up to `isize::MAX`.
3. On Linux with overcommit, `try_reserve` succeeds and the process is OOM-killed when pages are touched. The exit is SIGKILL/137, not a typed `0..4` code, and in hook context the hook dies mid-transaction.

The module header says this path "cannot panic or OOM-abort", but `try_reserve` only covers allocator refusal. Whether this is reachable depends on every caller pre-checking with `object_info_oid`; those callers are outside this partition and I could not confirm them.

**Fix:** enforce the cap at the boundary, before reading the body. Returning before `self.batch = Some(proc)` drops and kills the child, so framing stays safe.

```rust
let (mut proc, kind, size) = self.begin_batch("contents", oid)?;
if size > MAX_METADATA_OBJECT_BYTES as u64 {
    return Err(StoreError::failed(format!(
        "git object {} is {size} bytes (> {MAX_METADATA_OBJECT_BYTES} metadata cap)", oid.to_hex())));
}
```

Send anything legitimately larger through `stream_object_oid`.

---

### G-02 — Medium — Lazy-fetch suppression is assumed, not verified

**Location:** `src/git.rs`, `scrubbed_git_cmd` and `annotate_missing`.

```rust
cmd.arg("--no-replace-objects").env("GIT_NO_REPLACE_OBJECTS", "1").env("GIT_NO_LAZY_FETCH", "1");
```

**Failure mode:**
1. `GIT_NO_LAZY_FETCH` is only honoured by recent Git. From memory it landed in the 2.45 cycle; please confirm the exact version and whether maintenance branches got it. Older Git ignores it silently.
2. `cat-file --batch-command` exists from Git 2.36, so there is a range of Git versions that run git-bolt but ignore the variable.
3. On such a Git, in a partial clone, a `contents`/`info` request for an absent object makes `cat-file` spawn a promisor fetch. That means network I/O and new objects written during "verify", including under `--read-only`.
4. The error text in `annotate_missing` ("git-bolt disables lazy network fetches") is then false.

No Git version gate is visible in this partition; if `main.rs` or `doctor` enforces one, this is closed.

**Fix:** in `open_internal`, parse `git version` once. If it predates the variable, refuse with exit `1`, at least when `is_partial_clone()` is true. Have `doctor` report it.

---

### G-03 — Low — `symref_chain_targets` never sees intermediate hops

**Location:** `src/git.rs`, `GitRepo::symref_chain_targets`.

```rust
let out = self.run_output(["symbolic-ref", "-q", "--", &cur])?;
```

**Failure mode:**
1. `git symbolic-ref <name>` resolves recursively by default and prints the terminal target. One-hop resolution needs `--no-recurse`, which I recall arriving in Git 2.39.
2. For `A → B → C`, the first call returns `C`. `pred(B)` is never evaluated, contradicting the doc comment ("any resolved target along the chain").
3. The second call exits `1`, so the 16-hop limit and the `seen` cycle guard are dead code. A real cycle surfaces as Git's exit 128, which is still an error.

Impact depends on the callers' predicates, which are outside this partition. A guard meant to refuse a ref that aliases through a protected name (for example `refs/bolt/index` or a `+b3-` tag) would miss it. Writes still land on the terminal ref, which is checked.

**Fix:** pass `--no-recurse` (`["symbolic-ref", "-q", "--no-recurse", "--", &cur]`) and gate on a Git version that supports it. Otherwise correct the doc and delete the dead loop.

---

### S-01 — Low — X.509 wire check does not require a detached signature

**Location:** `src/sign.rs`, `validate_x509_wire` and `dearmor`.

```rust
for expected in [0x02u8, 0x31, 0x30] {
    let _ = take_asn1_tag(&mut sd, expected, 3, "unexpected X.509 CMS SignedData field")?;
}
```

**Failure mode:**
1. The OpenPGP path enforces "exactly one tag-2 packet", which guarantees a detached signature. The CMS path only skips `encapContentInfo` and never checks that `eContent` is absent.
2. An opaque (content-embedding) CMS blob therefore passes the structural check.
3. Whether `<gpg.x509.program> --verify sig -` then ignores the embedded content is left to the backend. I believe `gpgsm` rejects data given for a non-detached signature, but have not confirmed it; other configured programs may differ.
4. If a backend verifies the embedded content instead of stdin, a signature the user made over unrelated content would pass the "original verified" step for an arbitrary commit payload.

Two smaller gaps in the same code: trailing bytes after `signerInfos` and after the `[0]` wrapper are ignored, and `dearmor` accepts mismatched labels (`BEGIN SIGNED MESSAGE` … `END SIGNATURE`).

**Fix:** bind the third field and require it to contain only the content-type OID; require `sd`, `ctx_val` and `ci` to be empty after their last field; require the END label to equal the BEGIN label in `dearmor`.

```rust
let mut eci = take_asn1_tag(&mut sd, 0x30, 3, "...")?;
let _ = take_asn1_tag(&mut eci, 0x06, 4, "...")?;
if !eci.is_empty() { return Err("X.509 CMS signature is not detached".into()); }
```

---

### S-02 — Low — Re-signing cannot work in the `compatObjectFormat` repositories this release targets

**Location:** `src/sign.rs`, `extract_and_strip_gpgsig`.

```rust
if first_line.starts_with(foreign_prefix) {
    return Err(format!("commit carries {} in {} repository (not re-signed)", ...));
}
```

**Failure mode:**
1. As I recall Git's behaviour, with `extensions.compatObjectFormat` set it signs both object forms and writes both `gpgsig` and `gpgsig-sha256` on each signed commit.
2. If so, every locally signed commit in such a repository hits this branch.
3. `bolt.resign` (on by default) then never succeeds there.

This fails closed, so it is not a security bug. It is a functional gap in the configuration the release notes highlight, and the message does not name the cause. How the caller surfaces the `Err` is outside this partition.

**Fix:** detect `extensions.compatObjectFormat` and emit a specific diagnostic ("re-signing unsupported with compatObjectFormat; commit left without `bolt-links`"), and document it in `SPEC.md`. Alternatively, implement dual re-signing of both forms.

---

### T-01 — Low — Signing scratch directory leaks inside `.git` on signal

**Location:** `src/git/temp.rs`, `impl Drop for TempDirGuard`; used by `resign_payload` via `TempDirGuard::create_in(&repo.git_dir, "resign")`.

**Failure mode:**
1. Cleanup is `Drop`-only.
2. Ctrl-C at a pinentry or SSH passphrase prompt (a routine event), SIGKILL, or an abort skips `Drop`.
3. `.git/git-bolt-resign-<hex>/` is left behind containing `payload`, `orig.sig` and possibly `key.pub`. Nothing in this partition sweeps these, so they accumulate.

**Fix:** at the start of `resign_payload`, or in `doctor`, remove stale `git-bolt-resign-*` directories under `git_dir` older than a few minutes. Alternatively create them under `std::env::temp_dir()`, which is already 0700 and exclusive.

---

## Documentation drift (no behavioural impact)

- **`sign.rs` module doc** says "inserting the v3 `bolt-links` line". 6.0.0 writes `b31` only.
- **`bodyless_sig_tests`** still uses a legacy `bolt-tree blake3 <40hex> <64hex>` header as its fixture.
- **`verify_ssh_sig` comment** says Git verifies via stock `ssh-keygen`. I believe Git uses `gpg.ssh.program` for verification too. The fallback itself is harmless.

## Cross-partition items I could not close from these files

- **Callers of `read_object_oid`:** whether each one pre-checks size (decides G-01 reachability).
- **Hook entry points:** `scrubbed_git_cmd` removes `GIT_DIR`. Any hook that uses `GitRepo::open(None)` instead of `open_with_git_dir` under `git --git-dir=X --work-tree=Y` would discover a different repository from cwd.
- **Quarantine:** removing `GIT_OBJECT_DIRECTORY`/`GIT_ALTERNATE_OBJECT_DIRECTORIES` means a `pre-receive` hook cannot read quarantined objects. This fails closed, and only matters if such a hook is shipped.
- **Terminal output:** `git_failure` and `ok_or_stderr` pass subprocess stderr through unsanitised. Confirm the top-level printer applies `sanitize_for_tty`.
- **Tree validation:** `parse_git_tree_oid` does not check entry ordering or duplicate names. Confirm `canonical.rs` does.