# Audit of partition p09-git-sign (`src/git/temp.rs`, `src/git.rs`, `src/sign.rs`)

**Verdict: not a clean PASS.** I found no Critical or High defects, but three concrete ones (two Medium, one Low), all in `src/git.rs`. `src/git/temp.rs` and `src/sign.rs` pass. Nothing was compiled or run; this is a read-through of the three files, and behaviour of helpers in `crate::canonical` and of callers outside the partition is assumed, not verified.

---

## P09-01 — Medium — `resolve_full_refname` reports a ref for a full-hex revision that Git resolves as a raw object ID

**Location:** `src/git.rs`, `GitRepo::resolve_full_refname`

```rust
.args(["-c", "core.warnAmbiguousRefs=true", "rev-parse", "--verify", "--symbolic-full-name", "--end-of-options", rev])
...
let trimmed = Self::decode_git_line(&out.stdout, "refname")?;
if trimmed.is_empty() {
    if String::from_utf8_lossy(&out.stderr).contains("is ambiguous") {
```

**Failure mode:**
1. An untrusted remote supplies a ref whose short name is a full 40-hex (or 64-hex) string, e.g. `refs/tags/<hex-of-commit-A>` pointing at object B. Git allows such refs via fetch or `update-ref`.
2. The user runs a command with the raw OID `<hex-of-commit-A>` as the revision.
3. `rev_parse_oid(rev)` returns A, because Git always treats a full-length hex string as an object ID.
4. `resolve_full_refname(rev)` returns `Some("refs/tags/<hex-of-A>")`, because `--symbolic-full-name` runs a separate ref lookup on the literal string and prints the match. The "is ambiguous" warning Git writes to stderr is ignored because stdout is non-empty.
5. The two helpers now disagree: one says "object A", the other says "ref pointing at B". Any caller that takes tag/ref policy or the object to verify from the refname while reporting on the OID is steered to attacker-chosen B.
6. If two such refs exist (e.g. a tag and a branch with the same hex name), stdout is empty and the function returns a hard "is ambiguous" error for an OID Git resolves unambiguously. That is a remote-plantable denial of service on OID-addressed commands.

The impact in step 5 depends on callers outside this partition; the divergence itself is in this function.

**Fix:** short-circuit before spawning Git.

```rust
if GitOid::from_hex(rev, self.object_format).is_ok() {
    return Ok(None); // Git resolves full-length hex as an object ID, never as a ref
}
```

Optionally, also check that the returned refname resolves to the same OID as `rev_parse_oid(rev)` and fail closed on mismatch.

---

## P09-02 — Medium — `read_object_oid` allocates the full advertised size before any kind or size check; the documented 64 MiB bound is not enforced

**Location:** `src/git.rs`, module doc and `GitRepo::read_object_oid`

```rust
//! - Enforces `MAX_METADATA_OBJECT_BYTES` (64 MiB) before allocating object buffers.
...
pub const MAX_METADATA_OBJECT_BYTES: usize = 64 << 20;
...
let (mut proc, kind, size) = self.begin_batch("contents", oid)?;
let len = usize::try_from(size).map_err(|_| StoreError::failed("object size exceeds usize"))?;
let mut buf = vec![0u8; len];
```

The constant is never used in this file. The release notes say repo-scale ceilings on metadata reads were removed deliberately, but the result is an eager, infallible allocation driven by attacker-controlled object size, and the module doc still promises the opposite.

**Failure mode:**
1. A hostile repository has a tree entry with mode `40000`, a `parent`/`tree` header, or a tag `object` whose OID is actually a multi-GiB blob (or a genuinely huge commit/tree/tag).
2. A caller expecting metadata calls `read_object_oid`; it can only check `kind` after the call returns.
3. `vec![0u8; len]` reserves the whole size and `read_exact` then touches every page.
4. On 64-bit the process is aborted or OOM-killed (exit 134/137). On 32-bit, a size above `isize::MAX` panics with "capacity overflow" (exit 101).
5. None of these is one of the contract exit codes `0`–`4`, and no evidence is captured. The same applies in hooks.

**Fix:** the kind is already known from the header before the body is read, so gate on it and allocate fallibly.

```rust
if kind != ObjKind::Blob && size > MAX_METADATA_OBJECT_BYTES as u64 {
    return Err(StoreError::failed(format!("{} object {} is {size} bytes", kind.as_str(), oid.to_hex())));
    // proc is dropped here -> child killed and reaped, stream stays in sync
}
let mut buf = Vec::new();
buf.try_reserve_exact(len).map_err(|_| StoreError::failed("object too large to buffer"))?;
(&mut proc.stdout).take(size).read_to_end(&mut buf)...;
if buf.len() != len { return Err(StoreError::failed("cat-file body read: short read")); }
```

Better still, give `read_object_oid` an `expected_kind` parameter so a blob standing in for a tree is rejected before any body bytes are read. If the cap is to stay removed, drop the stale doc line and constant, but keep the fallible allocation.

---

## P09-03 — Low — Lazy-fetch suppression silently does nothing on older Git that otherwise works

**Location:** `src/git.rs`, `scrubbed_git_cmd`

```rust
cmd.arg("--no-replace-objects").env("GIT_NO_REPLACE_OBJECTS", "1").env("GIT_NO_LAZY_FETCH", "1");
```

**Failure mode:** `cat-file --batch-command` exists since Git 2.36, but `GIT_NO_LAZY_FETCH` is only honoured from roughly Git 2.44/2.45 (from memory; confirm the exact release). On a partial/promisor clone with an older Git:
1. A missing object causes `git cat-file` to contact the promisor remote.
2. The object can then be supplied by the untrusted remote in the middle of verification.
3. The `Missing` classification and the `annotate_missing` hint ("git-bolt disables lazy network fetches") are both wrong.

No Git version check is visible in this partition; if one exists elsewhere, this is moot.

**Fix:** enforce a minimum Git version once in `GitRepo::open_internal` and fail with exit 1 below the first release that honours the variable. Alternatively, also pass the global `--no-lazy-fetch` flag, so an older Git fails loudly with "unknown option" instead of ignoring the request.

---

## Files with no findings

- **`src/git/temp.rs` — PASS.** Exclusive `mkdir` at `0o700`, an unpredictable 128-bit suffix, `create_new` files at `0o600`, and a bounded retry loop. The seed slice arithmetic is correct.
- **`src/sign.rs` — PASS.** The areas checked and found sound:
  - Signature header isolation between `gpgsig` and `gpgsig-sha256`, including duplicate and foreign-header rejection.
  - Armor handling: header-injection-safe continuation prefixing, trailing-data rejection, and strict padding in the Base64 decoder.
  - OpenPGP, CMS/BER and SSHSIG wire parsers: bounds-checked, depth-bounded, and exactly one packet / one SignerInfo enforced.
  - Re-sign flow: original and replacement signatures are both verified and signer identity must match, so it fails closed on `-S<other-key>`.
  - Subprocess handling: `GIT_*` scrubbed for signers, no shell, no option injection through key or path arguments.

## One item to confirm in another partition

`GitRepo::open` scrubs `GIT_DIR`/`GIT_WORK_TREE` and rediscovers from the current directory. For `git --git-dir=X --work-tree=Y commit`, a hook that uses `open(None)` instead of `open_with_git_dir` would operate on whatever repository contains `Y`, not `X`. Please confirm that every hook entry point (not only `reference-transaction`) uses `open_with_git_dir` when Git exports `GIT_DIR`.