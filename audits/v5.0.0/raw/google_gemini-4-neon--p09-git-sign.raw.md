### Finding 1 — High: Unbounded upfront allocation (`vec![0u8; len]`) in `GitRepo::read_object_oid` panics (`capacity overflow`) or OOM-aborts on crafted/corrupted loose objects

- **ID & Severity**: `P09-01` — **High**
- **Location**: `src/git.rs` — `GitRepo::read_object_oid` (and stale module doc comment / `MAX_METADATA_OBJECT_BYTES`):
  ```rust
  //! - Enforces `MAX_METADATA_OBJECT_BYTES` (64 MiB) before allocating object buffers.
  ...
  pub const MAX_METADATA_OBJECT_BYTES: usize = 64 << 20;
  ...
  /// Read a complete metadata object (`Commit`, `Tree`, `Tag`, or small `Blob`) directly from Git.
  pub fn read_object_oid(&mut self, oid: &GitOid) -> Result<(ObjKind, Vec<u8>), StoreError> {
      let (mut proc, kind, size) = self.begin_batch("contents", oid)?;
      let len = usize::try_from(size).map_err(|_| StoreError::failed("object size exceeds usize"))?;
      let mut buf = vec![0u8; len];
      proc.stdout.read_exact(&mut buf).map_err(|e| StoreError::failed(format!("cat-file body read: {e}")))?;
      proc.read_trailing_lf()?;
      self.batch = Some(proc);
      Ok((kind, buf))
  }
  ```
- **Concrete Failure Mode**:
  1. After `v5.0.0` removed the `MAX_METADATA_OBJECT_BYTES` ceiling on metadata reads, `read_object_oid` now trusts the `<size>` field emitted in the `git cat-file --batch-command` header line to perform an unchecked upfront `vec![0u8; len]` allocation before reading a single byte of object data.
  2. For a crafted or corrupted loose blob object whose zlib header declares a huge size with zero payload bytes (e.g. `zlib("blob 9223372036854775808\0")` on 64-bit, or `zlib("blob 2147483648\0")` on 32-bit), Git's `cat-file --batch-command` obtains `(OBJ_BLOB, size)` from the loose header alone (`oid_object_info_extended`), sees `size >= core.bigFileThreshold`, and writes `<oid> blob <size>\n` to stdout *before* streaming and failing on the truncated zlib body.
  3. Because `usize::try_from(size)` succeeds for `(isize::MAX as u64 + 1)..=(usize::MAX as u64)`, `vec![0u8; len]` immediately **panics with `capacity overflow`** (exit code `101`) instead of returning `Err(StoreError::Failed)` (exit code `1`).
  4. Even for `size <= isize::MAX` (e.g. a 10-byte loose object declaring `blob 1099511627776\0` — 1 TiB), `vec![0u8; len]` requests 1 TiB from the global allocator upfront and **aborts the process (`SIGABRT` / OOM)** before ever discovering that `cat-file` hit EOF after 0 bytes.
  5. Additionally, the module-level security boundary comment (`Enforces MAX_METADATA_OBJECT_BYTES (64 MiB) before allocating object buffers`) no longer matches the implementation.
- **Minimal Defensive Fix**:
  Read the body incrementally from `proc.stdout.by_ref().take(size)` into a `Vec<u8>` with a small capped initial capacity (e.g. `size.min(64 * 1024)`), reading in fixed chunks and using `Vec::try_reserve` before appending so allocation failures and truncated streams both return `Err(StoreError::failed(...))` cleanly without panicking or pre-allocating untrusted sizes:
  ```rust
  pub fn read_object_oid(&mut self, oid: &GitOid) -> Result<(ObjKind, Vec<u8>), StoreError> {
      let (mut proc, kind, size) = self.begin_batch("contents", oid)?;
      let target = usize::try_from(size)
          .ok()
          .filter(|&n| n <= isize::MAX as usize)
          .ok_or_else(|| StoreError::failed("object size exceeds maximum buffer capacity"))?;
      let mut buf = Vec::with_capacity(target.min(64 * 1024));
      let mut limited = proc.stdout.by_ref().take(size);
      let mut chunk = [0u8; 64 * 1024];
      loop {
          let n = limited.read(&mut chunk).map_err(|e| StoreError::failed(format!("cat-file body read: {e}")))?;
          if n == 0 {
              break;
          }
          buf.try_reserve(n).map_err(|_| StoreError::failed("out of memory reading git object"))?;
          buf.extend_from_slice(&chunk[..n]);
      }
      if buf.len() != target {
          return Err(StoreError::failed("cat-file body read: unexpected EOF"));
      }
      proc.read_trailing_lf()?;
      self.batch = Some(proc);
      Ok((kind, buf))
  }
  ```
  Also update the stale module doc comment in `src/git.rs` to describe streaming/fallible allocation instead of enforcing `MAX_METADATA_OBJECT_BYTES`.

---

### Finding 2 — Medium: `SigFormat::program` (`OpenPgp`) ignores empty-value config resets and valueless keys, causing wrong-program execution or hard failures on `~`-prefixed global configs

- **ID & Severity**: `P09-02` — **Medium**
- **Location**: `src/sign.rs` — `SigFormat::program` (`Self::OpenPgp` arm):
  ```rust
  let mut last: Option<(String, String)> = None;
  for entry in raw.split(|&b| b == b'\0') {
      let Some(nl) = entry.iter().position(|&b| b == b'\n') else {
          continue;
      };
      let key = std::str::from_utf8(&entry[..nl]).map_err(|_| "non-UTF-8 gpg program config key")?;
      let val = std::str::from_utf8(&entry[nl + 1..]).map_err(|_| format!("non-UTF-8 {key} path"))?;
      if !val.is_empty() {
          last = Some((key.to_owned(), val.to_owned()));
      }
  }
  match last {
      Some((key, val)) => expand_cfg_path(repo, &key, val),
      None => Ok("gpg".to_owned()),
  }
  ```
- **Concrete Failure Mode**:
  1. In Git (and in `SigFormat::Ssh` / `SigFormat::X509` via `cfg_path`), setting an empty value such as `gpg.program =` or `gpg.openpgp.program =` in a higher-precedence config (e.g. repo `.git/config`) resets a lower-precedence assignment (e.g. `~/.gitconfig`) back to stock `"gpg"`.
  2. Because `if !val.is_empty()` skips empty values instead of clearing `last`:
     - If `~/.gitconfig` sets `gpg.program = /custom/gpg` and `.git/config` resets `gpg.program =` (or `gpg.openpgp.program =`), Git signs the commit with stock `gpg`, whereas `git-bolt` ignores the reset and invokes `/custom/gpg` to verify and re-sign.
     - Worse, if `~/.gitconfig` sets a tilde-prefixed path `gpg.program = ~/bin/gpg` and `.git/config` resets `gpg.program =`, `last` remains `Some(("gpg.program", "~/bin/gpg"))`, and `expand_cfg_path(repo, "gpg.program", ...)` calls `git config --null --type=path --get -- gpg.program`, which reads the repo-level empty value `""` and hard-fails re-signing with `Err("empty gpg.program path")`.
  3. Additionally, a valueless boolean-style entry (`[gpg]\n\tprogram` without `=`, which produces an entry with no `\n` under `--null`) is silently skipped via `continue`, falling back to an earlier config entry instead of failing closed as Git does.
- **Minimal Defensive Fix**:
  Clear `last` on empty values (matching Git's last-assignment-wins semantics and `Ssh`/`X509`) and fail closed on valueless entries:
  ```rust
  let nl = entry.iter().position(|&b| b == b'\n').ok_or("missing value for gpg program config key")?;
  let key = std::str::from_utf8(&entry[..nl]).map_err(|_| "non-UTF-8 gpg program config key")?;
  let val = std::str::from_utf8(&entry[nl + 1..]).map_err(|_| format!("non-UTF-8 {key} path"))?;
  last = if val.is_empty() { None } else { Some((key.to_owned(), val.to_owned())) };
  ```