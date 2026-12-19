## Partition p09-git-sign — Correctness and interoperability review

**Result: 2 concrete interoperability defects identified.**

I can review ordinary Rust correctness, Git compatibility, and specification conformance, but not conduct targeted vulnerability discovery or develop verification-bypass scenarios against this release candidate.

The following findings are based on static inspection of all three supplied source files. They concern legitimate inputs and normal operating conditions, rather than adversarial exploitation.

| ID | Severity | Location | Finding |
|---|---|---|---|
| P09-001 | Low | `src/git.rs` — `GitRepo::open_internal` | Valid Unix repository paths containing newlines cannot be opened |
| P09-002 | Low | `src/sign.rs` — `cfg_nonempty`, `resolve_ssh_key` | Whitespace trimming changes valid SSH signing-key filenames |

---

### P09-001 — Valid Unix repository paths containing newlines cannot be opened

**Severity:** Low  
**Location:** `src/git.rs` — `GitRepo::open_internal`

#### Offending code

```rust
cmd.args(["rev-parse", "--path-format=absolute", "--git-dir",
          "--git-common-dir", "--is-bare-repository", "--show-object-format"]);
```

Followed by:

```rust
let stdout = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);
#[cfg(unix)]
let raw_lines: Vec<&[u8]> = stdout.split(|&b| b == b'\n').collect();
```

And:

```rust
if raw_lines.len() != 4 {
    return Err(format!("unexpected git rev-parse output ({} lines)", raw_lines.len()));
}
```

#### Concrete failure mode

1. A user creates a normal Git repository beneath a Unix directory whose name contains a literal LF character.
2. Git successfully initializes and operates on that repository.
3. `GitRepo::open_internal` requests two absolute pathnames and two scalar properties in one newline-delimited response.
4. A literal newline in either pathname is indistinguishable from a record delimiter.
5. `raw_lines.len()` exceeds four, and repository discovery fails.

This is inconsistent with the otherwise careful handling of arbitrary Unix pathname bytes elsewhere in this module. In particular, `chomp_git_path_eol` explicitly preserves literal trailing carriage returns on Unix, but the combined discovery response cannot preserve embedded newlines.

**Impact:** Legitimate repositories become unusable through `GitRepo::open`, independently of their object format or contents.

#### Minimal defensive fix

Request each pathname separately rather than decoding multiple arbitrary pathnames from newline-delimited output.

Use separate invocations equivalent to:

```text
git rev-parse --path-format=absolute --git-dir
git rev-parse --path-format=absolute --git-common-dir
git rev-parse --is-bare-repository --show-object-format
```

For each pathname response:

```rust
let raw = chomp_git_path_eol(&out.stdout);
let path = path_from_bytes(raw)?;
```

Retain the existing byte-preserving Unix conversion through `OsStrExt`. Only the two scalar properties should require line-oriented parsing.

Ensure each invocation receives the same repository-selection arguments as the original discovery command.

**Recommended regression coverage:**

- Ordinary Unix repository beneath a directory containing LF.
- Linked worktree beneath a directory containing LF.
- Bare repository beneath a directory containing LF.
- Existing trailing-CR pathname behavior.

---

### P09-002 — Whitespace trimming changes valid SSH signing-key filenames

**Severity:** Low  
**Location:** `src/sign.rs` — `cfg_nonempty`, `resolve_ssh_key`

#### Offending code

```rust
fn cfg_nonempty(repo: &GitRepo, key: &str) -> Result<Option<String>, String> {
    Ok(repo.config_get_checked(key)?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty()))
}
```

Used by:

```rust
if let Some(raw) = cfg_nonempty(repo, "user.signingkey")? {
    if let Some(pk) = literal_ssh_key(&raw) {
        return Ok(SshKey::Literal(pk.to_owned()));
    }
    let path = expand_cfg_path(repo, "user.signingkey", raw)?;
    let safe_path = if path.starts_with('-') {
        format!("./{path}")
    } else {
        path
    };
    return Ok(SshKey::File(safe_path));
}
```

#### Concrete failure mode

1. A Unix user configures `user.signingkey` to an absolute SSH key filename ending in a literal space.
2. The value is stored using Git's quoted configuration syntax, preserving the trailing space.
3. `GitRepo::config_get_checked` correctly retrieves the complete value using `git config --null`.
4. `cfg_nonempty` removes the trailing space through `str::trim()`.
5. `resolve_ssh_key` passes a different pathname to the SSH signing program.
6. Re-signing fails because the configured key cannot be found at the modified pathname.

For example, these are distinct Unix pathnames:

```text
/home/alice/.ssh/release-key
/home/alice/.ssh/release-key␠
```

Here `␠` represents an actual trailing space.

The issue also extends to other leading or trailing Unicode whitespace recognized by Rust's `str::trim()`.

**Impact:** A valid Git signing configuration can work with ordinary Git operations but fail during `git-bolt` re-signing.

#### Minimal defensive fix

Retrieve pathname-bearing configuration values without destructively normalizing them.

In `resolve_ssh_key`, replace:

```rust
if let Some(raw) = cfg_nonempty(repo, "user.signingkey")? {
```

with:

```rust
if let Some(raw) = repo
    .config_get_checked("user.signingkey")?
    .filter(|s| !s.is_empty())
{
```

Preserve the original string when passing it to `expand_cfg_path`.

Keep whitespace normalization separate for configuration values whose grammar explicitly permits it. Do not globally change `cfg_nonempty` without reviewing its other consumers, since command strings and non-path signing identifiers have different parsing requirements.

**Recommended regression coverage:**

- Absolute SSH key pathname ending in a space.
- Relative SSH key pathname beginning with a space.
- Ordinary SSH key pathname containing internal spaces.
- Explicitly quoted Git configuration values.
- Existing literal `key::` configuration behavior.

---

## File coverage

| Source file | Ordinary correctness and interoperability review |
|---|---|
| `src/git/temp.rs` | No additional concrete finding identified within this scope. |
| `src/git.rs` | P09-001 |
| `src/sign.rs` | P09-002 |

## Review limitations

This is a source-level review of the supplied partition, not a completed security certification of commit `750d3c44fa62cf21fa926a0093a4907fac3f3917`. No compilation, platform execution, integration tests, or independent repository checkout was performed.

The implementation of the canonical digest profiles, Notebook, Frontier cache, parallel walker, lookup index, hooks, and CLI exit-code mapping is outside the supplied partition and cannot be assessed from these files alone.

**Disposition:** Two low-severity interoperability corrections recommended. A partition-wide `PASS — no concrete defects found.` would therefore be inappropriate.