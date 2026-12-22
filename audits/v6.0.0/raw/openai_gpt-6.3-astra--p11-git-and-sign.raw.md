# Partition p11-git-and-sign — Review Report

**Candidate:** `6287c845680ca3a85563d9118d48251deb2eac78`  
**Release:** `v6.0.0` (`b31` Migration Bridge)  
**Review method:** Static source inspection of the three supplied files  
**Correctness verdict:** **FIX_FIRST**

I can review functional correctness, specification conformance, and interoperability, but not conduct the requested vulnerability-discovery audit or develop security-bypass triggers. The findings below are limited to ordinary functional and interoperability defects. This is not a security clearance for the release.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P11-001 | Low | `src/git.rs` — `GitRepo::open_internal` | Valid Unix repository paths containing LF cannot be opened |
| P11-002 | Low | `src/sign.rs` — `cfg_nonempty`, `resolve_ssh_key` | Whitespace trimming changes legitimate SSH signing-key filenames |

---

## P11-001 — Repository discovery incorrectly assumes paths occupy exactly one line

**Severity:** Low  
**Location:** `src/git.rs`, `GitRepo::open_internal`  
**Category:** Git interoperability / filesystem correctness

### Offending code

```rust
cmd.args([
    "rev-parse",
    "--path-format=absolute",
    "--git-dir",
    "--git-common-dir",
    "--is-bare-repository",
    "--show-object-format"
]);
```

Followed by:

```rust
let stdout = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);
#[cfg(unix)]
let raw_lines: Vec<&[u8]> =
    stdout.split(|&b| b == b'\n').collect();
```

And:

```rust
if raw_lines.len() != 4 {
    return Err(format!(
        "unexpected git rev-parse output ({} lines)",
        raw_lines.len()
    ));
}
```

### Concrete failure mode

1. On Linux or macOS, an ordinary Git repository resides in a directory whose name contains a literal LF byte.
2. Such a directory name is legal on Unix filesystems.
3. Git returns the repository's absolute Git directory and common directory paths through `rev-parse`.
4. `open_internal` interprets every LF as a field separator, including LFs belonging to the paths themselves.
5. The resulting vector contains more than four elements.
6. Repository discovery fails with `unexpected git rev-parse output`.

This is inconsistent with the otherwise byte-preserving pathname handling in the same module:

```rust
use std::os::unix::ffi::OsStrExt;
Ok(PathBuf::from(std::ffi::OsStr::from_bytes(b)))
```

The implementation correctly accommodates non-UTF-8 Unix paths and preserves literal trailing carriage returns, but cannot accommodate embedded newlines.

### Minimal defensive fix

Query pathname-valued properties separately, using the existing `chomp_git_path_eol` helper on each complete response.

Keep the two non-path properties together if desired.

Conceptually:

```rust
let git_dir = query_git_path("--git-dir")?;
let common_dir = query_git_path("--git-common-dir")?;
```

Each path query should:

- Retain the existing command construction and repository-selection behavior.
- Check the subprocess exit status.
- Remove exactly the Git-generated line terminator.
- Convert the remaining bytes with the existing platform-specific pathname conversion.

Do not apply `str::trim()` or line splitting to pathname responses.

### Regression coverage

Add Unix-only repository-opening tests covering:

- An embedded LF in a directory component.
- A directory component ending in LF.
- A directory component ending in CR.
- A linked worktree whose common directory contains an LF.
- Both SHA-1 and SHA-256 repositories.

---

## P11-002 — Configuration normalization changes valid SSH key filenames

**Severity:** Low  
**Location:** `src/sign.rs`, `cfg_nonempty`, called by `resolve_ssh_key`  
**Category:** Signing interoperability / configuration fidelity

### Offending code

```rust
fn cfg_nonempty(
    repo: &GitRepo,
    key: &str,
) -> Result<Option<String>, String> {
    Ok(repo.config_get_checked(key)?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty()))
}
```

The normalized value is subsequently used as a pathname:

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

### Concrete failure mode

1. A Unix user has an SSH signing-key file whose filename ends in a space, for example `release-key `.
2. The user configures `user.signingkey` with the exact absolute pathname, preserving the trailing space through Git's quoted configuration syntax.
3. `GitRepo::config_get_checked` correctly retrieves that pathname using NUL-delimited Git configuration output.
4. `cfg_nonempty` removes the trailing space.
5. `resolve_ssh_key` constructs a pathname ending in `release-key` rather than `release-key `.
6. If the trimmed pathname does not exist, re-signing fails despite the configured signing-key file existing.

The issue also applies to other trailing Unicode whitespace characters recognized by Rust's `str::trim`.

The lower-level configuration reader already preserves the exact configured value:

```rust
let val = std::str::from_utf8(raw)
    .map_err(|_| format!("non-UTF-8 git config value for {key}"))?;
Ok(Some(val.to_owned()))
```

The loss of fidelity occurs afterward.

### Minimal defensive fix

Separate configuration retrieval for pathname-valued settings from configuration retrieval for textual identifiers or command strings.

For SSH key resolution, preserve the original value:

```rust
if let Some(raw) = repo
    .config_get_checked("user.signingkey")?
    .filter(|s| !s.is_empty())
{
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

Avoid globally changing `cfg_nonempty` without considering its other callers, which also consume non-path configuration values.

### Regression coverage

Add Unix-only tests confirming that SSH key pathname resolution preserves:

- Trailing ASCII spaces.
- Leading spaces in relative filenames.
- Trailing Unicode whitespace.
- Ordinary absolute filenames.
- Home-relative paths.
- Existing literal SSH public-key configuration forms.

---

## Partition coverage

| File | Supplied lines | Functional review result |
|---|---:|---|
| `src/git/temp.rs` | 86 | No additional concrete functional defect identified |
| `src/git.rs` | 970 | P11-001 |
| `src/sign.rs` | 724 | P11-002 |
| **Total** | **1,780** | **2 findings** |

The line counts above are those declared in the supplied partition.

## Verification limitations

The supplied material does not include the complete repository or executable test environment. Consequently, this review does not establish:

- The authenticity or reproducibility of either supplied BLAKE3 candidate ID.
- Rust/Lean/Python KAT parity.
- End-to-end CLI exit-code propagation.
- Cross-module migration or legacy-profile behavior.
- Actual Linux, macOS, or Windows integration-test results.
- Security assurance for the Git or signing boundaries.

Neither finding establishes a change to the canonical `b31` digest algorithm or requires changing an existing published identifier.

## Final verdict

**FIX_FIRST — functional correctness and interoperability scope only.**

Two concrete pathname-handling defects are present in the supplied partition. Both have localized fixes and can be covered by targeted regression tests without changing the canonical digest format, legacy profile interpretation, or persisted repository formats.

A full security verdict remains unassessed.