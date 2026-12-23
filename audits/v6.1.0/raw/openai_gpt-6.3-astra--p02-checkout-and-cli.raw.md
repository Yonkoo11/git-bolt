# git-bolt v6.1.0 — Partition p02-checkout-and-cli

I can review the supplied source for ordinary functional correctness, portability, and documentation consistency. I can’t perform targeted vulnerability discovery or develop triggers for bypassing the integrity protections of this release candidate.

The following findings are limited to non-security correctness and usability issues identifiable through static review.

**Review scope:** The six supplied source files. The repository, candidate commit, and canonical digest have not been independently retrieved or verified. No compilation or platform-specific testing was performed.

## Findings summary

| ID | Severity | Finding |
|---|---|---|
| P02-C01 | Medium | `--no-shallow` has inconsistent semantics between verification scopes |
| P02-C02 | Low | Distinct non-UTF-8 filenames produce indistinguishable diagnostics |
| P02-C03 | Low | Checkout reports do not distinguish explicitly requested tree verification from unavailable history |
| P02-C04 | Low | Generated command usage incorrectly presents combinable options as separate invocation forms |

---

## P02-C01 — Medium — Inconsistent `--no-shallow` semantics

**Location:** `src/checkout.rs`, `verify_checkout`, `Scope::Tree` branch.

```rust
if !opts.allow_shallow && verifier.repo.has_shallow_grafts() {
    return Err(BoltError::policy(
        "this repository is a shallow clone (--no-shallow)"
    ));
}
```

Compare with `src/chain/verify.rs`, `Open::new`:

```rust
let cut = verifier.allow_shallow
    && !parents.is_empty()
    && repo.is_shallow_graft(&oid);
```

And `src/help.rs`:

```rust
const NO_SHALLOW: &str =
    "Fail if a part of the history is missing here.";
```

**Concrete failure mode**

The two scopes use different definitions of shallow history:

- Tree scope explicitly tests repository-wide shallow-graft presence.
- Commit scope walks the selected history and, when shallow history is disallowed, attempts to resolve its parents.

The existing test `where_history_is_missing_there_is_a_digest_of_the_files_alone` already documents that Git can mark a parentless initial commit as shallow even though none of that commit's history is missing.

Consequently, a repository reporting such a shallow graft can receive a tree-scope rejection even though the selected commit has complete history.

This distinction is not explained by the shared help text.

**Minimal defensive fix**

Define the intended semantics explicitly and document them consistently. If tree scope intentionally rejects any repository containing shallow grafts, give it scope-specific help:

```rust
(
    "--no-shallow",
    "Require complete history. With --tree-only, reject repositories \
     marked as shallow.",
),
```

Add regression coverage for:

- A genuinely truncated history.
- A parentless initial commit marked shallow.
- A complete selected history in a repository containing other shallow history.

The intended outcomes should be specified before changing the verification policy.

---

## P02-C02 — Low — Distinct non-UTF-8 filenames produce indistinguishable diagnostics

**Location:** `src/checkout.rs`, `join_rel`.

```rust
fn join_rel(prefix: &str, name: &[u8]) -> String {
    let part = String::from_utf8_lossy(name);
    if prefix.is_empty() {
        part.into_owned()
    } else {
        format!("{prefix}/{part}")
    }
}
```

Also relevant:

- `WalkState::walk`
- `WalkState::note_mismatch`
- `SubmoduleNote::path`

**Concrete failure mode**

Unix filesystems permit filenames containing arbitrary non-NUL bytes other than `/`.

For example, these two distinct filename byte sequences are valid:

```rust
b"report-\x80.txt"
b"report-\x81.txt"
```

Both become the following string through `String::from_utf8_lossy`:

```text
report-�.txt
```

Multiple checkout differences can consequently be reported under identical displayed paths, making it impossible to identify which file corresponds to which diagnostic.

The actual Unix lookup uses `OsStr::from_bytes`, so this particular defect concerns reporting rather than filename comparison.

**Minimal defensive fix**

Use a reversible representation of invalid filename bytes for human-readable diagnostics. Escape literal backslashes as well so that escaped byte sequences remain distinguishable from real filenames.

For example, the two diagnostics should render as:

```text
report-\x80.txt
report-\x81.txt
```

Keep raw `OsStr` or byte representations for filesystem operations and perform display conversion only at the reporting boundary.

Add a Unix-only regression test asserting distinct rendered names:

```rust
#[cfg(unix)]
#[test]
fn distinct_invalid_utf8_names_have_distinct_diagnostics() {
    assert_ne!(
        join_rel("", b"report-\x80.txt"),
        join_rel("", b"report-\x81.txt"),
    );
}
```

The current implementation would fail this test.

---

## P02-C03 — Low — Checkout output does not distinguish why a commit digest is unavailable

**Location:** `src/commands.rs`, `verify_checkout`.

```rust
if let Some(digest) = report.digest {
    println!("  digest:  {}", Digest::new(digest));
} else {
    println!("  files:   {}", Digest::new(report.files_digest));
}
```

Related declarations in `src/chain/verify.rs`:

```rust
pub struct Verified {
    /// `None` where a part of the history is missing.
    pub digest: Option<B3Digest>,
    pub stamp: Stamp,
    pub missing: Option<GitOid>,
}
```

And `src/checkout.rs`:

```rust
Scope::Tree => {
    // ...
    (None, files_digest)
}
```

**Concrete failure mode**

Two semantically different situations produce the same digest-output format:

1. The user explicitly requested `--tree-only`.
2. The user requested ordinary commit verification, but a history digest was unavailable in an allowed shallow repository.

In both situations, the CLI prints:

```text
  files:   <digest>
```

The report does not explain why the commit digest is absent. The underlying verifier already differentiates missing history, but `CheckoutReport` does not retain that information.

This makes successful command output less informative, particularly in CI logs where the invocation may not appear alongside the result.

**Minimal defensive fix**

At minimum, distinguish the two cases using the existing options:

```rust
if let Some(digest) = report.digest {
    println!("  digest:  {}", Digest::new(digest));
} else {
    println!("  files:   {}", Digest::new(report.files_digest));

    if opts.scope == Scope::Tree {
        println!("  history: not requested (--tree-only)");
    } else {
        println!("  history: incomplete (shallow clone)");
    }
}
```

For the library API, consider retaining the verifier's missing-history information in `CheckoutReport` so callers can make the same distinction without reconstructing it from their options.

---

## P02-C04 — Low — Generated usage presents combinable options as separate invocation forms

**Location:** `src/help.rs`, `COMMANDS`, `"verify checkout"` entry.

```rust
usage: &[
    "[<commit>] [--expect <digest>] [--strict | --tree-only]",
    "[--no-shallow] [--skip-submodules]",
],
```

Combined with `src/cli.rs`, `Command::usage`:

```rust
lines.map(|(n, line)| {
    format!(
        "{} git bolt {} {line}",
        if n == 0 { "usage:" } else { "      " },
        self.name
    )
    .trim_end()
    .to_owned() + "\n"
}).collect()
```

**Concrete failure mode**

The generated usage is:

```text
usage: git bolt verify checkout [<commit>] [--expect <digest>] [--strict | --tree-only]
       git bolt verify checkout [--no-shallow] [--skip-submodules]
```

This convention normally represents two distinct invocation forms rather than a wrapped continuation.

However, the parser permits combinations such as:

```text
git bolt verify checkout HEAD --strict --no-shallow --skip-submodules
```

The existing usage test checks only whether the set of option names matches the option table. It cannot detect incorrectly represented option combinations.

The same representation issue occurs in the `verify pins` and `lock` entries.

**Minimal defensive fix**

Distinguish usage alternatives from continuation lines in the command specification. The resulting text should look like:

```text
usage: git bolt verify checkout [<commit>] [--expect <digest>]
                               [--strict | --tree-only]
                               [--no-shallow] [--skip-submodules]
```

Preserve separate invocation forms for commands such as `tag`, where the alternatives genuinely represent different modes.

Add a generated-help snapshot test for `verify checkout`.

---

## Review limitations

The following implementation dependencies were referenced but not supplied:

| Component | Relevant responsibility |
|---|---|
| `src/git.rs` | Repository discovery, object access, revision resolution |
| `src/copies.rs` | Duplicate-object handling |
| `src/tag.rs` | Tag peeling and stated-digest semantics |
| `src/chain/hash.rs` | Tree and file digest computation |
| `src/chain/cache.rs` | Digest and verification caching |
| `src/chain/parallel.rs` | History prefetch behavior |
| `src/text.rs` | Diagnostic and terminal rendering |
| `src/fsutil.rs` | Platform-specific path handling |
| CLI entry point | Output-error handling and process exit status |

The supplied source alone is therefore insufficient to establish end-to-end functional behavior for those components.

## Review disposition

**Four non-security correctness and usability findings: one Medium and three Low.**

This is a limited static correctness review, not a security certification or a complete release-readiness assessment. A `PASS — no concrete defects found` disposition would not be justified.