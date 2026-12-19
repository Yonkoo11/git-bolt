# `git-bolt` v5.0.0 — p11-cli-release

I can review the supplied code for ordinary functional correctness, CLI behavior, and specification consistency. I can’t conduct the requested targeted vulnerability-discovery or verification-bypass audit.

The following are concrete **non-security correctness findings** from static inspection of the supplied source. I have not executed the candidate or independently checked out the repository.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P11-001 | Medium | `src/main.rs::cmd_verify_history` | JSON output failures can return success |
| P11-002 | Medium | `src/main.rs::main` | Diagnostic output failures can replace documented exit codes with a panic |
| P11-003 | Low | `src/main.rs::cmd_verify_all` | Implicit history verification accepts `--json` inconsistently depending on argument order |

## P11-001 — Medium — JSON output failures can return success

**Location:** `src/main.rs`, `cmd_verify_history`

**Offending code:**

```rust
if json {
    use std::io::Write;
    let _ = writeln!(std::io::stdout(), "{}", format_inspection_json(&report, links.as_ref()));
}
status_res?;
```

The function subsequently completes with:

```rust
Ok(())
```

### Concrete failure mode

1. A caller invokes `git bolt verify history HEAD --json` against a valid repository.
2. The verification succeeds.
3. The output destination encounters an I/O error, such as a full filesystem.
4. `writeln!` returns an error, which `let _ =` explicitly discards.
5. The command can return exit `0` despite failing to deliver its requested JSON result.

This matters for automation that depends on both the process status and the generated report.

On Linux, a straightforward functional regression test is redirecting JSON output to `/dev/full`:

```sh
git bolt verify history HEAD --json > /dev/full
```

A successful verification with failed output should not be reported as a fully successful command.

### Minimal defensive fix

Retain the output result and propagate it **after** evaluating the verification result and applicable strictness requirements, so an output error does not supersede an existing verification failure.

```rust
let output_res = if json {
    use std::io::Write;

    let mut stdout = std::io::stdout().lock();

    writeln!(
        stdout,
        "{}",
        format_inspection_json(&report, links.as_ref())
    )
    .and_then(|()| stdout.flush())
    .map_err(|e| {
        BoltError::policy(format!("write JSON report: {e}"))
    })
} else {
    Ok(())
};

status_res?;
```

Then, after the existing strictness checks, before successful completion:

```rust
output_res?;
```

This preserves the original verification error when one exists while rejecting an unsuccessful report write.

---

## P11-002 — Medium — Diagnostic output failures can replace documented exit codes with a panic

**Location:** `src/main.rs`, `main`

**Offending code:**

```rust
match res {
    Ok(()) => ExitCode::SUCCESS,
    Err(err) => {
        eprintln!("git-bolt: error: {}", err.report());
        ExitCode::from(err.exit_code())
    }
}
```

The same pattern occurs in early argument-processing errors:

```rust
eprintln!("git-bolt: error: non-UTF-8 command-line argument");
return ExitCode::from(1);
```

### Concrete failure mode

Rust's `eprintln!` macro panics if writing to standard error fails.

1. A command produces a normal, classified `BoltError`.
2. The dispatcher enters the `Err(err)` branch.
3. The standard-error destination fails during the diagnostic write.
4. `eprintln!` panics.
5. Execution never reaches `ExitCode::from(err.exit_code())`.

Depending on the panic configuration, the process can terminate with Rust's panic exit status or an abnormal termination instead of the documented application exit code.

For example, an ordinary unknown-subcommand error should consistently return `1`, including when diagnostic output is unavailable.

### Minimal defensive fix

Make diagnostic writes best-effort and return the classified status independently of whether the diagnostic was delivered.

```rust
use std::io::{self, Write};

match res {
    Ok(()) => ExitCode::SUCCESS,
    Err(err) => {
        let code = err.exit_code();

        let _ = writeln!(
            io::stderr().lock(),
            "git-bolt: error: {}",
            err.report()
        );

        ExitCode::from(code)
    }
}
```

Apply the same convention to early error returns in `main`.

Here, unlike P11-001, intentionally ignoring the write error is appropriate: the command already has a meaningful failure status to return.

---

## P11-003 — Low — Implicit history verification handles `--json` inconsistently depending on argument order

**Location:** `src/main.rs`, `cmd_verify_all`

**Offending code:**

```rust
"--json" => {
    return Err(BoltError::policy(
        "`git bolt verify` does not support `--json` directly (use `git bolt verify history --json` or `git bolt check --json`)",
    ));
}
```

Combined with:

```rust
other if !other.starts_with('-') => {
    if seen_all_only_flag {
        return Err(BoltError::policy(format!(
            "cannot combine `verify` options with revision `{other}` (use `git bolt verify history {other}`)"
        )));
    }
    return cmd_verify_history(args, "verify history");
}
```

The delegated history parser accepts:

```rust
"--json" => json = true,
```

### Concrete failure mode

Consider two invocations with identical arguments in different orders:

```sh
git bolt verify HEAD --json
```

```sh
git bolt verify --json HEAD
```

The first encounters `HEAD` before `--json`, delegates the entire argument slice to `cmd_verify_history`, and accepts JSON output.

The second encounters `--json` first and immediately returns a usage error.

The same inconsistency exists between:

```sh
git bolt verify --strict --json
```

and:

```sh
git bolt verify --json --strict
```

This makes the implicit history-verification interface order-dependent even though the explicit history parser supports both orders.

### Minimal defensive fix

Defer the `--json` rejection until command-mode selection is complete.

For example, introduce:

```rust
let mut requested_json = false;
```

Replace the immediate rejection with:

```rust
"--json" => requested_json = true,
```

Retain the existing history-mode delegation, which reparses the original argument slice. Immediately after the argument loop, before opening the repository, add:

```rust
if requested_json {
    return Err(BoltError::policy(
        "`git bolt verify` does not support `--json` directly \
         (use `git bolt verify history --json` or \
         `git bolt check --json`)",
    ));
}
```

This preserves the distinction between aggregate verification and history verification while removing argument-order dependence.

## Recommended functional regression tests

| Test | Expected behavior |
|---|---|
| Successful history verification with unavailable JSON output | Nonzero exit |
| Failed history verification with unavailable JSON output | Original classified verification exit |
| Unknown subcommand with unavailable stderr | Exit `1`, no panic |
| `verify HEAD --json` versus `verify --json HEAD` | Identical command-mode selection |
| `verify --strict --json` versus `verify --json --strict` | Identical command-mode selection |
| `verify --json` without history selection | Consistent documented usage error |

## Partition disposition

**Three functional correctness findings: two Medium, one Low.**

The supplied source supports these findings without relying on assumptions about the implementations of imported library functions. This is not a security clearance, a complete release-integrity assessment, or a `PASS` determination for the requested partition.