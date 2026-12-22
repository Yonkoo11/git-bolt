# git-bolt v6.0.0 — Partition p13-cli-and-release

**Verdict: `FIX_FIRST` — correctness and release-conformance review.**

I reviewed all three supplied files for functional correctness, CLI behavior, migration reporting, error classification, and release reproducibility. I can provide those findings and corresponding defensive engineering recommendations, but not a targeted vulnerability-discovery assessment or security-bypass triggers.

This is a static review of the supplied source, not an independently built or executed verification of commit `6287c845680ca3a85563d9118d48251deb2eac78`. Findings that would require inspecting omitted library implementations are explicitly distinguished from defects established by this partition.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P13-01 | High | `src/main.rs::cmd_migrate` | Default repository migration silently skipped when repository initialization fails |
| P13-02 | Medium | `src/main.rs::cmd_migrate` | Migration inventory excludes trailer-only legacy anchor tags |
| P13-03 | Medium | `src/main.rs::cmd_migrate` | Incomplete migration inventory reported as successful |
| P13-04 | Medium | `src/main.rs::cmd_doctor` | Doctor collapses diagnostic failures into policy exit code 1 |
| P13-05 | Medium | `src/main.rs` — CLI output | Infallible stdout macros can terminate outside the documented exit-code contract |
| P13-06 | Medium | `.github/workflows/release-artifacts.yml` | Same-source-commit assertion covers only three of six independent builders |
| P13-07 | Low | `src/main.rs::subcommand_help` | Repair documentation promises behavior explicitly excluded by the v6 repair contract |

---

## P13-01 — Default repository migration silently skipped on initialization failure

**Severity:** High  
**Location:** `src/main.rs`, `cmd_migrate`

### Offending code

```rust
let mut targets: Vec<Option<PathBuf>> = repos.into_iter().map(Some).collect();
if targets.is_empty() && !no_repo && GitRepo::open(None).is_ok() {
    targets.push(None);
}
for repo_opt in targets {
    let mut repo = GitRepo::open(repo_opt.as_deref()).map_err(BoltError::policy)?;
```

### Concrete failure mode

The command's documented default behavior is:

> scan any listed repositories (or the current repository unless `--no-repo`)

However, `GitRepo::open(None).is_ok()` discards the distinction between an absent repository and an operational failure.

1. A user runs `git bolt migrate` from an existing repository.
2. The legacy Notebook is loaded and its blob/tree observations are merged into the destination.
3. Opening the current repository fails because of an ordinary Git initialization or repository-access error.
4. `.is_ok()` returns `false`.
5. `targets` remains empty.
6. No repository scan occurs, and the function reaches `Ok(())`.

The user receives exit 0 even though the requested repository migration never happened. In particular, fresh `b31` commit measurements have not been recorded.

This is material for a migration bridge preceding removal of legacy compatibility.

### Minimal defensive fix

Do not use successful repository initialization as the condition for scheduling the requested operation.

```rust
let mut targets: Vec<Option<PathBuf>> =
    repos.into_iter().map(Some).collect();

if targets.is_empty() && !no_repo {
    targets.push(None);
}

for repo_opt in targets {
    let mut repo = GitRepo::open(repo_opt.as_deref())
        .map_err(BoltError::policy)?;
    // Existing scan and inventory logic.
}
```

If running outside a repository without `--no-repo` must remain supported, distinguish a typed `NotARepository` result from actual initialization failures. Only the former should permit an explicitly reported skip.

---

## P13-02 — Migration inventory excludes trailer-only legacy anchor tags

**Severity:** Medium  
**Location:** `src/main.rs`, `cmd_migrate`, tag inventory

### Offending code

```rust
if let Ok(tags) = repo.for_each_ref_oid(Some("refs/tags")) {
    let (mut n_b31, mut n_v0, mut n_h1) = (0usize, 0usize, 0usize);
    for (refname, _) in tags {
        match git_bolt::hex::extract_digest_pin_from_refname(&refname) {
            Ok(Some(git_bolt::hex::CommitDigestPin::B31(_))) => n_b31 += 1,
            Ok(Some(git_bolt::hex::CommitDigestPin::H3(_))) => n_v0 += 1,
            Ok(Some(git_bolt::hex::CommitDigestPin::LegacyH1(_))) => n_h1 += 1,
            Ok(None) | Err(_) => {}
        }
    }
```

### Concrete failure mode

The CLI supports annotated anchors independently of digest-bound tag names. The creation help establishes that `--digest-name` is optional:

```text
git bolt tag <name> [<rev>] [-m <msg>] [--unsigned] [--digest-name]
```

Consequently, an ordinary annotated tag can contain a legacy `Bolt-Commit` or `Bolt-Tree` trailer without carrying a digest in its refname.

1. A repository contains legacy annotated anchor tags named, for example, `v5.0.0` and `v5.1.0`.
2. These tags carry their frozen profile assertions in their annotated tag messages.
3. `git bolt migrate` enumerates the tag refs.
4. The tag object OIDs are discarded by `for (refname, _)`.
5. Refname-only extraction returns `Ok(None)`.
6. The command reports no corresponding legacy anchors.

If all legacy anchors use ordinary annotated names, the tag inventory can disappear completely.

The output therefore undercounts precisely the artifacts the migration command is intended to inventory before 7.0.

### Minimal defensive fix

Use a shared, read-only anchor classification API that examines both:

- Digest-bound refnames.
- Recognized anchor trailers in annotated tag objects.

Reuse the existing anchor parser rather than implementing another trailer grammar in `main.rs`.

Count an anchor only once when both the name and annotated message identify the same profile. Report unclassifiable or contradictory metadata separately.

If a full inventory is deliberately out of scope, rename the existing output to **“digest-bound tag names”** and narrow the migration help accordingly. That is less desirable than implementing the complete inventory.

---

## P13-03 — Incomplete migration inventory reported as successful

**Severity:** Medium  
**Location:** `src/main.rs`, `cmd_migrate`, lockfile/index/tag diagnostics

### Offending code

Lockfile:

```rust
if lock_path.is_file()
    && let Ok(text) = fs::read_to_string(&lock_path)
{
    let first = text.lines().next().unwrap_or("");
```

Index:

```rust
Ok(None) | Err(_) => {}
```

Tag enumeration:

```rust
if let Ok(tags) = repo.for_each_ref_oid(Some("refs/tags")) {
```

### Concrete failure mode

Three independent inventory operations discard operational errors.

For example:

1. The repository scan completes successfully.
2. The workflow lockfile exists but cannot be read as UTF-8, or its contents cannot be read because of an I/O error.
3. The lockfile inspection body is skipped.
4. No diagnostic distinguishes that condition from an absent lockfile.
5. The command returns success.

Likewise, a failed index-version inspection is indistinguishable from a genuinely absent index, and failed tag enumeration is indistinguishable from an empty tag collection.

A successful migration report therefore does not establish that the promised inventory was completed.

### Minimal defensive fix

Distinguish **absent**, **present and classified**, and **inspection failed** for every inventory component.

For the index, preserve the error rather than combining it with absence:

```rust
Ok(None) => {}
Err(e) => {
    return Err(/* preserve the appropriate typed error for e */);
}
```

For the lockfile, reuse the existing absence-aware path helper and propagate read failures:

```rust
if default_path_present(&lock_path).map_err(BoltError::own_files)? {
    let text = fs::read_to_string(&lock_path)
        .map_err(|e| BoltError::own_files(format!(
            "read {}: {e}", lock_path.display()
        )))?;

    // Existing version classification.
}
```

For tags, propagate enumeration errors rather than using `if let Ok(...)`.

Alternatively, if migration inventory is expressly advisory, accumulate diagnostics and print an unambiguous `inventory incomplete` summary. Do not present an incomplete inventory as equivalent to a completed one.

---

## P13-04 — Doctor collapses diagnostic failures into policy exit code 1

**Severity:** Medium  
**Location:** `src/main.rs`, `cmd_doctor`

### Offending code

JSON mode:

```rust
let (ok, out) = doctor_report_json();
println!("{out}");
return if ok { Ok(()) } else {
    Err(BoltError::policy("doctor found one or more problems"))
};
```

Repair mode:

```rust
let report = doctor_repair(mode);
for line in &report.lines {
    println!("{line}");
}
return if report.ok { Ok(()) } else {
    Err(BoltError::policy(
        "doctor --repair left one or more Notebook files as they were (see above)"
    ))
};
```

Human-readable mode:

```rust
if report.ok {
    Ok(())
} else {
    Err(BoltError::policy("doctor found one or more problems above"))
}
```

### Concrete failure mode

The supplied exit-code contract assigns exit 3 to damaged or unreadable git-bolt-owned files.

The doctor CLI, however, receives only a Boolean success indicator and converts every negative result into `BoltError::policy`.

For any underlying doctor result identifying an unrepaired damaged Notebook file and setting `report.ok = false`, the observable result is:

| Condition | Required by supplied contract | CLI result |
|---|---:|---:|
| Configuration/policy problem | 1 | 1 |
| Unreadable Notebook file | 3 | 1 |
| Unrepaired checksum-damaged shard | 3 | 1 |

The CLI has no information with which to recover the intended distinction.

The exact conditions that set `report.ok` require the omitted doctor implementation, but the loss of error classification at this boundary is directly visible.

### Minimal defensive fix

Return a typed diagnostic outcome from all three doctor APIs instead of reducing the outcome to `bool`.

For example:

```rust
struct DoctorReport {
    lines: Vec<String>,
    failure: Option<BoltError>,
}
```

Then preserve it in the CLI:

```rust
for line in &report.lines {
    println!("{line}");
}

match report.failure {
    Some(err) => Err(err),
    None => Ok(()),
}
```

The report-building layer should define deterministic precedence when multiple diagnostic categories occur. JSON and human-readable modes should return equivalent exit classifications.

If doctor is intentionally exempt from the global exit-code contract, that exception needs to be explicit in the specification and command help instead.

---

## P13-05 — Stdout failures can escape the typed exit-code contract

**Severity:** Medium  
**Location:** `src/main.rs`, multiple command handlers

### Offending code

Representative examples:

```rust
println!("git-bolt {}", env!("CARGO_PKG_VERSION"));
```

```rust
println!("{}", dig.to_crockford());
```

```rust
println!("{}", evidence::format_evidence_list(&path)?);
```

```rust
println!("git-bolt verify: OK ({})", ...);
```

Rust's `print!` and `println!` macros panic on stdout write failures.

The file already contains a correct fallible-output pattern in `cmd_verify_history`:

```rust
let mut stdout = std::io::stdout().lock();
writeln!(stdout, "{}", format_inspection_json(&report, links.as_ref()))
    .and_then(|()| stdout.flush())
    .map_err(|e| BoltError::policy(format!("write JSON report: {e}")))
```

It is not consistently applied.

### Concrete failure mode

During ordinary automation, a consumer may close its pipe early or the filesystem receiving redirected command output may run out of space.

A command using `println!` can then panic rather than returning through:

```rust
match res {
    Ok(()) => ExitCode::SUCCESS,
    Err(err) => {
        let code = err.exit_code();
```

With ordinary Rust panic handling, this can produce exit 101 instead of one of the documented exit codes. An aborting panic configuration can produce another platform-dependent result.

This is particularly undesirable for machine-readable commands and commands that perform an operation before printing their final summary.

### Minimal defensive fix

Introduce a shared fallible stdout helper:

```rust
fn print_line(args: std::fmt::Arguments<'_>) -> CliResult {
    use std::io::Write;

    let mut out = std::io::stdout().lock();

    out.write_fmt(args)
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
        .map_err(|e| BoltError::policy(format!("write stdout: {e}")))
}
```

Use it throughout command handlers:

```rust
print_line(format_args!("{}", dig.to_crockford()))?;
```

For commands producing many lines, acquire one stdout lock, write all lines fallibly, and flush once.

Preserve an existing substantive verification error if reporting that error also encounters an output failure.

---

## P13-06 — Same-commit assertion checks only three of six builders

**Severity:** Medium  
**Location:** `.github/workflows/release-artifacts.yml`, `verify-reproducibility`, `verify-macos`, `stage-release-assets`

### Offending code

All builders independently record their source commit:

```yaml
- name: Record the commit this build checked out
  run: git rev-parse HEAD > dist/SOURCE_SHA
```

The staging job then claims:

```yaml
- id: built
  name: Check that each builder compiled the same commit
```

But the implementation compares only:

```sh
cmp dist-x86/SOURCE_SHA dist-arm/SOURCE_SHA
cmp dist-x86/SOURCE_SHA dist-macos/SOURCE_SHA
```

The staging job downloads only these three builder outputs:

- `release-dist-ubuntu-24.04-a`
- `release-dist-ubuntu-24.04-arm`
- `release-dist-macos-15`

The preceding reproducibility jobs compare binary bytes and selected sidecars but do not compare the remaining builders' `SOURCE_SHA` files.

### Concrete failure mode

The workflow contains six independent builders:

| Builder | Source SHA checked? |
|---|---|
| `ubuntu-24.04-a` | Yes |
| `ubuntu-24.04-b` | No |
| `ubuntu-24.04-arm` | Yes |
| `ubuntu-24.04-arm-b` | No |
| `macos-15` | Yes |
| `macos-15-b` | No |

Consider a manually dispatched build against a branch that advances between builder checkouts. A change confined to documentation not included in the corresponding packaged or compiled output can leave the relevant binary artifacts byte-for-byte identical.

The parity comparisons can succeed even though the builders checked out different commits.

Byte reproducibility and identical source revision are distinct assertions. The workflow currently reports both while establishing the latter for only half the builders.

### Minimal defensive fix

Compare the source identities in the parity jobs, which already download all six artifacts.

In `verify-reproducibility`:

```sh
cmp dist-x86-a/SOURCE_SHA dist-x86-b/SOURCE_SHA
cmp dist-x86-a/SOURCE_SHA dist-arm/SOURCE_SHA
cmp dist-x86-a/SOURCE_SHA dist-arm-b/SOURCE_SHA
```

In `verify-macos`:

```sh
cmp dist-macos-a/SOURCE_SHA dist-macos-b/SOURCE_SHA
```

Retain the existing staging comparisons and release-event SHA check. Together these comparisons establish equality across all six recorded source revisions without additional artifact downloads.

---

## P13-07 — Doctor help contradicts the v6 repair contract

**Severity:** Low  
**Location:** `src/main.rs`, `subcommand_help("doctor")`

### Offending code

```text
--repair               Repair each Notebook file that does not load
                       (including `wal.nb`): copy it unchanged to
                       `<file>.damaged-N` beside it, then rewrite it
                       with every record that still parses
```

The documented exclusions mention unreadable files and conflicting records, but not the additional v6 exclusions.

### Concrete failure mode

The supplied v6 requirements expressly state that repair must refuse:

- Checksum-corrupted `GBNB` v3 shards.
- Retired `GBWF` v1 WALs.

Both can be readable files that fail normal loading without containing conflicting records.

The supplied CLI help nevertheless describes them as candidates for automatic salvage and rewriting.

This is operationally significant during migration because users consulting `doctor --help` receive an incorrect description of the recovery guarantees.

### Minimal defensive fix

Replace the repair description with language matching the actual repair eligibility rules:

```text
--repair
    Repair eligible Notebook files by preserving the original
    and recovering validated records. Sweep orphaned temporary
    files.

    Unreadable files, checksum-damaged GBNB v3 shards, and
    retired GBWF v1 WALs are refused unchanged. Conflicting
    records require --set-aside-conflicts where supported.

    Repair does not re-sign or re-checksum damaged v3 shards
    merely because individual records remain parseable.
```

The help should be maintained alongside the repair eligibility rules.

---

## File-by-file disposition

| File | Functional review disposition | Findings |
|---|---|---|
| `src/main.rs` | `FIX_FIRST` | P13-01 through P13-05, P13-07 |
| `install.sh` | No additional concrete functional defect established from supplied source | — |
| `.github/workflows/release-artifacts.yml` | `FIX_FIRST` | P13-06 |

For `install.sh`, the supplied source copy intentionally contains empty release metadata and rejects installation until stamped. The platform selection, Rosetta handling, mandatory SHA-256 comparison, optional BLAKE3 comparison, and binary execution check are internally consistent with the described installer behavior. The generated installer cannot be independently validated without the stamped output and stamping implementation.

## Recommended release-gating regression tests

| Test | Required result |
|---|---|
| Default migration encounters repository initialization failure | Nonzero result; explicit diagnostic |
| Migration outside a repository with `--no-repo` | Notebook-only migration completes normally |
| Migration inventories ordinary annotated legacy anchors | Legacy anchor counts include trailer-only tags |
| Migration encounters an unreadable lockfile | Typed error or explicit incomplete-inventory outcome |
| Index version inspection fails during migration | Failure distinguishable from absent index |
| Doctor reports unrepaired own-file damage | Exit 3 under the supplied global contract |
| Doctor encounters ordinary configuration problems | Exit 1 |
| Human and JSON doctor modes report equivalent failures | Identical typed exit classification |
| CLI stdout becomes unavailable | Controlled error, not a Rust panic |
| Independent builders record different source revisions | Reproducibility job fails even when binary bytes match |
| Doctor help describes v6 repair eligibility | Checksum-damaged shards and retired WAL exclusions explicitly documented |

## Scope limitations

The following cannot be established from these three files alone:

- The actual version nibble produced by `base32::to_crockford_32`, including its use in index output.
- Canonical `b31` digest parity with the Lean model and Python KATs.
- Frozen `v3` reconciliation and history semantics.
- Notebook checksum, WAL recovery, and repair implementations.
- The implementation-level behavior of the Git, evidence, anchor, pins, and index library APIs.
- The contents of the generated, stamped installer.
- Reproduction of the supplied candidate's canonical and frozen IDs.

In particular, the use of a generic Crockford encoder by the index CLI is not enough, by itself, to establish a version-encoding defect without inspecting that encoder.

**Final verdict: `FIX_FIRST`.** The migration command's silent omission of a requested repository scan is the strongest demonstrated release-readiness issue. The incomplete legacy inventory, doctor error classification, and incomplete six-builder source-identity assertion should also be corrected before treating the Migration Bridge release as functionally conformant.