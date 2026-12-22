# git-bolt 6.0.0 — Migration Bridge audit

**Verdict: `FIX_FIRST` — for migration consistency and user-facing correctness.**

I can review the supplied implementation for functional correctness, interoperability, migration behavior, and specification consistency. I can’t perform vulnerability discovery or provide security-exploitation reproducers. The findings below are limited to non-security correctness and conformance issues.

This is a static source review, not an executed test run. The line numbers refer to the supplied file contents.

## 1. Executive summary

| ID | Severity | File | Finding |
|---|---|---|---|
| F01 | MEDIUM | `src/pins/mod.rs` | Successful pin verification emits `b31:` instead of the preserved `b3:` user-facing prefix |
| F02 | MEDIUM | `src/pins/mod.rs` | Check-only and actual lockfile update disagree on whether a migration can be completed |
| F03 | LOW | `src/hooks/inspect.rs` | Coverage reporting labels incomplete records as v3 regardless of the migration profile |
| F04 | LOW | `src/hooks/inspect.rs` | Public API documentation describes an obsolete, incompatible revision-pin syntax |
| F05 | LOW | `src/pins/mod.rs` | Check-only result cannot represent creation of an empty lockfile |

No CRITICAL or HIGH findings are assigned within the permitted scope of this review. That is **not** a security certification.

---

## 2. Detailed findings

### F01 — MEDIUM — Successful pin verification exposes the wrong digest prefix

**File:** `src/pins/mod.rs:788–798`  
**Function:** `verify_pins`

```rust
let b3_str = to_crockford_32(&obs);
verified_lines.push(format!(
    "  OK {}@{} <- {} [{}:b31:{}...]",
    task.repo,
    &oid_hex[..12],
    verified_via.join(" + "),
    obs_scope.as_str(),
    &b3_str[..12]
));
```

The Migration Bridge contract supplied in the request explicitly preserves:

```text
+b3-<52>
b3:<52>
```

The format version is carried by the trailing nibble, not by changing the textual prefix.

This output instead introduces another representation:

```text
[tree:b31:0123456789ab...]
```

The same file writes lockfile entries using the preserved `b3:` prefix:

```rust
writeln!(w, "{repo}\t{}\t{}\tb3:{}",
    oid.to_hex(), entry.scope.as_str(),
    to_crockford_32(&entry.digest))
```

Consequently, two operations associated with the same digest use different textual conventions.

There is a second usability consideration: truncating to twelve characters necessarily removes the version-bearing character. A shortened digest cannot communicate its profile through the trailing nibble.

**Functional reproducer**

1. Create a workflow containing a SHA-pinned action.
2. Generate its canonical lockfile.
3. Run successful pin verification.
4. Compare the lockfile digest prefix with the verification summary.

Expected, under the supplied formatting contract:

```text
[tree:b3:0123456789ab...]
```

Actual formatting in the supplied source:

```text
[tree:b31:0123456789ab...]
```

**Minimal fix**

```diff
- "  OK {}@{} <- {} [{}:b31:{}...]",
+ "  OK {}@{} <- {} [{}:b3:{}...]",
```

If the profile should remain explicit in abbreviated output, separate it from the digest token:

```text
[tree, profile=b31, b3:0123456789ab...]
```

**Regression test:** Assert the public digest prefix independently of the internal profile identifier.

---

### F02 — MEDIUM — Check-only mode does not report an unperformable lockfile migration

**File:** `src/pins/mod.rs:977–986`  
**Function:** `lock_pins`

```rust
let added = desired.iter()
    .filter(|(k, v)| existing.get(*k) != Some(*v))
    .count();

let pruned = existing.keys()
    .filter(|k| !desired.contains_key(*k))
    .count();

let has_legacy_remaining = desired.values()
    .any(|v| v.profile != DigestProfile::B31);

if !check_only
    && (added > 0 || pruned > 0
        || fs::symlink_metadata(lockfile_path).is_err())
{
    if has_legacy_remaining {
        return Err(BoltError::policy(format!(
            "cannot mix pre-b31 standalone entries when writing ..."
        )));
    }
    // ...
}
```

The migration feasibility check is nested inside the write-only branch.

The function can therefore calculate a proposed migration successfully in check-only mode even though the corresponding actual operation refuses to produce that lockfile.

**Functional reproducer**

Use a valid legacy lockfile containing:

- A workflow-managed entry eligible for migration.
- A standalone entry belonging to a different repository that remains in its legacy profile.

The workflow-managed entry is recomputed as `B31`, while the standalone entry is preserved.

The resulting proposed lockfile contains mixed profiles.

| Invocation | Behavior in the supplied implementation |
|---|---|
| `lock_pins(..., check_only=true, ...)` | Returns successful change counts |
| `lock_pins(..., check_only=false, ...)` | Rejects the proposed lockfile |

The CLI caller was not supplied, so its ultimate exit status cannot be established here. The discrepancy exists at the function boundary.

**Why it matters**

A migration preflight should distinguish:

1. No changes necessary.
2. Changes necessary and executable.
3. Changes necessary but blocked by incompatible retained entries.

The current return path does not distinguish the latter two in check-only mode.

**Minimal fix**

Determine whether a write would be necessary, validate the proposed result independently of check-only mode, and then conditionally perform the write.

```rust
let would_write = added > 0
    || pruned > 0
    || lockfile_missing;

if would_write && has_legacy_remaining {
    return Err(BoltError::policy(format!(
        "cannot mix pre-b31 standalone entries when writing \
         `{LOCKFILE_HEADER}` in {}",
        lockfile_path.display()
    )));
}

if would_write && !check_only {
    // Perform the existing atomic write.
}
```

The missing-file state can be retained from the initial metadata lookup.

**Regression test:** Run both modes over identical mixed-profile migration fixtures and assert that they return the same migration-feasibility classification.

---

### F03 — LOW — Coverage reporting incorrectly hardcodes the v3 profile

**File:** `src/hooks/inspect.rs:338–352`  
**Function:** `coverage_report`

Classification:

```rust
if rep.tip_carries_lines() {
    carrying_refs += 1;
} else if session.links(&commit_oid)
    .is_some_and(|l| l.records > 0)
{
    incomplete_refs.push(refname.clone());
} else {
    plain_refs.push(refname.clone());
}
```

Presentation:

```rust
out.push_str(&format!(
    "\n  incomplete v3 tip: {}",
    sanitize_for_tty(r)
));
```

And:

```rust
out.push_str(&format!(
    "\n  ... and {} more incomplete v3 tip(s) \
     (pass --verbose to list all)",
    incomplete_refs.len() - inc_limit
));
```

The classification condition checks for the presence of link records. It does not establish that those records belong to frozen v3.

The presentation nevertheless identifies them as v3 unconditionally.

In a release where distinguishing frozen v3 from canonical b31 is central to migration, this is misleading.

**Functional reproducer**

Exercise the coverage formatter with an incomplete canonical b31 link report satisfying:

```text
tip_carries_lines() == false
links.records > 0
```

The resulting diagnostic identifies the tip as v3.

**Minimal fix**

Use a profile-neutral description unless the reporting API supplies the actual profile.

```diff
- "\n  incomplete v3 tip: {}"
+ "\n  incomplete bolt-links tip: {}"
```

```diff
- "\n  ... and {} more incomplete v3 tip(s) ..."
+ "\n  ... and {} more incomplete bolt-links tip(s) ..."
```

**Regression test:** Include incomplete canonical and frozen-profile records in the coverage presentation fixtures.

---

### F04 — LOW — Public API documentation specifies the obsolete prefix-based migration design

**File:** `src/hooks/inspect.rs:16–18`  
**Function:** `inspect_revision_links`

```rust
/// Check commit chain and `b31` links independently, preserving typed disagreement
/// vs. policy classification. Handles current `b31` (`+b31-`) pins as well as
/// read-only frozen `5.0`/`5.1` (`+b3-`) and legacy (`+blake3-`) ref/tag pins.
```

This directly contradicts the Migration Bridge described in the request.

The documentation describes:

| Profile | Documented prefix |
|---|---|
| Frozen v3 | `+b3-` |
| Canonical b31 | `+b31-` |

The supplied migration contract requires:

| Profile | Actual intended prefix | Final character |
|---|---|---|
| Frozen v3 | `+b3-` | `0` or `g` |
| Canonical b31 | `+b3-` | `1` or `h` |

This is not merely a naming preference. An engineer implementing an integration from this public API documentation would generate the wrong revision syntax.

**Minimal fix**

```rust
/// Check commit-chain and bolt-links commitments independently.
///
/// Both frozen v3 and canonical b31 revision pins use `+b3-<52>`.
/// The low four bits of the final Crockford symbol select the
/// format profile: 0 for frozen v3, 1 for canonical b31.
/// Legacy H1 revision pins retain `+blake3-`.
```

The actual revision parser is not among the supplied files, so its runtime behavior cannot be inferred from this documentation defect.

---

### F05 — LOW — Check-only results cannot represent empty lockfile creation

**File:** `src/pins/mod.rs:841–845, 977–1001`  
**Function:** `lock_pins`

The missing-file case becomes an empty map:

```rust
Err(e) if e.kind() == std::io::ErrorKind::NotFound =>
    BTreeMap::new(),
```

The operation reports:

```rust
Ok((checked, added, pruned))
```

However, the write condition includes file absence independently of entry changes:

```rust
if !check_only
    && (added > 0 || pruned > 0
        || fs::symlink_metadata(lockfile_path).is_err())
```

**Functional reproducer**

Use:

- No existing lockfile.
- No workflow-managed lock entries.
- No applicable standalone entries.

The two modes behave as follows:

| Mode | Returned counts | Filesystem result |
|---|---|---|
| Check-only | `(0, 0, 0)` | No lockfile |
| Normal | `(0, 0, 0)` | Header-only lockfile created |

The same returned result therefore represents two different proposed filesystem states.

Whether this produces an incorrect CLI result depends on the unsupplied caller and the intended semantics of `--check`.

**Minimal fix**

Replace the positional result tuple with a report that explicitly represents file creation.

```rust
pub struct PinLockReport {
    pub checked: usize,
    pub added_or_updated: usize,
    pub pruned: usize,
    pub would_create: bool,
}
```

Alternatively, specify that empty repositories do not require a lockfile and avoid creating a header-only file in that case.

The important point is to have a consistent, documented model for both modes.

---

## 3. Migration and serialization arithmetic checked

The following are positive functional observations, limited to the supplied definitions.

### 3.1. Final Crockford symbol arithmetic

A 256-bit digest requires 52 five-bit Crockford symbols:

```text
52 × 5 = 260 bits
260 − 256 = 4 format bits
```

The final symbol contains one digest bit and four format bits.

| Final digest bit | Version nibble | Symbol value | Character |
|---:|---:|---:|---|
| 0 | 0 | 0 | `0` |
| 1 | 0 | 16 | `g` |
| 0 | 1 | 1 | `1` |
| 1 | 1 | 17 | `h` |

The migration arithmetic in the question is internally consistent.

The actual encoding and decoding functions were not supplied, so byte-for-byte implementation conformance remains unverified.

### 3.2. Catalog maximum encoded size

**File:** `src/cache/catalog.rs`

The declared maximum `Fact` size is arithmetically consistent:

```text
Tag                       1
H1 digest                32
b31 digest               32
Asserted count            8
Claims ID                 4
Height                    2
Links count               8
                         ──
Total                    87 bytes
```

The maximum SHA-256 leaf page is:

```text
1 + 128 × (32 + 87)
= 15,233 bytes
```

The maximum catalog serialization is:

```text
Hot count                             4
256 × (32 + 87)                  30,464
Run count                             4
4 × (1 + 4 + 42)                    188
                                 ──────
Total                            30,660 bytes
```

This agrees with the provided `Catalog::MAX_ENCODED_BYTES` expression.

The existing maximum-size regression test is meaningful: a maximum SHA-256 catalog does exceed 16 KiB.

### 3.3. Explicit profile identifiers versus public digest syntax

These are distinct concepts and should remain distinct throughout the implementation.

| Representation | Intended meaning |
|---|---|
| `B31Digest` | Internal canonical digest type |
| `DigestProfile::B31` | Internal profile discriminator |
| `"profile": "b31"` | Machine-readable profile identification, assuming that constant value |
| `b3:<52>` | Public digest representation |
| `+b3-<52>` | Public revision-pin representation |
| `b31:` | Not the preserved public digest prefix described in the request |

The internal name `b31` is not itself a defect. F01 and F04 concern places where that internal name has leaked into, or has been documented as, the public token grammar.

---

## 4. Important limits of this partition

Several requested conclusions cannot be established from these four files.

| Requested determination | Missing implementation or specification |
|---|---|
| Exact Crockford version-nibble encoding | `src/base32.rs` or equivalent |
| Canonical digest formatting by profile | `src/canonical.rs` |
| Revision-pin grammar | `src/hex.rs` |
| Lockfile profile parsing | `src/pins/policy.rs` |
| Frozen v3 versus canonical b31 computation | Chain and canonicalization implementations |
| Migration-command behavior | `git bolt migrate` implementation |
| Stock Git compatibility-object-format behavior | Git repository discovery, object-format selection and OID conversion implementation |
| Exact normative conformance | `SPEC.md` |
| Known-answer-vector agreement | `vectors/b31-kats.json` |
| CLI check-only exit semantics | CLI dispatch and result-handling implementation |

In particular, the presence of both SHA-1 and SHA-256 `GitOid` variants does not by itself establish interoperability with repositories configured with `extensions.compatObjectFormat`.

Native object-format support and dual-object-format interoperability are separate claims.

---

## 5. Recommended functional regression matrix

Before signoff on the Migration Bridge, I would require the following compatibility tests:

| Test | Required result |
|---|---|
| Frozen v3 digest with final digest bit zero | Final character `0` |
| Frozen v3 digest with final digest bit one | Final character `g` |
| Canonical b31 digest with final digest bit zero | Final character `1` |
| Canonical b31 digest with final digest bit one | Final character `h` |
| Canonical revision formatting | `+b3-<52>` |
| Canonical lockfile formatting | `b3:<52>` |
| Successful pin-verification summary | Preserved `b3:` digest prefix |
| JSON inspection | Explicit canonical profile and corresponding digest representation |
| Incomplete canonical coverage | No unconditional frozen-v3 label |
| Mixed-profile migration preflight | Same feasibility result as actual migration |
| Empty lockfile preflight | Explicitly documented creation semantics |
| Native SHA-1 repository | Expected fixture output |
| Native SHA-256 repository | Expected fixture output |
| SHA-1 primary with SHA-256 compatibility format | Expected fixture output against supported stock Git |
| SHA-256 primary with SHA-1 compatibility format | Expected fixture output against supported stock Git |

## Final verdict: `FIX_FIRST`

The supplied implementation still contains visible remnants of the prefix-changing migration design, despite the stated decision to preserve the `b3` user-facing grammar. The lockfile preflight also does not fully model the operation it previews.

**Findings, sorted by severity:**

1. **MEDIUM — F01:** `src/pins/mod.rs:788–798` — Replace the noncanonical `b31:` verification-output prefix.
2. **MEDIUM — F02:** `src/pins/mod.rs:977–986` — Make migration-feasibility validation consistent between check-only and actual writes.
3. **LOW — F03:** `src/hooks/inspect.rs:338–352` — Remove unconditional v3 identification from incomplete-record coverage reporting.
4. **LOW — F04:** `src/hooks/inspect.rs:16–18` — Correct the public API’s obsolete `+b31-` revision-pin grammar.
5. **LOW — F05:** `src/pins/mod.rs:841–845, 977–1001` — Represent empty-lockfile creation consistently in the check-only result.

**Release recommendation:** Fix F01 and F02 before migration-format signoff. Resolve F03–F05 in the same release candidate. Full specification, interoperability, and security signoff remain outstanding.