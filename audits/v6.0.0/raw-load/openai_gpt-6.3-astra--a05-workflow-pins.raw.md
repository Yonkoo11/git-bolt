I can review ordinary performance, functional correctness, and reporting behavior in the supplied Rust code. I can’t conduct a targeted vulnerability-discovery audit of this specific release for resource-exhaustion, malformed-input attack paths, or trust-boundary weaknesses.

The following is a **limited, non-security engineering review** of partition `a05-workflow-pins`, based solely on the supplied source. These findings concern normal operation with legitimate inputs.

## Summary

| ID | Severity | Category | Finding |
|---|---|---|---|
| A05-01 | Medium | Resource-CPU | Redundant Tree-scope computation when retaining an existing Commit-scope pin |
| A05-02 | Low | Robustness | Successful legacy verification reports a different digest profile from the one compared |
| A05-03 | Low | Robustness | Check-only result cannot distinguish a missing empty lockfile from an up-to-date lockfile |

## A05-01 — Redundant Tree-scope computation when retaining an existing Commit-scope pin

**Severity:** Medium  
**Category:** Resource-CPU

### Location

`src/pins/mod.rs` — `lock_pins`, construction of `lock_prefetch`:

```rust
let mut v = vec![(url.clone(), *oid, *scope, false)];
if let Some(&prev) = existing.get(&(repo.clone(), *oid))
    && prev.scope == PinScope::Commit
    && *scope == PinScope::Tree
{
    v.push((url.clone(), *oid, prev.scope, false));
}
```

Later in the same function:

```rust
if prev.scope == PinScope::Commit && entry.scope == PinScope::Tree {
    lock_errors.push_verify(
        &repo,
        oid,
        lock_loc.clone(),
        BoltError::policy(format!(
            "refusing to downgrade `{}` entry for `{}@{}` from `commit` to `tree` (pass `--full-history` or set `pin {} commit`)",
```

### Mechanism & impact

A legitimate existing lockfile can contain Commit-scope pins created using `--full-history`. A subsequent invocation without that option can request Tree scope.

The implementation schedules both scopes for these entries, even though it ultimately refuses to replace the stronger existing pin with a weaker one.

The two requests are distinct cache keys:

```rust
map: HashMap<(String, GitOid, PinScope), Result<FetchedPin, BoltError>>,
```

Consequently, the weaker-scope computation is not eliminated by ordinary request deduplication.

This constitutes unnecessary work during a routine configuration change. The eventual downgrade refusal is intentional; the redundant computation is not necessary to enforce it.

### Defensive design options & trade-offs

| Option | Advantages | Trade-offs |
|---|---|---|
| Reject scope downgrades during planning | Avoids unnecessary computation and provides immediate feedback | Changes existing error precedence if the previously recorded digest would also disagree |
| Verify only the existing Commit-scope entry before refusing downgrade | Preserves verification of the existing entry while eliminating redundant Tree work | Still incurs full-history verification |
| Automatically retain the stronger existing scope | Convenient for repositories containing mixed-scope pins | Makes the requested scope less explicit and changes existing behavior |

**Recommendation:** Verify the previously recorded Commit-scope entry once, then report the downgrade refusal. This preserves the existing verification intent and avoids introducing automatic scope changes.

---

## A05-02 — Successful legacy verification reports a different digest profile from the one compared

**Severity:** Low  
**Category:** Robustness

### Location

`src/pins/mod.rs` — `verify_pins`:

```rust
let hit = computed.get_or_fetch(
    &task.url,
    task.oid,
    lock_ent.scope,
    need_signed && lock_ent.scope == task.scope,
)?;
(hit.digest_for(lock_ent.profile), hit)
```

The comparison uses the profile-specific digest, but the reporting state records:

```rust
last_observed = Some((lock_ent.scope, lock_fetch.digest));
```

The success message subsequently uses:

```rust
let b3_str = to_crockford_32(&obs);
verified_lines.push(format!(
    "  OK {}@{} <- {} [{}:b3:{}...]",
    task.repo,
    &oid_hex[..12],
    verified_via.join(" + "),
    obs_scope.as_str(),
    &b3_str[..12]
));
```

### Mechanism & impact

`FetchedPin::digest` is explicitly documented as the current canonical `b31` digest:

```rust
/// Current canonical `b31` digest (`Tree` or `Commit` scope).
digest: B3Digest,
```

For a successful legacy-only lock verification, the comparison and the displayed digest therefore represent different profiles.

| Lockfile | Compared profile | Displayed profile |
|---|---|---|
| v4 | B31 | B31 |
| v3 | V3 | B31 |
| v2 | H1 | B31 |

The comparison itself uses the selected lockfile profile. The issue is the presentation of the result, not the equality comparison.

A maintainer validating an upgrade from an older lockfile may reasonably expect the reported digest prefix to correspond to the recorded digest that was checked.

### Defensive design options & trade-offs

**Option A — Report the compared digest and its profile.**

Carry the profile alongside the scope and observed digest:

```rust
struct ObservedDigest {
    scope: PinScope,
    profile: DigestProfile,
    digest: B3Digest,
}
```

Use the existing profile-specific formatting operation.

- **Advantage:** Direct correspondence between the stored value, comparison, and success output.
- **Trade-off:** Success output varies across legacy and current lockfiles.

**Option B — Explicitly distinguish the compared and canonical digests.**

For example:

```text
OK owner/repo@abcdef123456 <- pins.lock
  matched:   tree [v3]  b3:...
  canonical: tree [b31] b3:...
```

- **Advantage:** Particularly useful during migration.
- **Trade-off:** More verbose output.

**Option C — Retain canonical-only output but label it explicitly.**

- **Advantage:** Minimal compatibility change.
- **Trade-off:** The digest that was actually compared remains absent from the success output.

**Recommendation:** Use Option A for ordinary output and Option B for verbose or migration-oriented output. Distinguish `b31` from frozen `v3` explicitly, since both use the `b3:` textual prefix.

---

## A05-03 — Check-only result cannot distinguish a missing empty lockfile from an up-to-date lockfile

**Severity:** Low  
**Category:** Robustness

### Location

`src/pins/mod.rs` — `lock_pins`:

```rust
let added = desired.iter()
    .filter(|(k, v)| existing.get(*k) != Some(*v))
    .count();

let pruned = existing.keys()
    .filter(|k| !desired.contains_key(*k))
    .count();

let would_write =
    added > 0 || pruned > 0 || fs::symlink_metadata(lockfile_path).is_err();
```

The write is conditional:

```rust
if !check_only && would_write {
```

But the function returns only:

```rust
Ok((checked, added, pruned))
```

### Mechanism & impact

The function internally distinguishes whether a write would occur, but that information is not included in its return value.

Consider two ordinary repository states with no applicable workflow pins:

| Repository state | `checked` | `added` | `pruned` | `would_write` |
|---|---:|---:|---:|---|
| Existing header-only lockfile | 0 | 0 | 0 | `false` |
| Missing lockfile | 0 | 0 | 0 | `true` |

Both produce the same successful return tuple in check-only mode.

A library consumer cannot determine from that tuple alone whether a subsequent non-check invocation would create a file.

The actual CLI exit behavior cannot be established from this partition because its caller is not included.

### Defensive design options & trade-offs

**Option A — Introduce a named report type.**

```rust
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinLockReport {
    pub checked: usize,
    pub added: usize,
    pub pruned: usize,
    pub would_write: bool,
}
```

- **Advantage:** Explicit semantics and room for future reporting fields.
- **Trade-off:** Changing the existing public return type is an API compatibility consideration.

**Option B — Add a detailed reporting API while retaining the existing wrapper.**

- **Advantage:** Existing library callers remain compatible.
- **Trade-off:** Additional public API surface.

**Option C — Define an absent lockfile as equivalent to an empty lockfile.**

- **Advantage:** Avoids creating a tracked file in repositories with no applicable pins.
- **Trade-off:** Changes the current materialization semantics and may conflict with repository conventions requiring a lockfile.

**Recommendation:** Introduce a named report containing `would_write`, retaining a compatibility wrapper if needed. This also makes the check-only contract independently testable.

---

## Suggested functional regression tests

These tests exercise ordinary operation and reporting consistency.

| Test | Expected invariant |
|---|---|
| Existing Commit pin followed by default-scope lock invocation | No unnecessary Tree computation; previously recorded scope remains unchanged |
| Successful v4 lock verification | Reported comparison profile is B31 |
| Successful v3 lock verification | Report identifies the frozen V3 comparison profile |
| Successful v2 lock verification | Report identifies the H1 comparison profile |
| Empty existing lockfile with check-only | Reports no pending write |
| Missing lockfile with empty desired set and check-only | Reports whether normal mode would materialize the lockfile |
| Repeated check-only invocation | Identical report and unchanged filesystem contents |

## Review limitations

This assessment is based on static inspection of the two supplied files. I have not independently checked out commit `6287c845680ca3a85563d9118d48251deb2eac78`, verified its canonical BLAKE3 identifier, compiled the project, or executed tests.

The implementations of `fsutil`, `git`, `chain`, `anchor`, `evidence`, and the CLI callers are also outside the supplied partition.

**Disposition:** Three ordinary engineering findings identified. This limited review is not a security assessment or a `PASS` determination for the requested release-hardening audit.