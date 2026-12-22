# Adversarial audit: `git-bolt` 6.0.0 candidate, partition a01-git-objects-and-canonical

**Verdict: not resilient.** I found ten concrete vectors; F1–F4 should block the tag, and F1 and F10 affect `b31` identity, so they must be decided before tagging.

This is a read-only review of the five files in this partition; nothing was run. `git.rs`, `cache.rs`, `verify.rs` and the exit-code mapping are outside it, so where a finding depends on them I say what to check.

---

### F1 — High — Bypass: an asserted `g=` digest replaces the native gitlink OID in the tree hash and is never verified

**Location**
- `src/chain/hash.rs`, `walk_tree`:
  ```rust
  let target = match gitlinks.get(&e.oid) {
      Some(tagged) => { ...; matched_gitlinks.insert(e.oid); tagged }
      None => { ...; legacy_gitlink_target(e.oid) }
  };
  ```
- `src/canonical.rs`, `GitlinkTargetOid::write_tagged` emits only `0x04` + digest; the native OID is not hashed.
- `src/chain/links.rs`, `LinkReport::verified()` never consults `SubmoduleCoverage`:
  ```rust
  self.current && self.digest.is_some() && self.tree_checked() && self.parents.iter().all(...)
  ```
- `TreeChildResult::coverage()` hardcodes `verified_submodules: 0`.

**Attacker model and trigger**
- Hostile or compromised remote serving a ref that the victim checks against a `b31` pin X.
- The legitimate commit C has submodule `S_good` asserted as `g=S_good:D_good`.
- The attacker serves C′, identical except the gitlink is `S_evil`, with header `g=S_evil:D_good` and the matching `t=`.
- The tree bytes are identical (`0x04‖D_good`), so `b31(C′) = X`.
- `Evidence::reconcile` only checks a `g=` claim if that commit was measured in the same walk; otherwise the claim stays pending.
- `.gitmodules` is unchanged, so `S_evil` only has to be fetchable from the legitimate submodule URL. As far as I know, GitHub serves pull-request heads by SHA, which would suffice.

**Impact**
- A verified pin does not bind submodule content.
- Only commits already using `g=` are exposed; unasserted gitlinks still hash the native OID.
- Neutralised only if `verify.rs` or the pin code refuses `asserted > verified`. Nothing in this partition does.

**Fix nuances and trade-offs**
- **Require verified submodules for `verified()` and pins.** This is strict, but fails for users who never initialise submodules, so it needs an explicit "submodules unverified" status and an opt-out flag.
- **Hash the native OID alongside the digest.** This closes the hole in the hash itself, but breaks the sha1/sha256 parity goal and changes IDs, so it is only possible before the tag.
- **Verify `D` at `submodule update` time via a hook.** This puts the check where the content arrives, but does nothing for users without hooks.

---

### F2 — High — Sabotage: a commit can make false claims about other objects, and the failure lands on the victim

**Location:** `src/chain/links.rs`
- `Evidence::add` records every `p=`, `g=` and `t=` of every record, with no requirement that the record match its carrier.
- `record`:
  ```rust
  let prior = map.entry(key).or_insert(claim);
  if prior.digest != claim.digest { return Err(ChainError::mismatch("conflicting bolt-links observations ...
  ```
- `reconcile` and `check_commit` raise `"bolt-links object kind mismatch for {id}"`, which names the subject but not the carrier.

**Attacker model and trigger**
- A PR author adds a well-formed `bolt-links b31` record naming a legitimate commit, tree or blob with a wrong digest or wrong role.
- Extra commit headers are invisible in `git log` and the GitHub UI.
- A "create merge commit" merge preserves the object verbatim.
- Every later walk containing both carriers then fails with `Mismatch`, raised when the second carrier is processed, which may be the honest one.
- A `p=<some README blob OID>` claim yields a kind-mismatch error that names only the legitimate object.
- The `reconcile` doc comment says pending claims are retained "for subsequent roots in the same session", and `to_sealed` persists them. A hostile ref's claims can therefore be evaluated while measuring a different ref.
- Check in `verify.rs` whether a failed root's evidence is discarded.

**Impact:** one repository, permanent once merged, for every user of that repository.

**Fix nuances and trade-offs**
- **Enforce only claims a carrier is entitled to make** (its own tree, its own parents, gitlinks in its own tree). This removes the framing path but gives up enforcement of "copied" records after amend or rebase.
- **Attribute failures to the carrier** and include it in every message.
- **Drop the evidence of a failed root.**
- **Consider a distinct exit code** for "carrier states something false" versus "object differs from what was recorded locally". Folding both into exit 2 is what makes this an alarm-fatigue weapon.

---

### F3 — High — DoS-Memory: `walk_tree` keeps every ancestor tree fully parsed, so memory is depth × width

**Location:** `src/chain/hash.rs`
- `TreeFrame { entries: IntoIter<GitTreeEntry>, canon: Vec<CanonicalTreeEntryOid>, .. }`
- `stack.push(frame)` in `walk_tree`
- `MAX_TREE_DEPTH = 4_096` in `canonical.rs`

**Attacker model and trigger**
- Hostile remote sends a chain of 4,096 trees. Each holds one subdirectory plus about 50,000 file entries pointing at one blob.
- Stored as deltas against a single base, I estimate the pack at a few MB.
- Each parsed entry owns two heap `Vec`s (`mode`, `name`), which I estimate at over 100 bytes against about 29 raw.
- All frames are live at the deepest point: 4,096 × 50,000 × ~130 B is tens of GB.
- `ScanGitlinks` mode is also affected, because the `IntoIter` buffer stays allocated.
- This assumes `read_object_oid` has no small tree-size cap. Even a 1 MB cap leaves many GB.

**Impact:** the process is killed by OOM in whatever command or hook walks the hostile tree, including fetch-time verification of a branch that is never checked out.

**Fix nuances and trade-offs**
- **A depth cap alone does not fix this.** Legitimate monorepos are wide but shallow, so the product is what needs bounding.
- **Budget live-frame bytes** and fail with a dedicated resource-limit error. The current depth failure is `ChainError::mismatch("git tree cycle or excessive depth")`, which reports a resource limit as tampering.
- **Keep the raw tree buffer plus a cursor** and encode incrementally. That is roughly 1× raw size per frame instead of 4–5×.

---

### F4 — High — DoS-CPU: tree walks with a non-empty gitlink map are never memoized across calls

**Location:** `src/chain/hash.rs`, `walk_tree`
```rust
if mode.uses_plain_cache() {
    cache.put_tree_plain(done.oid, PlainTreeMemo { .. });
} else {
    local_trees.insert(done.oid, child);
}
```
- `local_trees` is created per call.
- `lookup_plain_tree` returns `None` whenever the map is non-empty.
- Gitlink-free subtrees found during an overlay walk are not promoted to the plain cache. `ScanGitlinks` memos have `digest: None` and do not help.

**Attacker model and trigger**
- **Many commits, one tree.** N tiny commits share one large tree containing a gitlink, each with a `g=` record. Every commit re-reads, re-parses and re-hashes every subtree; only blobs are cached. 100,000 commits × 10,000 subtrees is 10⁹ tree loads from a pack of tens of MB.
- **One commit, many claims.** `Evidence::reconcile` runs one full overlay walk per `(tree, map)` key. With k gitlinks in a tree, up to 2ᵏ distinct consistent maps can be claimed from one header at a few hundred bytes each. The attacker precomputes the correct digests so nothing fails early.
- This also hits honest users: any fully stamped repository with a submodule pays the full walk on every commit.
- This holds unless `cache.rs` or `verify.rs` memoizes by `(tree, map)`; nothing here does.

**Impact:** hours of CPU and I/O per fetch or verify on one repository.

**Fix nuances and trade-offs**
- **Promote subtrees with `legacy_gl == 0 && asserted_gl == 0` to the plain cache.** The code's own comment says this is safe.
- **Add a session-only memo keyed by `(tree, map digest)`.** Keep it session-only; persisting it enlarges the cache-poisoning surface.
- **Cap tree claims per commit.** The writer emits one record, but a low cap limits how many copied records are honoured.

---

### F5 — Medium — Sabotage: author-supplied malformations become permanent hard errors or tamper alarms

**Location**
- `src/chain/parse.rs`, `parse_commit_detailed` → `Err((e, unknown_algorithms))`. One bad header rejects the whole commit, for example `bolt-links b31 sha1 x`, a bare `bolt-links`, or a `bolt-parent` count mismatch.
- `src/chain/hash.rs`, `load_tree_frame`: `parse_git_tree_oid(...).map_err(ChainError::mismatch)` and `validate_sorted_unique(...).map_err(ChainError::mismatch)`.
- `src/chain/hash.rs`, `compute_commit_tree_b31_cached`: `ChainError::incomplete("ambiguous b31 submodule gitlink maps on commit")`.

**Attacker model and trigger**
- A contributor lands one commit with a malformed header, an unsorted or duplicate-entry tree, or two records with different `g=` sets for its own tree.
- Git accepts all of these on fetch unless `fsckObjects` is on.
- The ambiguous case is reported as `Incomplete`, which looks like a shallow clone. `resolve_b31_gitlinks_cached` silently swallows that kind.

**Impact:** repository-wide and permanent, if `verify.rs` propagates these to descendants and maps `Mismatch` to exit 2.

**Fix nuances and trade-offs**
- **Treat a malformed `b31` record as "no record" plus a warning.** This costs no security: the author could have omitted the header anyway, so coverage policy should be what gates trust.
- **Give `Ambiguous` a deterministic rule or a carrier-attributed `Malformed`.** `Incomplete` is the wrong kind.
- **Use a separate error kind for structurally invalid trees** rather than `Mismatch`.
- **A quarantine list of known-bad commit IDs** would let users move on. It must be local or signed, never read from the repository.

---

### F6 — Medium — DoS-Memory/CPU: the frozen v3 verifier re-walks all history per call and holds every commit's records in RAM

**Location:** `src/chain/legacy_v3.rs`, `verify_commit_v3_frozen`
- `let mut cache = DigestCache::memory_only();`
- `meta_map.insert(oid, (parsed.tree, parents.clone(), recs, legacy_map));`
- `all_recs.push(...)`
- A third read and parse per commit in the reconciliation loop, just to recover a tree OID that is already known.

**Attacker model and trigger**
- Each call hashes every tree and blob from the roots with a fresh cache.
- Parsed records for every commit stay alive until the end. Commits with large, identical `bolt-links blake3-v3` blocks delta-compress to almost nothing in a pack but are fully materialised: 100,000 commits × 1 MB is about 100 GB.
- If any caller invokes this per tag, pin, or commit carrying a v3 header, cost is K × full history. An attacker can add those headers or tags freely.
- Two conflicting records on one commit also trip `"conflicting legacy blake3-v3 observations"`, with no carrier named.

**Impact:** OOM or very long runs for one command on one repository.

**Fix nuances and trade-offs**
- **Pass in a session cache.**
- **Make reconciliation streaming** and drop records after each commit.
- **Cap record bytes per commit.**
- The tension is touching a module marked frozen and slated for deletion in 7.0. Do not persist v3 results; that risks cross-profile mixing.

---

### F7 — Medium — Sabotage: a poisoned submodule fails the superproject

**Location:** `src/chain/hash.rs`, `resolve_b31_gitlinks_cached`
```rust
Err(e) if matches!(e.kind, ChainErrorKind::Incomplete | ChainErrorKind::ShallowBoundary) => {}
Err(e) => return Err(e),
```

**Attacker model and trigger**
- A dependency's upstream is lower trust than the superproject. It plants one F2- or F5-style commit in its history.
- Every superproject with that submodule checked out now fails when resolving `g=` values.
- Each gitlink occurrence also triggers a full `verify_commit_b31_with_pin` of the dependency, so the dependency controls the cost.

**Impact:** stamping or verification breaks in every consuming repository.

**Fix nuances and trade-offs**
- **Degrade to an unasserted gitlink with a visible warning** for `Mismatch` and `Malformed` in the submodule. The trade-off is quietly lower coverage, so it must surface in status.
- **Keep `StoreFailure` fatal.** That indicates local corruption, not upstream content.

---

### F8 — Medium — DoS-Disk/Memory: unbounded pending claims, unknown tokens and error strings

**Location**
- `src/chain/links.rs`: `retain_unresolved` and `to_sealed`. Claims naming OIDs that never appear are never discharged, and they are serialised.
- `src/chain/parse.rs`: `unknown.insert(tok_str.to_owned())` has no cap on count or length.
- `src/chain/parse.rs`: error messages embed whole attacker fields, e.g. `format!("malformed {header_name} blake3 header: {s:?}")`.

**Attacker model and trigger**
- A commit header carries a large number of detached `p=` or `g=` claims, or unique `bolt-tree <token>` lines.
- Pending state grows monotonically, at roughly 1–4× the input.
- If the caller persists sealed claims to the Frontier cache, the growth survives across sessions.
- If the caller scans the pending set per root, cost is pending × refs.

**Impact:** memory and cache growth for one repository; more if the cache is shared.

**Fix nuances and trade-offs**
- **Cap claims per commit and total pending**, with eviction. Caps drop evidence, but detached claims have little value.
- **Cap token length and count**; truncate quoted fields in errors.

Separately, `retain_unresolved` drops resolved claims without comparing digests. Confirm every caller runs `reconcile` or `check_commit` first.

---

### F9 — Low — Bypass/Sabotage: submodule containment relies on the post-open check

**Location:** `src/chain/hash.rs`, `ContainmentRoots::read_pointer`, `validate_submodule_dir`, `walk_checked_out_gitlinks`

**Attacker model and trigger**
- **Race.** `symlink_metadata` is followed by `std::fs::read_to_string(file)`. A local racer can swap in a symlink to a FIFO (hang) or an unbounded file.
- **Parser differential.** The pointer is the trimmed first line. As I recall, Git uses the whole remainder of the file and requires `gitdir: ` with a space. `GitRepo::open` therefore runs Git on a path that was not validated, before the post-open check rejects it.
- **Path mapping.** Tree entry names such as `.git` are not rejected, and paths are joined onto the worktree regardless of what is checked out. A crafted tree can steer the walk into `<worktree>/.git/…` or untracked nested repositories.
- **Windows.** A non-UTF-8 gitlink path is a hard error, while names containing `\` or `:` are silently skipped.

**Impact:** local attacker, or Windows-only failure on a crafted tree.

**Fix nuances and trade-offs**
- **Open with no-follow, `fstat` the handle, and bound the read.**
- **Parse the pointer exactly as Git does**, or reject multi-line files.
- **Skip `.git` components.**
- **Requiring the path to be a registered submodule** is stricter but breaks manually nested layouts.

---

### F10 — Low — Bypass: canonical commit bytes are not injective for body-less commits

**Location:** `src/canonical.rs`, `canonical_commit_bytes`
```rust
} else if kept_any || parent_count > 0 {
    out.pop();
}
```

**Attacker model and trigger**
- Raw commits `tree <oid>` and `tree <oid>\n` both canonicalise to `tree <hex>\n`. I traced this by hand.
- The second yields an empty kept block whose newline is then popped.
- It needs an author-less commit, so it only matters if `parse_commit_tree_and_parents_oid` accepts one.

**Impact:** two Git OIDs share one `b31` with no semantic difference. It matters only if something treats that as a collision.

**Fix nuances and trade-offs**
- Any fix changes `b31` for body-less commits, so it is only possible before the tag.
- The alternative is to document it and reject author-less commits at parse time.

---

### What held up

- Header-block iteration is linear.
- Hash maps use std's keyed hasher.
- Tag peeling is bounded at 64 with cycle detection.
- Blob hashing streams in constant memory.
- Shared-subtree bombs are defused by memoization within a single walk.
- Octal parsing is overflow-checked.
- Tree recursion is iterative.