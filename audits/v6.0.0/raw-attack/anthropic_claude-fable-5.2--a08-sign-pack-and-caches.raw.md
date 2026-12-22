# Adversarial audit of `git-bolt` 6.0.0 candidate, partition a08-sign-pack-and-caches

**Verdict: not RESILIENT.** I found no Critical or High vector in this partition: nothing here lets remote data smuggle unverified bytes, raise a false exit-2/exit-4 alarm, or poison the global Notebook on its own. I found four Medium and three Low issues; the Mediums are mostly upstream-triggerable denial of service against the Frontier cache, which pushes hooks onto the cold full-verification path.

This is a static read; nothing was executed. `cache/frontier.rs` (`Frontier`, `Cutoff`, `Mark`, `witness`), `chain/verify.rs`, `chain/links.rs`, `git.rs` and `fsutil.rs` are outside the partition. Where a finding depends on them, I say what to check.

---

## A08-1 — Medium — DoS-CPU: a remote can keep the object store unsealable through duplicate objects

**Location:** `src/cache/copies.rs`, `Copies::verify`, `Copies::add`, `single_pack`:

```rust
if kind == ObjKind::Tree && size == 0 { return None; }
...
self.pairs <= MAX_PAIRS && self.packs.len() <= MAX_VIEWS      // 4096 / 16
remaining = remaining.checked_sub(size)?;                      // 64 MiB
...
use std::os::windows::fs::symlink_file as link_file;
```

**Attacker model and trigger:** a hostile or compromised remote controls the packs it sends and may include objects the client already has. Any of the following makes `verify` return `None`, which the module doc says means "no checkpoint":
- **Empty tree.** The remote includes the empty tree in the clone pack and again in a later fetch pack. One duplicated empty tree is enough, and it costs the attacker a few bytes.
- **Budget overflow.** A thin pack whose `--fix-thin` bases exceed 4096 objects or 64 MiB, or duplicates spread over more than 16 packs. Large ordinary fetches can hit the 4096 limit without any malice.
- **Stock Windows.** `symlink_file` needs Developer Mode or elevation. Without it `single_pack` fails, so any pack/pack duplicate blocks sealing, and the module doc itself says routine thin-pack fetches create such duplicates.

**Impact:** single repo; hooks run without a fresh checkpoint until `git gc` or repack. No negative caching is visible here, so each hook may redo up to 16 temp repos and 64 MiB of reads before falling back. Check in `frontier.rs` whether the old checkpoint stays usable and whether failure is remembered.

**Fix nuances:**
- **Empty tree:** current Git consults its built-in empty tree before any pack, so stored copies are never what a read returns. Skipping that OID in `add` looks safe, but confirm this for your minimum supported Git version; otherwise parse the pack entry directly.
- **Limits:** raising them helps large repos but lengthens the worst case. A cheaper option is to remember "store X failed" keyed by the store snapshot, so the cost is paid once per store state.
- **Windows:** the fingerprint there has no ctime, so the stated reason for avoiding hard links does not apply. A hard link works if the temp dir is on the same volume (for example inside the git dir); copying is the fallback and is expensive for large packs.

---

## A08-2 — Medium — DoS-CPU / Sabotage: unresolved-claim table exhausts permanently and is quadratic

**Location:** `src/chain/cache.rs`, `DigestCache::into_hook`:

```rust
let mut claim_sets = f.existing_claim_sets().to_vec();
...
let Some(sealed) = ev.to_sealed() else { continue };
if sealed.len() > MAX_CLAIMS_PER_COMMIT_CACHE { continue; }
...
} else if total_sealed_claims.saturating_add(sealed.len()) <= MAX_TOTAL_SEALED_CLAIMS {
```

**Attacker model and trigger:** an upstream contributor or hostile repo supplies commits carrying unresolvable claims, such as `g=` assertions for submodule commits that are never local. Three problems follow:
1. **Budget exhaustion.** Sets are deduplicated only by whole-set equality, and existing sets are always carried forward; nothing in this partition drops one. A chain where each commit adds one claim stores sets of size 1..k, so the 250,000 budget is gone after about 700 commits. After that, every commit with a new set hits `continue` and is never cached, and neither are its descendants if they inherit the set.
2. **Quadratic work.** `to_sealed()` materialises the full set for every checked commit before the length check, and the `HashMap` lookup hashes the whole vector. N commits sharing one `Rc<Evidence>` of S claims cost N×S; sets above 4096 are built and then thrown away.
3. **Budget counts claims, not bytes.** `SealedClaim::Tree.gitlinks` has no per-claim bound here, so manifest size depends on a header cap elsewhere.

**Impact:** single repo, but persistent. Hook cost grows with every commit after saturation, and the table stays full after the hostile ref is deleted. A legitimate superproject with thousands of stamped submodule bumps may hit this without an attacker, if claims accumulate along ancestry as the doc comments suggest.

**Fix nuances:**
- Check `ev.len()` before sealing and memoise by `Rc::as_ptr`; this is pure gain.
- Garbage-collect sets that no persisted fact references. This needs reference tracking across runs, and renumbering `claims_id` is unsafe while old runs still exist.
- Delta-encoding sets (parent set plus additions) removes the k² storage but complicates `load_cut`.
- A byte budget is safer than a claim count, but any cap creates a cliff for legitimate heavy submodule users. Decide whether exceeding it should degrade to "uncached" as now, or evict the oldest sets.

---

## A08-3 — Medium — DoS-CPU: one small upstream commit can force a full no-cut replay

**Location:** `src/chain/cache.rs`, `DigestCache::needs_replay`:

```rust
if !self.pending.is_empty() && (self.coverage_trial || self.used_frontier()) { return true; }
if self.cuts_hit.len() > 1 && !self.prior_claims.is_empty() && ... f.used {
    return self.prior_claims.any_subject_in(|oid| f.may_contain_oid(oid));
}
```

**Attacker model and trigger:** a PR author or remote adds a commit with a detached claim.
- **Per-fetch amplification:** a claim still pending at the end of a cached run triggers a recheck of "the whole transaction without cuts". Each new hostile ref with a fresh claim costs one full replay.
- **Persistent variant (depends on `verify.rs`):** a claim whose subject exists in the store but is never visited from the carrier, such as a gitlink pointing at a commit on another ref. If replay leaves that claim open, it is sealed, reloaded as a prior claim, and re-triggers replay on every hook that hits more than one cut. Please confirm whether replay resolves claims about present-but-unvisited subjects.

**Impact:** single repo; on a `torvalds/linux`-sized history each replay is a cold verification.

**Fix nuances:**
- Replay is the soundness backstop, so it should not be weakened. The options are to narrow it or to make it converge.
- Narrowing: replay only the cuts whose closure may contain the subject. This needs per-cut membership, not just `may_contain_oid` on the whole store.
- Converging: on replay, resolve the claim directly against the present subject, so it is either verified or reported and never stays open.
- Rate-limiting replays would trade a denial of service for a soundness gap; I would not do that.

---

## A08-4 — Medium — DoS-Disk-Lock: unbounded work under the global Notebook write lock

**Location:** `src/notebook/continuity.rs`, `snapshot` and `merge_frontier_with_oids`:

```rust
let mut budget = u64::MAX;
... buf.extend_from_slice(&witness(file, fp, &mut budget)?);
...
let _lock = Self::write_lock(path, single)...;
let trail = if single { None } else { Trail::load(path) };
...
if !store_covered() { return Ok(HookMerge::Recheck); }
... Ok(HookMerge::Accepted(advance(path, single, trail, wrote)))
```

**Attacker model and trigger:** anything that makes one repo's hook slow while it holds the lock. Under the lock the code runs:
- `Trail::load`, which stats 513 files and calls `witness` with an unlimited budget on every shard that was racy at the original cutoff (if `witness` hashes whole files, that is unbounded reading);
- the opaque `store_covered()` closure;
- a second snapshot in `advance`.

If `store_covered` rescans a hostile repo's object store, or reaches `Copies::verify`, a throwaway clone lengthens the lock hold for every other repository.

**Impact:** global. All repos share the Notebook lock, so the effect is latency and starvation, not corruption.

**Fix nuances:**
- A finite witness budget is the obvious cap. Exceeding it must degrade to `Recheck`, which itself costs a full re-verification, so the budget should scale with Notebook size, not be a small constant.
- The store check is under the lock for a real reason: it closes the race with a concurrent writer. A cheaper pattern is to do the expensive scan before taking the lock and only a fingerprint comparison under it.
- Confirm what the closure does in `frontier.rs`.

---

## A08-5 — Low — DoS-CPU: 200,000 tree/blob persistence cliff

**Location:** `src/chain/cache.rs`, `into_hook`:

```rust
let persist_trees_blobs = !allow_commits || self.trees.len().saturating_add(self.blobs.len()) <= 200_000;
```

**Trigger:** the count covers the whole transaction, including entries loaded as cuts. A fetch that brings in more than 200,000 distinct trees and blobs, which is a few megabytes of tiny blobs, discards all tree and blob facts from that transaction, including legitimate ones. A full clone whose tip checkout alone exceeds 200,000 entries, as very large monorepos do, would then never warm up, so every hook re-hashes the whole tip tree.

**Impact:** single repo, performance only.

**Fix nuances:** the cap exists to avoid persisting stale history on cold clones. Persisting only objects reachable from the tips processed keeps that benefit without the cliff, but needs reachability tagging in the memo. A cheaper alternative is to persist the most recent 200,000 facts.

---

## A08-6 — Low — Bypass / Sabotage: cache artefacts are checksummed, not authenticated, and the store snapshot is incomplete

**Location:**
- `src/cache/catalog.rs`: `hash_with_context_key(CONTEXT, &bytes) != page.checksum`, with a public context string.
- `src/notebook/continuity.rs`: `hash_with_context_key(CTX, body)`.
- `src/cache.rs`, Windows `from_metadata`: `dev: (1u64 << 63) | attributes, ino: 0`, with no change time or file ID.
- `src/cache.rs`, `StoreFiles::scan`: fingerprints only `.pack`, `.idx` and loose files, not `multi-pack-index`, `commit-graph` or `refs/replace`.

**Attacker model and trigger:** someone with write access to `.git`, or a crafted repo archive.
- Forged pages are accepted by `load_cut` as `VerifiedCommitInfo::complete`.
- A new commit's digest derived from a forged parent cut would then be merged into the shared Notebook, giving a later false exit-2 in other repos.
- On Windows, a same-size pack rewrite with restored timestamps keeps its fingerprint.
- A dropped-in multi-pack-index or replace ref can change what an OID resolves to without changing any fingerprinted file, if `git.rs` does not disable replace refs.

**Impact:** potentially global through the Notebook, but the precondition already equals code execution through `.git/config` in Git's own trust model. I could not check how the manifest binds the root in `frontier.rs`; remote prediction of inode and ctime values looks infeasible on Unix.

**Fix nuances:**
- A per-user secret MAC key stored beside the Notebook would stop archive-shipped forgeries cheaply. It does not stop a same-user attacker.
- Fingerprinting or refusing lookup-affecting sidecar files is fail-safe, but it disables the cache for multi-pack-index users, who are exactly the large repos.
- A Windows change time needs a `GetFileInformationByHandleEx` call per file.

---

## A08-7 — Low — Injection (hardening): `resign_payload` signs before it authorises

**Location:** `src/sign.rs`, `resign_payload`:

```rust
let raw_sig = match fmt { SigFormat::Ssh => ssh_sign_raw(...)?, ... => gpg_sign_raw(...)? };
...
if orig_id != new_id { return Err(...differs from the key that signed the commit) }
```

**Trigger:** the user's key signs the payload first, and the identity comparison happens afterwards. If any caller outside this partition reaches this with a commit the user did not sign, the key performs a signing operation, with a token touch or pinentry prompt, over attacker-influenced bytes before the rejection. The signature is discarded, not leaked. Separately, each re-sign adds three signer invocations with no timeout inside the hook.

**Impact:** single command. The parsers themselves (base64, OpenPGP lengths, ASN.1 depth, SSHSIG) look sound; I found no panic or parser differential against OpenSSH.

**Fix nuances:**
- For SSH, the configured public key is known before signing whenever it is a literal `key::` or a `.pub` file. Compare it with the original signature's key first.
- For OpenPGP and X.509, a pre-check needs a `--list-secret-keys --with-colons` lookup, which is an extra subprocess and has subkey-selection subtleties. It may be simpler to assert at the call sites that only commits created in this hook invocation reach here.

---

## Minor items

- **`has_active_lines`** (`src/cache.rs`) does an unbounded `fs::read` of `info/alternates` and `info/grafts`. This is local-only; a bounded read fixes it.
- **`PackInfo::parse_v2`** (`src/cache.rs`) holds `oid_buf` and `chunks.to_vec()` at once, so peak memory is twice the OID table per pack, on top of all packs' tables being resident. Decoding in place avoids the doubling.
- **`check_locations`** (`src/cache.rs`) rejects any loose/pack overlap outright, with no reconciliation like the pack/pack path. A `--fix-thin` base that is loose locally would produce exactly that overlap; check how often `frontier.rs` calls this.
- **`write_stamp`** (`src/chain/cache.rs`) returns a hard "retry" error if the store changed while the cache was in use, after the object is already written. Falling back to an uncached recompute would be gentler than failing.