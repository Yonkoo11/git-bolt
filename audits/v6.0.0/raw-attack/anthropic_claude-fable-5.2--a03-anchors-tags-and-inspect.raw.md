# Adversarial audit of `git-bolt` 6.0.0 candidate — partition a03-anchors-tags-and-inspect

**Verdict: not resilient.** I found seven concrete vectors: one High, four Medium, two Low, and nothing Critical. All findings come from reading the code; nothing was executed. A03-5 and A03-6 depend on code outside this partition (`chain.rs`, `git.rs`) and are marked conditional.

---

## A03-1 — High — Sabotage: unauthenticated digest claims raise exit-2 alarms and abort the whole batch

**Location:** `src/anchor.rs`
- `verify_anchor_tag_oid` returns `BoltError::stated_digest(format!("tag {:?} Bolt-Commit: expected b3:{}, got b3:{}", …))` regardless of `opts.verify_sig`, including for lightweight tags pinned only by name.
- `TagAnchors::for_update` (hook path) never checks a signature: `if err.is_disagreement() { ChainError::mismatch(err.message()) }`.
- `verify_all_anchor_tags_in_session` stops at the first failure: `return Err(s.capture_stated_oid(repo, target, err));`. `fsck_repo` in `src/hooks/inspect.rs` does the same.

**Attacker and trigger:** Anyone who can get a ref into the victim's `refs/tags/`. That includes a hostile clone, a contributor with tag push rights, or a fork added as a remote, since Git auto-follows tags that point at commits you already have.
1. The attacker creates a lightweight tag `0+b3-<any 52 Crockford chars ending in 1>` on a legitimate upstream commit. No object and no signature are needed.
2. Alternatively, they create an unsigned annotated tag whose last paragraph is `Bolt-Commit: b3:<wrong>`.
3. `verify tags`, `fsck`, and the fetch hook then report a stated-digest mismatch against the legitimate commit.
4. The evidence target is `peel_to_commit_oid(repo, &tag_oid).unwrap_or(tag_oid)`, so the innocent commit is captured, not the lying tag.
5. `for-each-ref` sorts by name, so the attacker picks a name that sorts first and no later tag is ever verified.

**Impact:** Per repository, persistent until the user deletes the tag by hand.
- It frames an upstream commit as tampered.
- Any real problem later in the ref list is hidden behind the first failure.
- If the evidence sink does not deduplicate (outside this partition), a scheduled `fsck` grows the evidence directory on every run.

**Fix nuances:**
- **The exit code cannot simply be downgraded.** "Name says X, target hashes to Y" is exactly what a re-pointed pinned tag looks like, and detecting that is the purpose of the pin.
- **Collect all failures instead of aborting on the first.** This removes the masking and gives a complete report.
- **Separate consumer-named pins from enumerated ones.** A pin the user named (CLI argument, lockfile) is their claim; one found by enumeration is the ref author's claim. Word enumerated failures as "unsigned ref claims…" and capture the tag or ref as evidence, not the commit.
- **Reject per ref in the hook**, not per fetch.
- **Optionally scope enforcement** to tags from trusted remotes or namespaces. The cost is that a moved pinned tag from an untrusted remote would go unreported.
- **Minor:** the message says `Bolt-Commit:` even when the claim came from the refname.

---

## A03-2 — Medium — Bypass/Sabotage: "authorized signer" means only that `git verify-tag` exited 0

**Location:** `src/anchor.rs`
- `run_verify_tag_oid` checks only `sig_out.status.success()`.
- `extract_signer_hint` takes the first `gpg: Good signature from "<UID>"` line from stderr.
- `verify_signed_anchor_tag_for_commit` returns `Err(BoltError::stated_digest("authorized signed tag …"))` from inside the loop, even after `verified_label` is already set.

**Attacker and trigger:** With OpenPGP and no `gpg.minTrustLevel`, `git verify-tag` exits 0 for any key in the keyring, trusted or not. That covers a contributor's key the user once imported, or any key at all if gpg `auto-key-retrieve` is on.
- **Bypass:** the attacker signs a tag with correct digests on their own malicious commit. It passes as a "publisher-signed anchor", and the label shows a UID the attacker chose, for example `sig verified: Linus Torvalds <…>`. This partition does not pin a signer; I could not see whether the caller does.
- **Sabotage:** the attacker signs a tag with a wrong `Bolt-Tree` or `Bolt-Commit` on a legitimate pinned commit. The early return turns an otherwise valid verification into exit 2, despite the doc comment that decoy tags "can never DoS a valid signed tag".

SSH signing is much less exposed, because it requires an allowed-signers file with principals.

**Impact:** Every signed-anchor check on machines using GPG. It affects any repository whose commits the attacker can tag.

**Fix nuances:**
- **Parse machine-readable status.** `git verify-tag --raw` gives `VALIDSIG <fingerprint>` and `TRUST_*`, which are not localised or self-asserted. The current English string matching also breaks silently under other locales.
- **Bind pins to a signer set** (fingerprints or principals in the lockfile or config). This is strict and breaks zero-config GPG users.
- **Cheaper alternative:** require `TRUST_FULLY` or better, or refuse to run without `gpg.minTrustLevel`. This hurts users who have no web of trust.
- **Limit who can raise the alarm.** Treat a conflicting signed tag as exit 2 only if its signer is in the same authorized set; otherwise list it as a non-authoritative conflict, as unsigned tags already are.

---

## A03-3 — Medium — Sabotage: pin-shaped but ordinary refnames are hard errors

**Location:** `src/hex.rs`, `extract_digest_pin_from_refname`, `looks_like_hex_pin`, `is_hex_pin_shaped`, `looks_like_b3_pin`. The key line is `else if after_plus || is_hex_pin_shaped(payload) { return Err(format!("malformed blake3 digest pin token {token:?}")) }`.

**Attacker and trigger:** Anyone who can create a ref name. These all return `Err`:
- `refs/heads/blake3-20260401` — eight digits pass `is_ascii_hexdigit`. The unit test asserts the sibling `b3-20260401` is accepted, so the two prefixes are inconsistent.
- `refs/heads/blake3-deadbeef`.
- `refs/tags/v1.2.0+blake3-avx2` and `refs/tags/v1.0.0+b3-build7` — plausible semver build metadata.
- `refs/heads/b3-<40 hex chars>`.
- `refs/heads/fix-blake3-v2-1a2b3c4d`.

Callers that propagate this error with `?`:
- `verify_all_anchor_tags_in_session`, for all three filters; the batch stops.
- `peel_ref_with_anchors`, used by hooks, fsck, scan, and `inspect_revision_links`.
- `tag_has_bolt_anchor`.

Only `verify_signed_anchor_tag_for_commit` degrades it to a per-candidate error.

**Impact:** One oddly named ref blocks tag verification and, through the hook, probably the fetch. The scope is per repository, and it will also happen by accident.

**Fix nuances:**
- **The heuristics exist for a reason.** They catch typos such as `v1-b3-<52>` that would otherwise be silently unpinned.
- **Enforce strictness where a pin is requested, not where refs are enumerated.** `parse_digest_bound_tag_name` already does the strict job for named pins. During enumeration, return `Ok(None)` with a counted warning ("N refs have pin-like names and were not treated as pins").
- **Keep the hard error only for `+`-delimited tokens under `refs/tags/`**, and decide explicitly whether `+b3-<not-52>` in semver build metadata should be fatal.
- **Fix the `blake3-<8 hex>` case regardless**, to match the tested `b3-` behaviour.

---

## A03-4 — Medium — DoS-CPU: unbounded `git verify-tag` spawning per pinned commit

**Location:** `src/anchor.rs`, `verify_signed_anchor_tag_for_commit`. The loop is `for (refname, tag_oid) in tags { let Ok(peeled) = peel_to_commit_oid(repo, &tag_oid) …; run_verify_tag_oid(repo, &tag_oid, bare) … }`.

**Attacker and trigger:** A hostile remote with N annotated, unsigned decoy tags on the pinned commit.
- Each decoy costs a `git verify-tag` spawn. A decoy carrying a bogus signature block also costs a gpg or ssh-keygen spawn.
- With `auto-key-retrieve`, each fake issuer ID adds a keyserver lookup, and there is no timeout.
- The loop keeps going after a valid tag is found, because it is looking for conflicts.
- Every tag in the repository is listed and peeled again on each call, with no cache across calls. If the caller invokes this once per pin (not visible here), `verify pins` costs pins × tags.
- `candidate_errors` accumulates the full stderr of every failure into one error string.

**Impact:** One command, but it can run for minutes to hours and may hang CI.

**Fix nuances:**
- **Pre-filter before spawning.** Skip tags with no `-----BEGIN ` line, and tags with neither a Bolt trailer nor a name pin. This is safe because such tags can neither verify nor conflict.
- **A hard candidate cap is itself an attack lever.** If the cap fails closed, an attacker adds cap+1 decoys to deny verification. Filter first, then cap only the survivors.
- **Early exit on first success** removes the cost but also removes conflicting-signed-tag detection.
- **Smaller items:** build the tag-to-commit map once per session, add a subprocess timeout, and truncate the error list.

---

## A03-5 — Medium (conditional) — DoS-CPU: frozen-v3 pins bypass the shared session

**Location:** `src/anchor.rs`, `verify_anchor_tag_oid`, H3 arm: `verify_commit_v3_frozen(repo, &ctx, &commit_oid, active_allow_shallow)`. The same call appears in `inspect_revision_links`. It takes no `VerifySession`, yet `verify_all_anchor_tags_in_session` documents "O(tags + commits)".

**Attacker and trigger:** The v0 digest is publicly computable. The attacker publishes thousands of lightweight tags `x<i>+b3-<valid v0 digest>` across a large history. Each tag passes, so there is no early abort, and each recomputes the frozen digest from scratch. Cost becomes tags × history. A legitimate 5.x repository with many release tags hits the same path.

This holds unless `verify_commit_v3_frozen` memoizes internally in `chain.rs`, which I could not see.

A smaller instance: `verify_tree_anchor(…, None)` in `verify_signed_anchor_tag_for_commit` recomputes the tree digest per signed candidate. That one is limited to tags that pass signature verification.

**Fix nuances:** Memoize frozen results in the session, keyed by commit OID. The cost is memory proportional to commits on linux-scale histories. A per-run budget is the alternative, but it fails legitimate large repositories.

---

## A03-6 — Low (conditional) — DoS-Memory: tag object size is fetched and then ignored

**Location:** `src/anchor.rs`, `verify_all_anchor_tags_in_session`: `let (kind, _) = repo.object_info_oid(&tag_oid)` followed by `repo.read_object_oid(&tag_oid)`. The same uncapped read occurs in `verify_anchor_tag_oid`, `verify_signed_anchor_tag_for_commit`, and `tag_has_bolt_anchor`.

**Attacker and trigger:** A hostile remote ships a multi-hundred-megabyte tag object, which compresses to almost nothing. If `read_object_oid` has no cap of its own (`git.rs`, not visible), the whole object lands in memory.

**Impact:** OOM of a single command.

**Fix nuances:** Tags are a few kilobytes in practice, even with long release notes and signatures. A dedicated cap of around 1 MiB, checked against the size already returned, is safe. Over-cap tags need a decision: skip with a warning in `Anchored` mode, hard error in `All` mode. A silent skip would let an attacker hide a tag from verification.

---

## A03-7 — Low — DoS-CPU: quadratic scan inside a refname token

**Location:** `src/hex.rs`, `extract_digest_pin_from_refname`. For each `b` in a token it calls `misplaced_pin |= looks_like_hex_pin(payload)`, and `looks_like_hex_pin` rescans the rest of the token with `payload.split([...]).any(...)`.

**Attacker and trigger:** A token made of repeated `-blake3-`. On the files backend a path component is at most 255 bytes, so this is negligible. With reftable, or with names parsed straight from a remote's ref advertisement (lines up to about 64 KB), it is roughly 10⁸ byte-steps per ref, multiplied by the number of refs.

**Fix nuances:** Reject refnames above a sane length (for example 1 KiB) before pin parsing, or stop scanning once `misplaced_pin` is true. A length cap is the simpler option and no legitimate ref comes near it.

---

## What held up

- **`base32.rs` decoding:** length and alphabet checks are strict, and I found no overflow or panic on untrusted input. The two `assert!`s are only reachable through caller constants.
- **Signature truncation:** `signed_tag_body` cuts at the first `-----BEGIN ` line, whereas Git cuts at the last. The parsed trailers are therefore always inside the signed payload, which is the safe direction.
- **`trailing_trailer_paragraph`:** linear time, and no slicing panics in the edge cases I traced (leading newline, CRLF blank lines, empty body).
- **Renamed alias refs:** the `inner_name != bare` check defeats re-pointing a signed tag object under a new pinned name.
- **`resolve_tag_ref`:** the for-each-ref pattern can glob, but the exact byte comparison on the result neutralises it.
- **Argument injection:** `git tag` and `verify-tag` calls use `--`, and `validate_tag_prefix` rejects a leading `-`.