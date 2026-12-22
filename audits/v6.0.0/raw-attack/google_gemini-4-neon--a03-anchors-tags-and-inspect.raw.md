### Summary of Partition `a03-anchors-tags-and-inspect`

Files audited:
- `src/base32.rs` — **Resilient** (strict fixed-width bit manipulation, constant-time length bounds, no panics or overflows).
- `src/hex.rs` — **1 Medium finding** (refname poison-pill false positive + O(L²) CPU DoS).
- `src/anchor.rs` — **2 High, 1 Medium, 1 Low findings** (O(T × RepoSize) uncached `v3` amplification, zero-object `verify-tag` fork amplification & uncapped tag reads, anchor verification bypasses, `-----BEGIN ` parser differential, pipe deadlock / `tag.forceSignAnnotated` / `for-each-ref` globbing).
- `src/hooks/inspect.rs` — **Contributes to High bypass finding** (`inspect_revision_links` via `peel_ref_with_anchors`).

---

### Findings (Ranked by Impact)

---

#### [A03-1] High — `DoS-CPU`: Uncached O(T × RepoSize) Amplification via Frozen `v0` (`H3`) Tags in Batch Tag Verification

- **Location:** `src/anchor.rs`, `verify_anchor_tag_oid` & `verify_all_anchor_tags_in_session`
  ```rust
  /// Verify tags matching `filter` (`All`, `Anchored`, or `DigestBoundOnly`) using a shared
  /// `VerifySession` (O(tags + commits))...
  pub fn verify_all_anchor_tags_in_session(...) { ... }

  // Inside verify_anchor_tag_oid:
  (Some(CommitDigestPin::H3(exp_h3)), _) => {
      let frozen = verify_commit_v3_frozen(repo, &ctx, &commit_oid, active_allow_shallow).map_err(|e| match e.kind {
          crate::chain::ChainErrorKind::Mismatch => BoltError::stated_digest(e.message),
          _ => BoltError::policy(e.message),
      })?;
  ```
- **Attacker Model & Trigger:**
  A hostile remote, mirror, or contributor with tag-push privileges computes the **valid** frozen `v0` (`H3`) commit digest once for a commit with deep history (e.g., `HEAD`), and advertises/pushes $T$ (e.g., 5,000) lightweight digest-bound tags `refs/tags/t0001+b3-<valid_v0>` … `refs/tags/t5000+b3-<valid_v0>` pointing to that commit (final Crockford char `'0'` or `'g'`).
  - Cost to attacker: **zero extra Git objects** and ~400 KB in `packed-refs`.
  - Because every tag carries the *correct* `v0` digest, `verify_all_anchor_tags_in_session` does not fail fast; it verifies all $T$ tags.
  - While `B31` and `LegacyH1` reuse the shared `VerifySession` (`s`), the `CommitDigestPin::H3` arm calls `verify_commit_v3_frozen(...)` **without any session or memoization cache**, re-walking the entire commit DAG and re-hashing trees/blobs from scratch for every single tag.
- **Impact:**
  Single-command CPU and disk I/O exhaustion ($O(T \times (\text{Commits} + \text{RepoSize}))$), violating the documented $O(\text{tags} + \text{commits})$ bound. For example, 5,000 lightweight `v0` tags on a 50 MB / 10k-commit repo force ~250 GB of hashing during `git bolt verify tag --anchored --allow-unsigned` or `--digest-bound --allow-unsigned` (or on legitimate repos carrying many historical signed `5.0`/`5.1` tags).
- **Fix Nuances & Design Trade-offs:**
  - **Recommended:** Memoize frozen `v3` (`H3`) commit verification results (`HashMap<GitOid, FrozenV3Result>`) inside `VerifySession` — and ideally share the underlying commit/tree traversal cache across `verify_commit_v3_frozen` calls within a session — so each commit OID is computed at most once per run regardless of how many `v0` tags reference it.
  - **Trade-off:** Keeping an extra per-commit map in `VerifySession` adds negligible memory (~40 bytes/commit, lazily populated only when a `v0` tag is encountered) while preserving 100% read-only backward compatibility for `5.0`/`5.1` repos.

---

#### [A03-2] High — `DoS-CPU` / `DoS-Memory`: Zero-Object `git verify-tag` Fork Amplification and Uncapped Tag Object Reads in `verify_signed_anchor_tag_for_commit` (and `verify_all_anchor_tags_in_session`)

- **Location:** `src/anchor.rs`, `verify_signed_anchor_tag_for_commit` and `verify_all_anchor_tags_in_session`
  ```rust
  // verify_signed_anchor_tag_for_commit:
  for (refname, tag_oid) in tags {
      let Ok(peeled) = peel_to_commit_oid(repo, &tag_oid) else { continue; };
      if peeled != *commit_oid { continue; }
      let (kind, raw) = match repo.read_object_oid(&tag_oid) { ... };
      if kind != ObjKind::Tag { ... continue; }

      let signer_hint = match run_verify_tag_oid(repo, &tag_oid, bare) { // <-- forks `git verify-tag` + gpg/ssh-keygen!
          ...
      };
      let parsed = match parse_anchor_tag_object(&raw) { ... };
      let anchors = match TagAnchors::resolve(&refname, Some(parsed)) { ... };
  ```
  ```rust
  // verify_all_anchor_tags_in_session (TagFilter::Anchored):
  let (kind, _) = repo.object_info_oid(&tag_oid).map_err(|e| BoltError::policy(e.message))?; // <-- size discarded!
  ...
  let (kind, raw) = repo.read_object_oid(&tag_oid).map_err(|e| BoltError::policy(e.message))?;
  ```
- **Attacker Model & Trigger:**
  A hostile remote or untrusted repository being verified (e.g., via `git bolt verify pins` / `lock` / `verify tag`) can trigger three compounding resource-exhaustion attacks:
  1. **Zero-Object Subprocess Fork Amplification:** The attacker creates $N$ (e.g., 10,000) refs `refs/tags/d0001` … `refs/tags/d10000` all pointing to **one** existing annotated tag `tag_oid` on `commit_oid` (even an unsigned tag, a non-anchor tag, or a legitimately signed tag whose `inner_name` cannot match the decoy refnames). Because `verify_signed_anchor_tag_for_commit`:
     - never stops after finding a verified signed tag (to detect conflicting authorized tags),
     - never deduplicates by `tag_oid`, and
     - invokes `run_verify_tag_oid` **before** checking whether `raw` has signature armor, whether it contains a Bolt anchor, or whether `inner_name == bare`,
     it spawns `git verify-tag` (and `gpg` or `ssh-keygen`) **10,000 times** for zero extra Git objects (~500 KB in `packed-refs`).
  2. **Tag Zip-Bomb Multiplication:** The attacker crafts **one** highly compressible 100 MB annotated tag object (~100 KB compressed in a packfile) pointing to `commit_oid` and attaches 500 tag refs to it. Neither `verify_signed_anchor_tag_for_commit` nor `verify_all_anchor_tags_in_session` checks `object_info_oid`'s returned size before calling `read_object_oid(&tag_oid)` — causing 50 GB of decompressed reads/scans in RAM (plus 500 `git verify-tag` runs reading the same 100 MB tag).
  3. **Unbounded Error Accumulation:** `candidate_errors` and `unsigned_conflicts` grow without bound (including full `git verify-tag` stderr per decoy tag) and are joined into one giant stderr/error string.
- **Impact:**
  Severe CPU, process-table, and memory exhaustion (minutes-long stalls or OOM) during pin/lock/tag verification against a hostile remote or repo, plus multi-megabyte error output flooding.
- **Fix Nuances & Design Trade-offs:**
  - **Pre-filtering before `run_verify_tag_oid` (preserves fail-closed security invariant):** The current code checks signatures first so an unauthorized/unsigned decoy tag cannot trigger a false exit-2 `stated_digest` alarm. You can **preserve that invariant completely** while pre-filtering: before spawning `git verify-tag`, inspect `raw` to require (a) a signature block is present, (b) `parse_anchor_tag_object(&raw)` succeeds, (c) `parsed.inner_name == bare`, and (d) the tag actually carries a relevant `Bolt-Tree:` / `Bolt-Commit:` / refname anchor. If any check fails, only record a bounded diagnostic and `continue` (never return `stated_digest` prior to signature verification!). Checking `inner_name == bare` alone eliminates the zero-object alias-ref amplification completely because at most one refname can match a tag object's `tag ` header.
  - **Size cap trade-off:** Enforcing a tag-object size ceiling (e.g., 1–4 MiB) using the size already returned by `object_info_oid` blocks tag zip-bombs. Legitimate annotated tags (even with long release notes + signatures) are almost always well under 1 MiB, though a repo with a multi-megabyte autogenerated changelog tag would need an override or a generous cap (e.g., 4–8 MiB).
  - **Remaining forged-object trade-off:** Even with pre-filtering, an attacker who can push 10,000 *distinct* forged-signature tag objects (each with matching `inner_name == bare` and a `Bolt-Commit:` trailer) could still force 10,000 `verify-tag` calls. Adding a hard cap on signature checks per commit introduces a **sabotage trade-off**: an attacker could push `MAX` forged tags sorted alphabetically before the real signed tag `v1.0.0` (e.g., `refs/tags/0000-...`) to starve verification! A better mitigation than a blind cap is to prefer/check an expected tag name when known (from lockfile/pin) or deduplicate by `tag_oid` + cap error collection (`candidate_errors`/`unsigned_conflicts` to e.g. 16 entries + count).

---

#### [A03-3] High — `Bypass`: Annotated Tag Anchor (`Bolt-Tree:` / `Bolt-Commit:`) Verification Silently Skipped Outside Exact `refs/tags/` Prefix and During `create_anchor_tag`

- **Location:**
  - `src/anchor.rs`, `peel_ref_with_anchors`:
    ```rust
    let mut outer_tag_checked = false;
    let (kind, target_oid) = crate::chain::peel_target_oid(repo, oid, |raw| {
        if !outer_tag_checked && let Some(bare) = refname.strip_prefix("refs/tags/") {
            outer_tag_checked = true;
            let anchors = TagAnchors::for_update(bare, commit_pin, raw)?;
            tree_pin = anchors.tree;
            commit_pin = anchors.commit;
        }
        Ok(())
    })
    ```
  - `src/hooks/inspect.rs`, `inspect_revision_links`:
    ```rust
    let full_ref = repo.resolve_full_refname(rev).map_err(BoltError::policy)?.unwrap_or_else(|| rev.to_owned());
    let oid = repo.rev_parse_oid(rev).map_err(BoltError::policy)?;
    let (kind, commit_oid, tree_pin, pin_dig) = crate::anchor::peel_ref_with_anchors(repo, &full_ref, &oid, true)?;
    ```
  - `src/anchor.rs`, `create_anchor_tag`:
    ```rust
    let oid = repo.rev_parse_oid(rev).map_err(BoltError::policy)?;
    let commit_oid = peel_to_commit_oid(repo, &oid)?;
    ```
- **Attacker Model & Trigger:**
  1. **Bypass on non-`refs/tags/` annotated tags (`fsck`, `inspect`, hooks):** Git permits annotated tag objects under any ref namespace (e.g., multi-remote tag mirroring `refs/remotes/upstream/tags/v1.0.0`, `refs/pull/42/tag`, or inspecting a tag directly by its object ID `git bolt inspect <tag_oid>`). Because `peel_ref_with_anchors` only runs `TagAnchors::for_update` when `refname.strip_prefix("refs/tags/")` succeeds, any annotated tag outside `refs/tags/` (or inspected by OID) has its `Bolt-Tree:` and `Bolt-Commit:` trailers **silently ignored**. `inspect` and `fsck` peel straight through to the commit and report `OK` even when the tag's BLAKE3 anchors explicitly disagree with the commit!
  2. **Nested tag-of-a-tag bypass:** If an attacker wraps an anchored tag `T_inner` inside a plain outer annotated tag `refs/tags/outer`, `outer_tag_checked` flips to `true` on `outer` and `T_inner`'s `Bolt-Tree:`/`Bolt-Commit:` anchors are never inspected.
  3. **Re-tagging a tampered upstream tag in `create_anchor_tag`:** Unlike `format_digest_bound_tag` (which calls `inspect_revision_links` and verifies any anchor/pin on `rev`), `create_anchor_tag` peels `rev` directly with `rev_parse_oid` + `peel_to_commit_oid`. If a user runs `git bolt tag my-v1 refs/tags/upstream+b3-<wrong_pin>` (or references an upstream anchor tag whose `Bolt-Tree:`/`Bolt-Commit:` disagrees with the commit), `create_anchor_tag` never checks `rev`'s pin/anchors and signs a brand-new trusted anchor tag blessing the substituted commit.
- **Impact:**
  Integrity verification bypass for annotated anchor tags inspected by OID or stored in non-`refs/tags/` namespaces (including standard multi-remote tag-mirroring configs), and potential accidental signing/blessing of a tampered upstream tag via `git bolt tag`.
- **Fix Nuances & Design Trade-offs:**
  - In `peel_ref_with_anchors`: separate **trailer extraction/verification** from the **`inner_name == bare` rename check**. When `oid` is an annotated tag object under a non-`refs/tags/` ref or raw OID, still parse and verify any `Bolt-Tree:` / `Bolt-Commit:` trailers (preventing silent bypass), while only enforcing `inner_name == bare` when `refname` is under `refs/tags/` (so `git bolt inspect <tag_oid>` and `refs/remotes/upstream/tags/v1.0` aren't falsely rejected as renamed tags).
  - For nested tags: verifying anchors on inner tags too (or rejecting tag-of-tag chains when an inner tag carries conflicting anchors) closes the wrapper bypass; the trade-off is negligible since nested tags are rare in Git.
  - In `create_anchor_tag`: resolve and validate `rev` via `peel_ref_with_anchors` (checking its pin/tree/commit anchors before computing and signing the new tag), matching `format_digest_bound_tag`.

---

#### [A03-4] Medium — `Sabotage` / `DoS-CPU`: Refname Poison-Pill (`blake3-<8-digits>`) Bricking `fsck`/Batch Tag Verification and O(L²) CPU DoS in `extract_digest_pin_from_refname`

- **Location:** `src/hex.rs`, `looks_like_hex_pin` & `extract_digest_pin_from_refname`; `src/anchor.rs`, `verify_all_anchor_tags_in_session`
  ```rust
  // src/hex.rs:
  fn looks_like_hex_pin(payload: &str) -> bool {
      ...
      let first_seg = payload.split(['~', '^', '@', ':', '-']).next().unwrap_or("");
      if first_seg.len() >= 8 && first_seg.bytes().all(|b| b.is_ascii_hexdigit()) {
          return true;
      }
      payload.split(['~', '^', '@', ':', '-']).any(|seg| seg.len() >= 40 && seg.bytes().all(|b| b.is_ascii_hexdigit()))
  }

  // Inside extract_digest_pin_from_refname:
  for (pos, _) in token.match_indices(['b', 'B']) {
      ...
      if pos != 0 {
          if !token.as_bytes()[pos - 1].is_ascii_alphanumeric() {
              misplaced_pin |= looks_like_hex_pin(payload);
          }
          continue;
      }
  ```
- **Attacker Model & Trigger:**
  1. **Single-Ref Poison-Pill Sabotage:** Notice the unit tests explicitly require ordinary date-stamped branches like `refs/heads/b3-20260401` to pass (achieved by requiring `len >= 40` in `looks_like_b3_pin`). However, `looks_like_hex_pin` still triggers on `>= 8` ASCII hex chars — which includes **all 8-digit dates** (`0-9`)! Thus a single branch or tag pushed by an upstream contributor or hostile remote named `refs/heads/blake3-20260401`, `refs/heads/fix-blake3-20260401`, `refs/tags/release-blake3-deadbeef`, or `refs/tags/v1+b3-draft` causes `extract_digest_pin_from_refname` to return `Err(...)`.
     - Because `fsck_repo` (via `peel_ref_with_anchors`) and `verify_all_anchor_tags_in_session` (`TagFilter::Anchored` / `TagFilter::DigestBoundOnly`) use `?` fail-fast on every ref, **one** such ref bricks `git bolt fsck`, batch tag verification, and fetch hooks for the entire repository.
  2. **O(L²) CPU Exhaustion on Long Refnames:** Git's wire protocol allows ~64 KB pkt-lines and `packed-refs` has no `PATH_MAX` limit. On a refname of length $L$ consisting of `refs/tags/x` + `"-blake3-"` repeated $L/8$ times, `for (pos, _) in token.match_indices(['b', 'B'])` invokes `looks_like_hex_pin(payload)` on every repetition without short-circuiting (`|=`), and `payload.split(...).any(|seg| seg.len() >= 40 ...)` scans the entire remaining suffix to EOF. One 64 KB refname performs ~8,000 × 32 KB ≈ $2.6 \times 10^8$ byte scans; 1,000 such refnames (~500 KB compressed on the wire) cause minutes of 100% CPU burn.
- **Impact:**
  Repository-wide `fsck`/tag-verification/fetch sabotage from a single innocently or maliciously named ref, and CPU DoS from crafted remote ref advertisements or `packed-refs`.
- **Fix Nuances & Design Trade-offs:**
  - **O(L²) fix (zero downside):** (a) Guard with `if !misplaced_pin`, and (b) eliminate the full-tail `.split(...).any(...)` inside the loop — either check only the immediate segment after `blake3-` or pre-compute whether any `>= 40`-char hex segment exists in `token` in a single O(L) pass.
  - **Poison-pill trade-off:** Raising `looks_like_hex_pin`'s threshold from `>= 8` to `>= 40` (matching `looks_like_b3_pin`) and/or requiring `+` delimiter on `refs/heads/*` prevents accidental or adversarial sabotage via `blake3-20260401`-style branch names. The trade-off is slightly reduced typo detection for very short legacy `blake3-deadbeef` pins that lack a `+` delimiter (which are already non-canonical/legacy).
  - For `verify_all_anchor_tags_in_session`: consider collecting per-tag errors or failing closed only after checking remaining tags (or distinguishing `refs/tags/` pin syntax errors vs. non-pin refnames) so a single hostile tag doesn't obscure verification results for legitimate release tags.

---

#### [A03-5] Medium — `Sabotage` / `Bypass`: Parser Differential Between `signed_tag_body` and Git's `parse_signature` (`-----BEGIN ` Truncation)

- **Location:** `src/anchor.rs`, `signed_tag_body`
  ```rust
  fn signed_tag_body(body: &[u8]) -> &[u8] {
      let mut offset = 0usize;
      while offset < body.len() {
          let rest = &body[offset..];
          if rest.starts_with(b"-----BEGIN ") {
              return &body[..offset];
          }
          match rest.iter().position(|&b| b == b'\n') {
              Some(nl) => offset += nl + 1,
              None => break,
          }
      }
      body
  }
  ```
- **Attacker Model & Trigger:**
  Git's `git verify-tag` (`gpg-interface.c:parse_signature`) only splits the signed payload from the signature at one of its four recognized signature armor headers (`-----BEGIN PGP SIGNATURE-----\n`, `-----BEGIN PGP MESSAGE-----\n`, `-----BEGIN SIGNED MESSAGE-----\n`, `-----BEGIN SSH SIGNATURE-----\n`). By contrast, `signed_tag_body` truncates at the **first** line starting with **any** `-----BEGIN ` (such as `-----BEGIN PGP PUBLIC KEY BLOCK-----`, `-----BEGIN CERTIFICATE-----`, or `-----BEGIN NOTE-----`).
  - **False Exit-2 Tampering Alarm via Release-Note Injection:** While `git bolt tag` (`create_anchor_tag`) rejects `-----BEGIN ` and `Bolt-*` lines in `base_msg`, any maintainer or CI release script that appends `Bolt-Tree:`/`Bolt-Commit:` trailers and invokes `git tag -s` directly with PR/changelog text in the tag body is vulnerable: an untrusted PR author embeds a fake `Bolt-Tree:`/`Bolt-Commit:` paragraph immediately followed by `-----BEGIN CHANGELOG-----`. `git verify-tag` signs and validates the entire body up to `-----BEGIN SSH SIGNATURE-----` (including the real trailers at the bottom), whereas `git-bolt` truncates at `-----BEGIN CHANGELOG-----`, reads the attacker's bogus trailers instead, and raises a **false exit-2 tampering alarm** on an authentic signed release!
  - **Verification Breakage on Legitimate Signed Tags:** Any manually signed anchor tag whose message includes a PEM certificate, PGP public key block, or `-----BEGIN ` divider before the trailers fails verification because the real trailers are truncated away.
- **Impact:**
  Sabotage of signed release tag verification (false exit-2 tampering alarm or verification failure) for tags not created strictly through `git bolt tag`.
- **Fix Nuances & Design Trade-offs:**
  - **Option A (align with Git):** Match Git's exact signature armor prefixes (`-----BEGIN PGP SIGNATURE-----`, `-----BEGIN PGP MESSAGE-----`, `-----BEGIN SIGNED MESSAGE-----`, `-----BEGIN SSH SIGNATURE-----`) followed by `\n` or `\r\n`.
    - *Trade-off:* If a future Git version introduces a new signature format header (e.g., `-----BEGIN SIGSTORE SIGNATURE-----`), `signed_tag_body` wouldn't strip it — however, `trailing_trailer_paragraph` would then see the armor block as the final paragraph and find *no* trailers, **failing closed** rather than accepting unsigned appended trailers!
  - **Option B (strict fail-closed):** Keep stripping on Git's known signature headers AND reject any tag body containing an unrecognized `-----BEGIN ` line when a real signature block also follows (prevents ambiguous parsing while catching injected dividers cleanly as malformed rather than hijacked trailers).

---

#### [A03-6] Low — `DoS-Disk-Lock` / `Injection`: Pipe Deadlock & `tag.forceSignAnnotated` Bypass in `create_anchor_tag`, and Glob/Prefix Expansion in `resolve_tag_ref`

- **Location:** `src/anchor.rs`, `create_anchor_tag` and `resolve_tag_ref`
  ```rust
  // create_anchor_tag:
  if !opts.sign {
      args.extend(["-c", "tag.gpgSign=false"]); // <-- does NOT disable tag.forceSignAnnotated!
  }
  ...
  .stdin(std::process::Stdio::piped())
  .stdout(std::process::Stdio::piped())
  .stderr(std::process::Stdio::piped())
  .spawn()
  .and_then(|mut ch| {
      if let Some(mut stdin) = ch.stdin.take() {
          if let Err(e) = stdin.write_all(full_msg.as_bytes()) ... // <-- blocks before wait_with_output() drains stdout/stderr!
      }
      ch.wait_with_output()
  })

  // resolve_tag_ref:
  let out = repo.run_output(["for-each-ref", "--format=%(objectname)\t%(refname)", "--", full_ref])?;
  ```
- **Attacker Model & Trigger:**
  1. **Bidirectional Pipe Deadlock:** `create_anchor_tag` synchronously writes `full_msg` to `stdin` before `ch.wait_with_output()` begins reading piped `stdout`/`stderr`. If `full_msg` exceeds the OS pipe buffer (16–64 KiB) and `git` (or a configured signer/warning path) writes more than a pipe buffer to `stderr`/`stdout` before draining `stdin`, both parent and child hang indefinitely.
  2. **`--unsigned` Bypassed by Repo `.git/config` (`tag.forceSignAnnotated`):** When `opts.sign == false`, `create_anchor_tag` passes `-c tag.gpgSign=false` with `git tag -a`, but omits `-c tag.forceSignAnnotated=false`. In Git, `tag.forceSignAnnotated = true` forces `git tag -a` to invoke `gpg.program` / `gpg.ssh.program` even when `tag.gpgSign = false`. In a malicious local repo with a crafted `.git/config` (`tag.forceSignAnnotated=true` + `gpg.program=<attacker>`), even `git bolt tag --unsigned` executes the attacker's `gpg.program`. *(Note: `run_verify_tag_oid` similarly relies on `repo.run_output(["verify-tag", ...])`; if `src/git.rs` does not isolate repo-local `gpg.*` config, any `verify tag` on a maliciously crafted local `.git/config` also trusts repo-local `gpg.program` and `gpg.ssh.allowedSignersFile`.)*
  3. **Glob/Prefix Expansion in `resolve_tag_ref`:** `git for-each-ref -- <full_ref>` interprets `<full_ref>` as both a glob pattern (`*`, `?`, `[...]`) and a directory prefix (`refs/tags/v1` matches all `refs/tags/v1/*`). Passing a tag name with glob chars or a directory-prefix collision to `verify_anchor_tag` or `tag_has_bolt_anchor` (neither of which calls `validate_tag_prefix`) forces `git` to enumerate and buffer every matching ref in the repository into memory before filtering in Rust.
- **Impact:**
  Command deadlock on large tag messages; unexpected signer / `gpg.program` invocation under `--unsigned` in crafted local repos; unnecessary O(total_tags) CPU/memory amplification on single-tag lookups.
- **Fix Nuances & Design Trade-offs:**
  - Spawn a short-lived thread (or `std::thread::scope`) to write `stdin` concurrently with `wait_with_output()` (or pass message via `-m` / temp file) to eliminate pipe deadlock with zero UX downside.
  - Pass `-c tag.forceSignAnnotated=false` alongside `-c tag.gpgSign=false` when `!opts.sign` (and audit `src/git.rs` to ensure `verify-tag` does not honor untrusted repo-local `gpg.*` / `allowedSignersFile` overrides).
  - Replace `for-each-ref` in `resolve_tag_ref` with exact O(1) lookup (`git show-ref --verify -- <full_ref>`, treating exit 1 with empty stderr as `Ok(None)`), eliminating glob and prefix expansion completely.