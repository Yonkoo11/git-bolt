# Security

`git-bolt` 3.0.0 was audited before release across 7 clean-room partitions (100% of `src/`, `SPEC.md`, `SPEC-v3.md`, and `lean/GitBolt/Links.lean`) by three independent AI model families under our [pre-registered and published AI auditing process](QUALITY.md#pre-registered-and-published-ai-auditing)—with target commit, models, and exact prompts committed and publicly timestamped before the first run, every verified finding fixed with regression tests, and all unedited raw transcripts, wall-clock times, token counts, and USD spend published in [`audits/v3.0.0/REPORT.md`](audits/v3.0.0/REPORT.md) (alongside the earlier v2.0.0 audit rounds in [`audits/v2.0.0/REPORT.md`](audits/v2.0.0/REPORT.md) and [`audits/v2.0.0-r2/REPORT.md`](audits/v2.0.0-r2/REPORT.md)). Its canonical core and copy-safe v3 link model are also machine-proved in Lean 4.

## Reporting vulnerabilities

If you find a security issue, open a private advisory through GitHub's security advisory form for this repository (**Security → Advisories → New draft security advisory**). Confirmed vulnerabilities receive fixes, public advisories, crate yanks where unsafe, and public after-action reports for serious released defects.

## Threat model

Assume an attacker can already generate two distinct Git objects with the same SHA-1 hash that evade Git's built-in SHA1DC collision detector.

### Adversaries considered

1. A compromised Git host, mirror, or upstream action repository serving a SHA-1 collision or silently altering a blob, tree, commit, or ancestor commit.
2. A contributor or pull request attempting to smuggle a SHA-1 collision, YAML parser evasion, symlink redirection, or SSRF remote through workflow files, `.bolt/policy`, or `.bolt/pins.lock`.

### What git-bolt stops

Every mismatch below fails closed with exit code `2`.

- **Substitutions beneath an anchor or a local record:** Changing any file, directory, or ancestor commit beneath a signed anchor tag (`Bolt-Tree` / `Bolt-Commit`), a `.bolt/pins.lock` entry, a Notebook record, or a carrying commit fails verification.
- **Colliding trees behind signed Git tags (`git tag -s`):** `git bolt tag` embeds `Bolt-Tree` and `Bolt-Commit` in the tag body before `git tag -s` signs it. `git bolt verify tag` delegates signature verification to Git's native `git verify-tag` (SSH, OpenPGP, X.509; `--allow-unsigned` opt-out), requires the signed `tag <name>` header to match the ref name (blocking tag-rename spoofing), ignores bytes from `-----BEGIN ` onward, rejects duplicate or malformed trailers, and recomputes the BLAKE3 digests (`--tree-only` verifies `Bolt-Tree` on a `--depth=1` clone).
- **Swapped GitHub Actions (`uses: owner/repo@<sha>`):** `git bolt verify pins` verifies workflow SHAs in `permissions: contents: read` CI without touching workflow YAML—against publisher-signed anchor tags (`signed-tag`) or `.bolt/pins.lock` entries (`pin`). Both `.bolt/policy` and `.bolt/pins.lock` are resolved from the repository worktree root. `git bolt lock` refuses to overwrite a mismatched digest for an existing SHA and refuses `commit` to `tree` downgrades. Each verification run fetches into an ephemeral temporary bare repository and keeps no persistent mirror between runs.
- **An object you saw before arriving changed (local Notebook):** `~/.local/share/git-bolt/notebook/<00..ff>.nb` (256 pure-binary shards, automatically verifying and importing any legacy `<00..ff>.tsv` shards read-only) records `(kind, git_oid) -> blake3` and rejects both same-kind digest mismatches and cross-type object-ID reuse (`blob`/`tree`/`commit` sharing one OID). Under read-only `git bolt enable`, the `reference-transaction` hook checks and records every verified commit, tree, and blob in the arriving history (plus direct tree/blob refs). `scan`, `fetch`, and `verify` additionally inspect `FETCH_HEAD`. Concurrent writers acquire a kernel-released single directory advisory lock, reload and verify every touched shard before writing any, and refuse symlinks.
- **Refs left pointing at rejected objects:** The `reference-transaction` hook aborts the ref update before it commits; `git bolt fetch` snapshots refs beforehand and restores them via `git update-ref --stdin` if verification fails.
- **Mismatched name pins and carrying chains:** `+b3-<52-crockford>` (and legacy `+blake3-<64-hex>`) refname pins and `--stamp-commits` chains are checked by the hook during `git fetch`, by `git bolt verify history` (alias `check`), and by `git bolt fsck`, whatever `bolt.missing` is set to.

### What git-bolt does NOT stop

- **A bad first copy:** The Notebook compares an object against what your machine saw earlier. On first sight it has nothing to compare; a signed anchor tag or lockfile entry supplies an independent reference.
- **Day-0 simultaneous split-view with no shared anchor:** `git-bolt` intentionally uses no remote server, transparency log, or witness. If an attacker serves colliding objects A to Alice and B to Bob simultaneously and no anchor ever crosses between them, neither can detect the other's copy until an anchor crosses and is compared.
- **No per-repository key scoping on `signed-tag`:** `git-bolt` holds no keys and does not bind specific keys or signer names to specific repositories. A `signed-tag` rule delegates directly to stock `git verify-tag` (using your configured `gpg.ssh.allowedSignersFile`, OpenPGP keys, or X.509 certificates), which checks only whether *any* key Git accepts signed the tag. If one CI job configures Git to accept keys from two unrelated publishers, either publisher's key satisfies `signed-tag` for the other's repository. Pin third-party actions in `.bolt/pins.lock`, or verify unrelated publishers in separate CI jobs with separate Git signer configs.
- **Reusable workflows & malicious hosted CI backends:** For job-level reusable workflows (`uses: org/repo/.github/workflows/ci.yml@<sha>`), GitHub does not check the workflow out under `_actions/`, so `git bolt verify pins` verifies an independent fetch of that SHA (catching upstream or collision swaps) rather than internal runner bytes. A malicious hosted CI backend already controls runner execution without needing a SHA-1 collision.
- **Unpinned tips and unauthenticated `bolt-*` headers:** Without an anchor tag, out-of-band pin, or Notebook record, `bolt-*` headers alone are unauthenticated (`bolt.missing = error` is a coverage policy, not authentication). The default hook checks observations against named objects in scope. A copied v3 record can lose coverage of the current commit without becoming false. For the stronger requirement of one current, complete v3 stamp, use `git bolt check HEAD --strict-v3 --no-shallow`. H3 covers canonical content, not the raw `bolt-links` record itself. To authenticate that record, verify a signature on the actual carrying bytes.
- **Unmigrated submodules:** Gitlinks without a locally checked-out, independently verified BLAKE3 submodule commit fall back to their legacy Git commit ID (`0x01 || sha1` on SHA-1 repos, `0x03 || sha256` on SHA-256 repos); an asserted v3 `g=` or legacy `bolt-gitlink` (`0x02`) requires `--verify-submodules` to inspect the submodule's own raw objects.
- **Compromised local host, `GIT_BOLT_SKIP_HOOK=1`, malicious `.git/config` hooks, or a compromised `git` binary.**

## Hardening in Git subprocess calls, pins, and caches

- **Subprocess isolation:** Every `git` process launched by `git-bolt` scrubs inherited `GIT_*` steering variables (`GIT_DIR`, `GIT_OBJECT_DIRECTORY`, `GIT_GRAFT_FILE`, etc.) and passes `--no-replace-objects`, `GIT_NO_REPLACE_OBJECTS=1`, and `GIT_NO_LAZY_FETCH=1`. `git bolt fetch` rejects repo-redirecting and unsafe flags and their Git abbreviations (`-C`, `-c`, `--git-dir`, `--work-tree`, `--config-env`, `--upload-pack`, `--exec-path`, `--filter`, `--recurse-submodules`) and opens the current repository before fetching.
- **Pin SSRF and fail-closed YAML parsing:** `.bolt/policy` and `.bolt/pins.lock` accept only `owner/repo` slugs (resolved via `--github-base` or CLI `--map`) by default; raw URL remotes require explicit `--allow-custom-remotes` or `--map`. Symlinks, directories, empty files, bare `\r`, Unicode line separators, C0 controls, `${{` expressions inside `uses:`, and unsupported YAML `uses:` forms (flow collections, quoted/explicit/anchored/tagged keys, block scalars) all fail closed.
- **Ephemeral `--depth=1` pin fetches:** `git bolt verify pins` and `git bolt lock` fetch into exclusive `0700` BLAKE3-randomized temporary directories removed automatically when done. No mirror persists between runs.
- **Memory-only explicit checks & unified local Frontier cache:** Explicit audit commands (`verify`, `scan`, `id`, `check`, `fsck`, `coverage`) hash raw objects in memory without reading local hook checkpoints. Hook paths use a strictly local, BLAKE3-checksummed **local Frontier cache** (`<common_dir>/bolt-frontier/`, `GIT_BOLT_NO_CACHE=1` disables it) bound to validated object-store files and local Notebook continuity, caching only tree and blob cuts in shallow clones (never commit cuts) and replaying cold whenever an unresolved v3 observation could name an object behind a checkpoint. Repository-scale structures (pack `.idx` files, Frontier catalogs, commit lookup index shards, metadata objects, hook stdin, and evidence saves) have no arbitrary repo-scale size caps; genuine framing and recursion bounds (`git cat-file --batch` header line, tag peel depth `64`, ASN.1 depth `16`, bounded remote stderr) remain enforced fail-closed.

## Saving evidence, then clearing objects from a rejected fetch

Both stock `git fetch` (under the hook) and `git bolt fetch` write received objects into `.git/objects` before verification fails. Although the hook aborts the ref update and `git bolt fetch` restores moved refs, those received objects stay dangling in `.git/objects` because Git has no object quarantine for `git fetch`.

**Save first, then clear:**

1. At the moment of a disagreement where raw object bytes are in hand (in hooks, `scan`, `fetch`, `verify`, `check`, `verify tag`, and `verify pins`), `git-bolt` copies each disagreeing raw Git object whole into `<notebook>/evidence/` (or `<file>.evidence/` for a single-file Notebook), mode `0700` / `0600`, named `<format>-<git-id>-<kind>-<raw-blake3>`. Files in `evidence/` are never overwritten, truncated, or deleted by any command (record-only findings such as `YOUR NOTEBOOK HOLDS TWO RECORDS FOR ONE GIT ID` have no bytes in hand).
   - **Scope of automatic saves:** Notebook disagreements save every exact disagreeing commit, tree, or blob object. Stated-digest disagreements (`Bolt-Tree`, `Bolt-Commit`, `+b3-`/`+blake3-` refname, commit headers, and workflow pins) save the target commit and its root tree (for ephemeral pin fetches or deep ancestry mismatches, deeper subtrees and blobs are not persisted into `evidence/`; clone the repository or avoid pruning `.git/objects` if you need them). In `--read-only` mode, `git-bolt` never writes to `evidence/`, while still comparing against any already-saved objects so exit `4` can fire.
2. If an object cannot be saved whole (for example, disk full or read-only directory), `git-bolt` prints `evidence NOT saved` and warns you **not** to prune `.git/objects` until you have copied the object elsewhere.
3. Once the evidence file path is printed and you have inspected it, if a malicious mirror served a colliding object under an honest SHA-1 you did not already hold, a later fetch from an honest remote would reuse that dangling local object until you clear it:

```sh
git gc --prune=now --no-cruft
```

Warning: `git gc --prune=now --no-cruft` prunes **all** unreachable objects in the repository, not only those from the rejected fetch (including any unreachable stashes or commits you were keeping outside reflogs). If the repository has `.keep` packs or you want to be certain nothing lingers, discard the clone and re-clone from an honest remote.

To look for a second distinct object under any saved or watched Git ID in other clones on your machine, run:

```sh
git bolt evidence find /path/to/repo1 /path/to/repo2
```

If Git hashes two distinct objects to the same Git ID in one run, `git-bolt` exits `4` with `PROOF OF A HASH COLLISION` and prints standalone `printf` + `sha1sum`/`sha256sum` + `cmp` commands so anyone can verify the proof without `git-bolt` or Git.

## Commitment scope and author authentication

A verified `b3_commit` proves content integrity—files, directories, ancestry, and the commit's unsigned headers and message. It does not prove which repository, branch, or release label the commit belongs to, who signed it, or who approved it; those claims require separate authenticated evidence (such as a signed anchor tag, SSH/OpenPGP/X.509 commit signature verified on the same raw commit bytes, or a signed attestation). See [SPEC.md §5](SPEC.md#5-what-a-git-bolt-commitment-binds-and-reliance-boundaries) for the full normative scope and reliance boundaries.
