### Partition Audit Summary (`p11-git-and-sign`)

Reviewed files:
- `src/git/temp.rs`
- `src/git.rs`
- `src/sign.rs`

#### Areas Verified
- **Temporary directory & scratch isolation (`src/git/temp.rs`):** Exclusive directory creation (`mkdir`, `0o700` on Unix) with 128-bit BLAKE3-derived unpredictable suffixes, `create_new(true)` (`0o600` on Unix) for private scratch files, and RAII cleanup on drop.
- **Git subprocess & object-store boundary (`src/git.rs`):**
  - `scrubbed_git_cmd` consistently strips `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_INDEX_FILE`, `GIT_GRAFT_FILE`, `GIT_SHALLOW_FILE`, `GIT_CONFIG`, and `GIT_EXEC_PATH`, while enforcing `--no-replace-objects`, `GIT_NO_REPLACE_OBJECTS=1`, and `GIT_NO_LAZY_FETCH=1`.
  - `resolve_real_git_with` requires absolute paths for overrides, ignores relative `PATH` entries, prefers user-facing `bin/git` over `git-core`, and prevents wrapper recursion via canonicalized path comparison.
  - `BatchProc` (`git cat-file --batch-command`) bounds header lines (`512` B), verifies OID echoes, reads object bodies with fallible `try_reserve` allocation, enforces full stream consumption (`limited.limit() == 0`) and trailing LF framing before re-parking the child, and kills/reaps the child on drop for any error or early exit.
  - `run_cmd_with_input` streams stdin on a scoped thread while draining stdout/stderr and reaping the child, avoiding pipe deadlocks and preserving child error diagnostics.
  - Raw Git tree, commit, and tag parsers strictly enforce `ObjectFormat` (`sha1`/`sha256`), reject unsupported tree modes, duplicate `tree`/`object`/`type` headers, and non-contiguous `parent` headers.
  - `symref_chain_targets` guards against cycles and excessive hop depth (`16`); `resolve_full_refname` forces `LC_ALL=C` + `core.warnAmbiguousRefs=true` to fail closed on ambiguous refnames.
- **Commit re-signing (`src/sign.rs`):**
  - `extract_and_strip_gpgsig` rejects foreign (`gpgsig` vs `gpgsig-sha256`), unrecognized `gpgsig*`, and duplicate signature headers, and `attach_gpgsig_header` preserves header-section integrity on both body-carrying and body-less commits.
  - `resign_payload` verifies the original signature over the unsigned commit payload before signing, verifies the new signature over the updated payload, and enforces strict signer identity equality (`orig_id == new_id`) across SSH, OpenPGP, and X.509 (`gpgsm`).
  - Wire-format validators (`extract_ssh_sig_pubkey`, `validate_openpgp_wire` covering v3/v4/v5/v6 packets, and `validate_x509_wire` covering DER and BER indefinite-length CMS `SignedData` with bounded ASN.1 nesting depth) reject multi-packet/multi-`SignerInfo` smuggling and truncated inputs without panicking.
  - Signer subprocesses scrub `GIT_*` environment variables (case-insensitively), avoid shell invocation (`split_git_cmdline`), and guard against leading-`-` option injection on key paths/identifiers.

### Verdict
**PASS — no concrete defects found.**