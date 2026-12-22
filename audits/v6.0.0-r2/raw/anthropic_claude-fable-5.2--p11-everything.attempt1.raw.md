I read the code against the three documents; nothing was run, so every statement below comes from reading. I have no line numbers I can trust, so I quote the code lines instead.

**Result:** the digest, tag, stamp, pin and exit-code logic holds everywhere I followed it. Five promises do not hold in every case. One is Medium (a digest in a name that only `FETCH_HEAD` knows) and four are Low.

## 1. The promises

### README.md

| # | Promise | Holds? | Where I saw it |
|---|---|---|---|
| R1 | A digest for any commit in a full clone; the commit is not changed | Yes | `chain/verify.rs` `walk`, `Open::close`; `canonical.rs` `canonical_commit` |
| R2 | `git bolt check <tag>` compares the name, `Bolt-Tree` and `Bolt-Commit`; any changed file or old commit is an error | Yes | `hooks/check.rs` `check_revision`; `tag.rs` `peel`; `Verifier::check` |
| R3 | `git bolt tag` verifies first, then makes the tag with the digests | Yes | `tag.rs` `measure` (`allow_shallow = false`), `create`, read-back |
| R4 | `git bolt verify tag` checks signature and digests | Yes | `tag.rs` `verify_tag`, `check_signature` |
| R5 | `lock` / `verify pins`: exit 1 if an action is not in the file, exit 2 if its files differ | Yes; see finding 5 for `--lockfile` | `pins/mod.rs` `verify_pins`, `Pin::verify_fetched` |
| R6 | The hook compares what is new with names, tag messages, stamps and the Notebook before Git writes | Names, tags, stamps: yes. Notebook: **not always** (findings 3, 4) | `hooks/events.rs` `verify_and_record`; `refs.rs` `verify_refs` |
| R7 | `enable` / `disable`, `--local`, needs Git 2.54 | Yes | `hooks/setup.rs` `configure`, `HookState::of` |
| R8 | `git bolt fetch` "checks what you fetch" | For refs: yes. For what only `FETCH_HEAD` names: **no** (finding 1) | `hooks/fetch.rs` `fetch`; `refs.rs` `fetched` |
| R9 | The hook stops partial clones, and shallow clones with a digest in a tag name | Yes. It also stops a shallow clone for a `Bolt-Commit:` line in a plain-named tag, which the text does not say (safe side) | `tag.rs` `Stated::check`; `Verifier::digest` |
| R10 | The Notebook records each object that is verified and compares on the next sight | Yes in the hooks, `fetch`, `verify`, `migrate`. `check`, `id`, `tag`, `verify tag`, `verify pins` neither compare nor record | `notebook.rs` `Writer::record`; callers in `events.rs`, `refs.rs` only |
| R11 | `git bolt verify` verifies all refs, locked actions, Notebook; `--verify-sig` adds signatures | Yes, for tags that state a digest (as the help text says) | `refs.rs` `verify_repository`; `commands.rs` `verify` |
| R12 | Stamps: one line more, the Git ID changes, the digest does not | Yes | `chain/write.rs` `add_record`; `canonical.rs` `is_left_out` |

### SECURITY.md

| # | Promise | Holds? | Where I saw it |
|---|---|---|---|
| S1 | Three alarm kinds, each with exit 2 and its first line | **Not for one case** (finding 2) | `error.rs` `FailureKind`; `chain/held.rs` `top` |
| S2 | After a refusal the ref is not written; `git bolt fetch` deletes `FETCH_HEAD` | Yes | `fetch.rs` (both error paths remove it) |
| S3 | Copies of wrong objects are kept, beside the clone for `git clone`, and never deleted | Yes | `evidence.rs` `keep_objects_of`, `Evidence::beside` |
| S4 | Exit 4 only for two different objects that Git itself hashed to one ID | Yes | `evidence.rs` `compare`, `ProofWitness` |
| S5 | Exit 3; `git bolt verify` puts a damaged Notebook aside | Yes for `verify`. The hook also puts it aside, sometimes silently (finding 4) | `notebook.rs` `Writer::open`; `refs.rs` |
| S6 | With the right digest, nothing else passes | Yes | every stated digest goes through `Verifier::check`, which computes it |
| S7 | `verify tag`, and `verify` / `fetch` with `--verify-sig`, check the signature | Yes, also for a tag object that only `FETCH_HEAD` names | `refs.rs` `verify_refs` (`stated.by == By::Tag \|\| name.starts_with("refs/tags/")`) |
| S8 | No ref is written if a digest in a tag, a stamp or the Notebook is wrong | Tag, stamp: yes. Notebook: **not always** (finding 3) | `events.rs` |
| S9 | `bolt.missing = error` refuses remote branches and tags, accepts local branches | Yes | `refs.rs` `is_local`, `spared` |
| S10 | `GIT_BOLT_SKIP_HOOK`, `disable --local`, `bolt.ignorePaths` (own configuration only) | Yes | `events.rs` `wanted_repo`; `ignore.rs` `parse` (only `global` / `system`) |
| S11 | Shallow: no commit digest; files and stamps verified; name digest refused; `--no-shallow` fails | Yes | `verify.rs` `Open::new` (`cut`), `close` |
| S12 | A partial clone is refused | Yes | `git.rs` `GIT_NO_LAZY_FETCH=1`, `begin_batch` |
| S13 | Git runs without `GIT_DIR` and the like, and without `git replace` | Yes | `git.rs` `scrubbed_git_cmd` |
| S14 | Policy and lockfile name only `owner/name`; a workflow that is not understood is an error | Yes | `pins/policy.rs` `repo_name`; `pins/workflow.rs` |
| S15 | The hooks start over when a file in `.git/objects` changed; typed commands verify everything | Yes. `git bolt index update` also reads the cache (harmless: the index is only a hint) | `cache/frontier.rs` `Seal::capture`, `still_same`; `index.rs` `update` |
| S16 | Actions go to a private temporary directory, no hooks, nothing is run | Yes | `fsutil.rs` `TempDir` (0700, removed on drop); `git.rs` `NO_HOOKS` |

### ADVANCED.md

| # | Promise | Holds? | Where I saw it |
|---|---|---|---|
| A1 | Which commits get a stamp | Yes, as far as reading shows | `events.rs` post-commit, post-merge, post-rewrite |
| A2 | Signed commits are signed again; on failure no stamp and a warning; `bolt.resign false` | Yes | `write.rs` `stamp`; `sign.rs` `sign_again`; `events.rs` `stamp_head` |
| A3 | `check --strict`; a copied stamp is no error but not accepted by `--strict` | Yes | `verify.rs` `close` (`Stamp::Copied`); `commands.rs` `check` |
| A4 | `bolt.missing` `warn` / `error`; only the last commit counts | Yes | `refs.rs` `verify_refs` |
| A5 | The table of tag kinds; `--format` | Yes | `commands.rs` `tag`; `tag.rs` |
| A6 | Rules `pin`, `signed-tag`, `unlisted`; scopes; both rules must be met; full ID needed; local actions followed | Yes | `policy.rs` `Policy::asks`; `pins/mod.rs`; `workflow.rs` `actions_used` |
| A7 | `--tree-only` in a shallow clone; a name digest then needs a good signature | Yes | `tag.rs` `verify_tag` (`signer.is_none() && … By::Name` is refused) |
| A8 | Index: lookup, update, fetch; a wrong index is exit 1 | Yes | `index.rs` `check` (`recorded == false` gives `policy`) |
| A9 | Settings and environment variables | Yes | `refs.rs` `MissingPolicy`; `hooks/mod.rs` `env_flag`; `