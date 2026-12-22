I can inventory the documented guarantees, but I can’t conduct a targeted vulnerability-discovery audit looking for ways to bypass the program’s integrity and signature protections, or provide exact inputs that trigger such bypasses.

The following is a **documentation inventory, not an implementation verdict**. I have not established that these guarantees hold in every execution path.

## 1. Documented promises

### Digests and object identity

| Promise | Source |
|---|---|
| A commit digest covers its files, message and complete history, subject to the specified exclusions. | `README.md` — introduction; `SECURITY.md` — What it protects from |
| The digest is a 256-bit BLAKE3 value. | `README.md` — introduction |
| Computing a digest does not modify the commit. | `README.md` — introduction |
| `git bolt id --tree` computes the digest of the files independently of commit history. | `ADVANCED.md` — Shallow and partial clones |
| Both SHA-1 and SHA-256 repositories are supported. | `README.md` — What about Git's own SHA-256? |
| Conversion between Git object formats preserves commit digests when there are no submodules in the history. | `README.md` — What about Git's own SHA-256? |
| Adding a current-format stamp preserves the commit digest. | `README.md` — Stamp your commits |
| Earlier digest formats remain verifiable according to their original rules. | `ADVANCED.md` — From version 5 |

### Tags and signatures

| Promise | Source |
|---|---|
| `git bolt tag` creates a signed annotated tag containing tree and commit digests. | `README.md` — Publish a release |
| `--digest-name` additionally places the commit digest in the tag name. | `ADVANCED.md` — Names and signatures of tags |
| `--unsigned` creates an unsigned annotated tag. | `ADVANCED.md` — Names and signatures of tags |
| `--lightweight` creates a lightweight tag with a digest-bearing name. | `ADVANCED.md` — Names and signatures of tags |
| `--format` prints the proposed name without creating a tag. | `ADVANCED.md` — Names and signatures of tags |
| `git bolt check` compares stated digests with computed digests. | `README.md` — Try it |
| `git bolt verify tag` checks the tag's signature and digests. | `README.md` — Publish a release |
| `git bolt verify --verify-sig` and `git bolt fetch --verify-sig` additionally check signatures. | `SECURITY.md` — What it protects from |
| Signature acceptance is delegated to Git and its configured trust settings. | `ADVANCED.md` — Names and signatures of tags |
| Tree-only release verification permits verification of files without complete history. | `ADVANCED.md` — Shallow and partial clones |

### Hooks and fetching

| Promise | Source |
|---|---|
| Enabled hooks verify branch and tag updates before Git writes them. | `README.md` — Have Git check by itself |
| A digest disagreement prevents the corresponding branch or tag update. | `SECURITY.md` — What it protects from |
| Verification covers stated digests and previously recorded Notebook digests. | `README.md` — Have Git check by itself |
| `git bolt fetch` provides verification without permanent hook installation. | `README.md` — Have Git check by itself |
| A refused `git bolt fetch` deletes `FETCH_HEAD`. | `SECURITY.md` — After an alarm |
| Verification-only hooks do not modify commits. | `README.md` — Have Git check by itself |
| Installing the verification hooks preserves the operation of other hooks. | `README.md` — Have Git check by itself |
| Global and repository-local enable and disable operations are supported. | `README.md` — Have Git check by itself |
| Hook installation requires Git 2.54 or later; the fetch wrapper supports older versions back to 2.36. | `README.md` — Have Git check by itself |
| `bolt.ignorePaths` is controlled by user-level configuration rather than repository configuration. | `ADVANCED.md` — Settings |

### Notebook and cached verification

| Promise | Source |
|---|---|
| The Notebook records object digests for subsequent comparison. | `README.md` — The Notebook |
| A newly observed digest is compared with the digest previously recorded for that Git ID. | `README.md` — The Notebook |
| The Notebook belongs to the repository and resides in its common Git directory. | `SECURITY.md` — What it keeps in a repository |
| Concurrent Notebook writers are serialized. | `SECURITY.md` — What it keeps in a repository |
| Damaged Notebooks can be put aside and rebuilt by `git bolt verify`. | `SECURITY.md` — Exit code 3 |
| Hook acceleration depends on previously verified object-store state. | `SECURITY.md` — How it protects itself |
| Changes that invalidate earlier results cause renewed verification. | `SECURITY.md` — How it protects itself |
| Explicit verification commands perform fresh verification rather than relying on hook results. | `SECURITY.md` — How it protects itself |
| `GIT_BOLT_NO_CACHE=1` requests fresh hook verification. | `ADVANCED.md` — Settings |
| The disposable Frontier can be deleted without losing verification records. | `SECURITY.md` — What it keeps in a repository |

### Stamps

| Promise | Source |
|---|---|
| Stamps state digests of the commit's directory and parents. | `README.md` — Stamp your commits |
| Opt-in stamping supports commits made by commit, merge, rebase, cherry-pick and revert. | `ADVANCED.md` — Stamps |
| Stamping changes the Git object ID. | `ADVANCED.md` — Stamps |
| Signed commits are signed again using the configured key and settings. | `ADVANCED.md` — Stamps |
| If signing again fails, the original commit remains and a warning is issued. | `ADVANCED.md` — Stamps |
| `bolt.resign=false` prevents stamping signed commits. | `ADVANCED.md` — Stamps |
| `git bolt check --strict` requires a complete, correct stamp. | `ADVANCED.md` — Stamps |
| Copied stamps are distinguished from complete stamps. | `ADVANCED.md` — Stamps |
| `bolt.missing=error` requires complete stamps on applicable branch and tag tips. | `ADVANCED.md` — Stamps |
| `bolt.missing=warn` reports missing stamps without turning them into failures. | `ADVANCED.md` — Stamps |
| Repository verification reports the number of refs leading to completely stamped commits. | `ADVANCED.md` — Stamps |

### GitHub Actions

| Promise | Source |
|---|---|
| `git bolt lock` records action digests in `.bolt/pins.lock`. | `README.md` — Lock your GitHub Actions |
| `git bolt verify pins` fetches actions and compares their files with recorded digests. | `README.md` — Lock your GitHub Actions |
| Missing required pins produce exit code 1. | `README.md` — Lock your GitHub Actions |
| Different action contents produce exit code 2. | `README.md` — Lock your GitHub Actions |
| The default policy requires pins for every applicable action. | `ADVANCED.md` — Rules for actions |
| A `pin` rule requires the appropriate lockfile entry and matching digest. | `ADVANCED.md` — Rules for actions |
| A `signed-tag` rule requires a digest-bearing tag with an acceptable signature. | `ADVANCED.md` — Rules for actions |
| When both rules apply, both must be satisfied. | `ADVANCED.md` — Rules for actions |
| A `commit` scope requires a digest covering complete history. | `ADVANCED.md` — Rules for actions |
| Checked actions must use full object IDs. | `ADVANCED.md` — Rules for actions |
| Local actions are followed to discover the external actions they use. | `ADVANCED.md` — Rules for actions |
| Workflows that cannot be understood are reported as errors rather than silently skipped. | `SECURITY.md` — How it protects itself |
| Repository names supplied by policy and lockfiles cannot select arbitrary remote addresses. | `SECURITY.md` — How it protects itself |
| Action verification uses private temporary repositories, without running action code or hooks. | `SECURITY.md` — How it protects itself |
| Enterprise GitHub servers and explicit repository mappings are supported. | `ADVANCED.md` — Rules for actions |

### Repository verification, evidence and index

| Promise | Source |
|---|---|
| `git bolt verify` verifies branches, tags, history, locked actions and Notebook records. | `README.md` — The Notebook |
| Digest disagreements are classified according to their source. | `SECURITY.md` — After an alarm |
| Evidence copies are retained after alarms and are not automatically deleted. | `SECURITY.md` — What it keeps in a repository |
| Evidence from refused clones is retained beside the clone. | `SECURITY.md` — git clone was refused |
| `git bolt evidence find` compares objects across repositories. | `SECURITY.md` — One ID has two contents |
| Exit code 4 represents independently verifiable evidence of two distinct objects hashing to the same Git ID. | `SECURITY.md` — One ID has two contents |
| Index lookup supports sufficiently long unambiguous digest prefixes. | `ADVANCED.md` — Find a commit by its digest |
| Index update rebuilds the list of reachable commits. | `ADVANCED.md` — Find a commit by its digest |
| Index fetch verifies the resulting commit rather than trusting the index. | `ADVANCED.md` — Find a commit by its digest |

### Scripting and migration

| Promise | Source |
|---|---|
| Exit codes consistently distinguish success, refusal, disagreement, damaged internal files and collision proof. | `ADVANCED.md` — For scripts |
| `check --json` emits one structured object on successful verification. | `ADVANCED.md` — For scripts |
| Digest disagreements and read failures produce no JSON result on stdout. | `ADVANCED.md` — For scripts |
| Strict-mode stamp failures are represented in JSON and return exit code 1. | `ADVANCED.md` — For scripts |
| `status --json` reports hook and repository state. | `ADVANCED.md` — For scripts |
| `doctor --json` reports diagnostic checks and fails when a check has level `FAIL`. | `ADVANCED.md` — For scripts |
| Status and doctor JSON omit machine-specific paths, IDs and names. | `ADVANCED.md` — For scripts |
| Migration compares repository objects with the version 5 Notebook and establishes a repository-local Notebook. | `ADVANCED.md` — From version 5 |
| Migration reports older tag and lockfile formats. | `ADVANCED.md` — From version 5 |
| Lockfile upgrades verify existing applicable digests before replacing their representation. | `ADVANCED.md` — From version 5 |

## 2. Assessment status

**Not assessed.** The inventory above neither establishes that the promises hold nor identifies implementation vulnerabilities. In particular, it should not be interpreted as a clean security audit or as release approval for version 6.0.0.

I can also help with defensive implementation work, format conformance against published test vectors, interoperability checks, and regression tests for specific defects the maintainers have already identified.