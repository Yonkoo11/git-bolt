# Report on the first audit of version 6

On December 21, 2026, we asked three AI models to look for security problems and other mistakes in commit [`6287c845`](https://github.com/servil-software-factory/git-bolt/tree/6287c845680ca3a85563d9118d48251deb2eac78), the first version of the code with the new format. This page says what they found, and what became of each finding.

**In short:**

- They reported 383 problems, many of them two or three times. We checked each one in the code, and tried out those that were about Git or GitHub. 217 are fixed, 123 are gone with the part of the program that they were about, 17 were gaps in the specification, 20 we accept, and 6 were no mistakes.
- **Two of them mattered to users of released versions:** a workflow file could hide its actions from `git bolt verify pins`, and with `unlisted = ignore` a locked action could be moved. Version 6.0.0 fixes both.
- **A third were about parts that nobody needed:** statements in a stamp about other commits, digests of submodules, one Notebook for all repositories with a log and a repair program. We took these out, and wrote most of the rest anew. The new program has about half as many lines.
- **Because so much changed, this audit does not count for the code that was released.** We announced a [second one](../v6.0.0-r2) for that.

## What was announced, and what was not

We [announced](PREREGISTRATION.md) the commit, the models, their settings and all 13 prompts in commit [`3596b996`](https://github.com/servil-software-factory/git-bolt/commit/3596b9962a21bc982e1cc5063126806b99febb46) before the first model was asked. The Internet Archive has a [copy from that time](https://web.archive.org/web/20261221130019/https://github.com/servil-software-factory/git-bolt/blob/3596b9962a21bc982e1cc5063126806b99febb46/audits/v6.0.0/PREREGISTRATION.md).

On the same day, we asked more questions that were not announced. We publish those answers too:

- **Attack:** the same code in ten parts, with the question how somebody could misuse it.
- **Load:** one model did not want to answer that question, so we asked it how the code behaves with large and strange input.
- **Draft:** early in the morning, before the announcement, we had asked about an earlier state of the code, which was never published. Most of what came out of that was already corrected in the commit that we announced.

| Questions | Model | Answers | Time | Tokens in | Tokens out | Cost |
| --- | --- | --- | --- | --- | --- | --- |
| Announced | `anthropic/claude-fable-5.2` | 13 | 7,253 s | 550,425 | 716,555 | $33.07 |
| | `google/gemini-4-neon` | 13 (14 attempts) | 5,650 s | 421,392 | 637,924 | $10.83 |
| | `openai/gpt-6.3-astra` | 13 | 1,283 s | 327,638 | 62,973 | $5.80 |
| Attack | `anthropic/claude-fable-5.2` | 9 of 10 | 4,728 s | 497,367 | 442,885 | $21.69 |
| | `google/gemini-4-neon` | 10 | 5,183 s | 350,082 | 552,297 | $9.33 |
| | `openai/gpt-6.3-astra` | 9 of 10, each a refusal | 109 s | 270,056 | 2,837 | $2.81 |
| Load | `openai/gpt-6.3-astra` | 10 | 480 s | 287,271 | 19,366 | $3.65 |
| Draft | all three | 21 (23 attempts) | 8,908 s | 806,522 | 879,269 | $29.20 |
| **Total** | | **98** | | | | **$116.38** |

One announced answer of Gemini reached its limit of length and was asked for again, as announced. For the part about workflows, Claude's answer to the attack question was held back by its provider, and three attempts with Astra returned nothing. So only Gemini has answered this one, and it found the most serious problem of all.

All answers are in [`raw/`](raw) (announced), [`raw-attack/`](raw-attack), [`raw-load/`](raw-load) and [`raw-draft/`](raw-draft), as we received them, also the failed attempts. The files `runs.json` there and here have the time, the cost and the hash of each, and `prompt-template.txt` and `manifest.json` say what was asked.

## What was wrong in released versions

| Problem | Versions | Found by |
| --- | --- | --- |
| **`git bolt verify pins` could be made to overlook all actions of a workflow,** with a file that begins with a byte order mark and then a block of text. GitHub runs such a file: we tried it. | 2.0.0 to 5.1.0 | PIN-03 |
| **With `unlisted = ignore`, an action in the lockfile could be moved** to another commit or to a tag, and passed as "unlisted". | 2.0.0 to 5.1.0 | Draft p05-4 |
| Actions that are used by an action in the repository itself were not looked at. | 2.0.0 to 5.1.0 | P06-04 |
| When `git bolt fetch` was interrupted, branches and tags stayed that had not been verified. | up to 5.1.0 | P13-04, A10-01 |
| An entry in `bolt.ignorePaths` could turn the hooks off for the whole home directory. | 5.1.0 | P10-04 |
| A small repository could make `git-bolt` use all memory, or run for hours. | up to 5.1.0 | A01-F3, F4, A02-04 to 07, and others |
| A line in one commit with a false statement about another one made the whole repository fail. | up to 5.1.0 | A01-F2, A02-01 to 03 |
| Digests in a tag were not compared if the tag was somewhere else than in `refs/tags/`. | up to 5.1.0 | Gemini A03-3 |

While we tested the new code, we found two more by ourselves. `--verify-sig` did not ask for the signature of a tag that was fetched without a name of its own. And `git bolt verify tag --tree-only`, together with `--allow-unsigned`, accepted a digest in the name of a tag that it had not verified.

None of this lets a wrong digest pass that was compared.

## What became of each finding

- **Fixed:** It was a mistake, and is corrected. If it was about what the program does, there is a test for it now.
- **Gone:** The code or the rule that it was about does not exist any more.
- **Specified:** The specification did not say this clearly, and does now.
- **Accepted:** It is true, and we leave it as it is.
- **No mistake:** We checked it, and it is not so.

`C` stands for Claude, `G` for Gemini, `A` for Astra. The numbers are those in the answers.

### Announced

| Part | Findings | About | Outcome |
| --- | --- | --- | --- |
| p01 | C S-01, S-02; G 01; A 02, 03 | The digest of a commit depended on what was known about its submodules. | Gone. A digest covers the Git ID of a submodule and nothing else. |
| p01 | C S-03, S-04; G 03; A 01 | The lines `tree` and `parent`, and commits without a message | Specified, with test vectors |
| p01 | C S-05; G 04; A 06 | What a stamp says about other commits | Gone. Only what it says about its own commit counts. The rest is specified. |
| p01 | C S-06; G 02; A 04, 09 | The model in Lean was not what the specification says, and its texts claimed too much. | Fixed: there is a new model, made from the new specification. |
| p01 | C S-07; A 07 | The files of the Notebook | Gone from the specification: only `git-bolt` reads them. |
| p01 | C S-08 | Names of tags that nearly have a digest in them | Fixed: a digest only counts after a `+` and at the end. |
| p01 | C S-09; A 08 | Test vectors that no repository could have | Fixed: there are new vectors, from a second implementation. |
| p01 | C S-10, S-11; G 05, 06, 07; A 05 | The last lines of a tag's message, directories, the index, the lockfile, words | Specified |
| p02 | C F1; G 01 | `b3-<digest>~1` passed as an ordinary name. | Gone |
| p02 | C F2, F6; G 03 | Submodules and statements about other commits | Gone |
| p02 | C F3 | Names like `blake3-20260401` were refused. | Fixed |
| p02 | C F4; G 04 | A commit without a message could have the digest of another one. | Fixed and specified |
| p02 | C F5; G 02; A 001 | A second stamp in an unknown format hid the first one. | Fixed |
| p02 | C F7 | Wrong exit code when a new stamp could not be read back | Fixed |
| p02 | A 002, 003, 004 | Comments that said something else than the code | Fixed |
| p03 | C F-01, F-03, F-04, F-05; A 02 | The verifier for old formats | Gone. Old digests are computed only if one is stated, and once. |
| p03 | C F-02; A 01 | A malformed object was reported as a wrong digest. | Fixed |
| p03 | C F-06, F-07, F-08 | Looking into submodules | Gone |
| p03 | C F-09; A 04 | Wrong names of formats in messages | Gone |
| p03 | A 03 | The number of commits depended on what had been verified before. | Fixed |
| p04 | C 01, 07; A 01, 02 | Memory, and threads that cannot be started | Fixed: this part was written anew. |
| p04 | C 02, 03, 05, 06; G 1; A 03 | Wrong exit codes, and digests in shallow clones | Fixed: digests are compared in one place only. |
| p04 | C 04 | A digest that is not in the last paragraph of a tag's message is ignored. | Accepted: so release notes can quote one. The specification says so. |
| p04 | A 04 | The summary of `fsck` | Gone, with the command |
| p04 | A 05 | Which paragraph is the last one | Fixed: as in Git |
| p05 | C 01, 02; G 3; A 02, 03, 04 | Submodules | Gone |
| p05 | C 03, 06, 08, 13; A 05, 06, 08 | Rules that the specification left open | Specified |
| p05 | C 04; G 1 | A wrong entry in the index raised an alarm. | Fixed: the index is only a hint. |
| p05 | C 05; G 2 | A damaged Notebook hid that a short digest fits two commits. | Fixed |
| p05 | C 09; G 4; A 07 | Writing a ref after `index fetch` | Gone: it prints the Git ID. |
| p05 | C 10, 11; A 01 | Limits, and leaving out what was there | Fixed: the index is always made as a whole. |
| p05 | C 07, 12 | Comments that name parts of the specification that do not exist | Fixed |
| p06 | C 01, 02, 03, 05; G 1; A 001 | Lockfiles of earlier versions | Fixed: each row is compared by the rules of its version, and only by these. |
| p06 | C 04 | Actions that an action in the repository uses | Fixed |
| p06 | C 06, 09; A 004 | Addresses in the policy and the lockfile, `--map` | Fixed: the files have no addresses any more, and what `--map` names is not printed with its password. |
| p06 | C 07; G 2 | Copies of what is wrong | Fixed |
| p06 | C 08; G 3; A 002 | Workflows that were read in another way than by GitHub | Fixed: the part that reads them is new, and is compared with the library that GitHub uses. |
| p06 | C 10 | Several small points | Fixed. Git's own time limits hold for fetching. |
| p06 | G 4 | `--unlisted` | Gone |
| p06 | A 003 | An input that has the name `uses` | Accepted: such a file is refused, and the input can have another name. |
| p07 | C 01, 02; A 03 | What an earlier check had found | Gone, with the statements about other commits |
| p07 | C 03, 04, 05 | Files that change while they are read | Fixed |
| p07 | C 06; A 02 | A test that tested nothing | Fixed: it was replaced. |
| p07 | A 01 | Memory on systems with 32 bits | Fixed |
| p08 | C NB-01 to NB-10; G 01 to 04; A 01 to 04 | The Notebook for all repositories, and its repair | Gone |
| p09 | C 01, 02, 03, 05, 06; G F-01, F-02; A 01, 03 | Its log, and the repair of that | Gone |
| p09 | C 04, 07; G F-03; A 02, 04 | Links, locks, Windows, and what is on the disk after a power failure | Fixed |
| p10 | C 01, 02, 05, 07, 09 to 12; G 2; A D01 to D05 | What `git bolt doctor` says | Fixed: it was written anew. |
| p10 | C 03 | `bolt.missing = error` does not cover local branches. | Accepted: that is your own work. [SECURITY.md](../../SECURITY.md#what-it-does-not-do) says so. |
| p10 | C 04, 08; G 1 | `bolt.ignorePaths` | Fixed |
| p10 | C 06; G 3 | Exit codes and names of formats when a commit is stamped | Gone |
| p11 | C G-01, G-03, S-01, T-01; A 002 | Limits, symbolic refs, X.509 signatures with content of their own, a directory that was left over, blanks in the name of a key | Fixed |
| p11 | C G-02 | Git before 2.45 fetches what is missing in a partial clone. | Accepted. SECURITY.md says so. |
| p11 | C S-02 | Git refuses stamps in repositories that keep both kinds of IDs. | Fixed: `git-bolt` makes none there, and says why. |
| p11 | A 001 | A path with a line break in it | Accepted: such a repository is refused. |
| p12 | C 01, 02, 03, 05 to 09; A 001 to 005 | Copies of what is wrong, exit codes, and what a proof says | Fixed: this part was written anew. |
| p12 | C 04 | `evidence find` writes copies. | Accepted: that is what it is for. |
| p13 | C 01; G 01 | The index was said to print digests in the old format. | No mistake. The tests compare them now. |
| p13 | C 02, 05, 06, 07; A 04, 05 | Exit codes, `--json` with `--strict`, a closed pipe | Fixed |
| p13 | C 03; G 02, 03; A 01, 02, 03 | `migrate` passed over some tags and errors. | Fixed |
| p13 | C 04 | Unverified branches and tags after an interrupted `git bolt fetch` | Fixed: they are verified before Git writes them. |
| p13 | C 08, 09; A 07 | Two commands for one thing, dead code, the help of the repair program | Gone |
| p13 | C 10; A 06 | The workflow for releases | Fixed |

### Attack and load

| Part | Findings | About | Outcome |
| --- | --- | --- | --- |
| a01 | C F1, F7, F9; G 5, 7 | Submodules | Gone |
| a01 | C F2, F8; G 3 | Statements about other commits: false alarms, and no limit | Gone |
| a01 | C F3, F4; G 1, 2, 4 | Small repositories that use all memory, or run for hours | Fixed: each directory is read once, and there are limits. |
| a01 | C F5 | One malformed object in the history, and nothing after it has a digest. | Accepted: Git's own checks refuse such an object too. |
| a01 | C F6; load P01 to P04 | The verifier for old formats | Gone |
| a01 | C F10; G 6 | Commits without a message | Fixed and specified |
| a02 | C 01, 02, 03, 07, 08; G 01, 04, 07, 09 | Statements about other commits | Gone |
| a02 | C 04, 05, 06, 11; G 03, 05, 08, 10 | Memory, and directories that were read again and again | Fixed |
| a02 | C 10; load 001 | Failed checks that were repeated for each branch, and what they said | Fixed |
| a02 | G 02 | Files that change without a new time, on Windows | Fixed: then the content is compared. |
| a02 | C 09; G 06 | Whoever can write into `.git` can forge the earlier results of the hooks. | Accepted: they can change Git's configuration as well. The commands that you type do not use these results. |
| a03 | C 1 | One wrong tag stopped the check of all others. | Fixed: all wrong ones are reported. |
| a03 | C 2 | "Authorized signer" | Fixed: the word is gone. SECURITY.md says what a good signature means. |
| a03 | C 3, 7; G 4 | Ordinary names were refused, or took long to read. | Fixed |
| a03 | C 4, 5, 6; G 1, 2 | Many tags, many signatures, large tags | Fixed: there are limits, and digests are computed once. |
| a03 | G 3 | Tags outside of `refs/tags/` | Fixed |
| a03 | G 5, 6 | Where a signature begins, and settings of Git when a tag is made | Fixed |
| a04 | C 01; G 01, 03 | What a server can make `index fetch` download | Fixed: there are limits. Accepted: a server can fill a disk with every fetch. |
| a04 | C 02; G 05 | A name that is not UTF-8 | Fixed |
| a04 | C 03, 04, 06; G 02, 08, 09 | One bad commit or entry, and there was no index. | Fixed |
| a04 | C 05; G 04 | Objects of any size were read into memory. | Fixed |
| a04 | C 07 | One Notebook for all repositories | Gone |
| a04 | C 08; G 10 | Local files | Fixed, or gone |
| a04 | C 09; G 07 | Environment variables and protocols | Fixed for those that lead to another repository. Accepted for the rest: your environment is yours. |
| a04 | G 06 | A name that is both a branch and a tag | No mistake: Git does not choose one. |
| a05 | G PIN-01, PIN-02 | `Uses:`, and `"steps":[{` | No way around the check: GitHub refuses such files, we tried it. `git-bolt` refuses them now as well. |
| a05 | G PIN-03 | A byte order mark and a block of text | Fixed. This was the most serious problem. |
| a05 | G PIN-04, PIN-05; load 01, 02 | Many fetches, many tags, digests that nobody asked for | Fixed |
| a05 | G PIN-06 | Addresses of other servers in the lockfile | Gone |
| a05 | load 03 | `lock --check` without a lockfile | No mistake: if there is nothing to lock, nothing is missing. |
| a06 | C F1, F4, F5, F6, F9, F10; G 01, 02, 04 to 07, 09; load 01 to 05 | The Notebook for all repositories, its log and its repair | Gone |
| a06 | C F2 | If one branch or tag is wrong, nothing is recorded. | Accepted: that is on purpose. |
| a06 | C F3 | The Notebook believes what it sees first. | Accepted: it cannot do otherwise, and the README says so. It is per repository now. |
| a06 | C F7, F8; G 03, 08 | `FETCH_HEAD` without a limit, long messages, links | Fixed |
| a07 | C 01 | One wrong branch, and Git writes none of them. | Accepted: that is up to Git. All wrong ones are named. |
| a07 | C 02, 03; G 02 | Notebook and copies in the home directory | Gone |
| a07 | C 04; G 04 | Settings of the repository, and objects for tags | Accepted: whoever can write into `.git/config` can turn off everything. The digests of a tag are verified each time. |
| a07 | C 05; G 05 | `bolt.missing` and `git pull <address>` | Accepted. SECURITY.md says so. |
| a07 | C 06, 09; G 01, 06; load D01 to D04 | No limits for input, `status` and links, texts of `doctor` | Fixed |
| a07 | C 07; G 03 | `bolt.ignorePaths` and worktrees | Fixed |
| a07 | C 08 | Git writes nothing if `git-bolt` was deleted. | Accepted: the message says how to go on. |
| a08 | C 1, 3, 5; G 03, 04, 06 | Many packs, large indexes, limits | Fixed |
| a08 | C 2, 4; G 01, 02, 05 | Statements about other commits, and one Notebook for all | Gone |
| a08 | C 6, 7 | Whoever can write into `.git` | Accepted, as in a02. Only commits that were just made are signed again. |
| a09 | C 01, 02, 04 to 08; G 1 to 4 | Copies of what is wrong: how many, whose, and what a proof says | Fixed: this part was written anew. |
| a09 | C 03 | No copy of an object with more than 128 MiB | Accepted. The message says so. |
| a10 | C 01, 02, 04, 05, 09; G 01, 02, 05 | `git bolt fetch` | Fixed: it was written anew. Signatures are only checked with `--verify-sig`, and the output says so. |
| a10 | C 03, 06, 07, 08; G 03, 04 | What `verify`, `scan` and `migrate` did before they recorded anything | Fixed |
| a10 | C 10 | Releases and `install.sh` | Fixed. Accepted: the hashes of a binary are in the same release as the binary. |
| a10 | load P01, P02 | Memory for the Notebook and for a small check in CI | Gone. The second is accepted. |

## How we worked

Each finding was read together with the code that it is about. If it was right, we wrote a test that fails with the old code, or took the code out. What Git or GitHub does was tried out, and not taken from an answer: that is how we found out that two of the three ways to hide an action do not work. Afterwards, we took away every single condition of the new program, one at a time, and looked whether a test fails. [Quality](../../QUALITY.md#the-tests) has more about that.
