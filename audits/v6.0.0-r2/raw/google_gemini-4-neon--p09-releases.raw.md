I found two mistakes in the release workflow and release build scripts.

---

### 1. Shallow detached-HEAD checkouts break `tools/crates-release.sh` and `tools/git-bolt-release.sh` (including `release-artifacts.yml` `workflow_dispatch` with a commit SHA)

- **Where:**
  - `tools/crates-release.sh`, lines 15–16 (`git clone --quiet --no-checkout . "$stage/source"` and `git -C "$stage/source" checkout --quiet --detach "$(git rev-parse HEAD)"`)
  - `tools/git-bolt-release.sh`, lines 28–29 (`git clone --quiet --no-checkout . "$build/source"` and `git -C "$build/source" checkout --quiet --detach "$(git rev-parse HEAD)"`)
  - `.github/workflows/release-artifacts.yml`, job `build`, lines 30–33 (`actions/checkout` with default `fetch-depth: 1`)

- **How it happens:**
  1. `.github/workflows/release-artifacts.yml` documents running the workflow manually on a commit before a release exists (line 7: `# To try this before a release exists: run it by hand, with the commit and the tag that it is going to have.`; line 14: `description: "Branch, tag or commit to build"`).
  2. In `build` (lines 30–33), `actions/checkout` omits `fetch-depth`, so it defaults to `fetch-depth: 1` (creating a shallow repository with `.git/shallow`). When `inputs.ref` is a 40-character commit SHA, `actions/checkout` fetches only that commit into `FETCH_HEAD` and detaches `HEAD` to it, leaving `refs/heads/*` and `refs/tags/*` empty.
  3. `tools/crates-release.sh` (line 15) and `tools/git-bolt-release.sh` (line 28) then run `git clone --quiet --no-checkout . "$stage/source"` (or `"$build/source"`). Because `.` is shallow, Git ignores `--local` object copying and falls back to `git-upload-pack`. `git clone` only fetches `refs/heads/*` and `refs/tags/*`, not a detached `HEAD`; finding none, it warns `You appear to have cloned an empty repository.` and transfers zero objects.
  4. The next line (`git -C ... checkout --quiet --detach "$(git rev-parse HEAD)"`) fails immediately with `fatal: reference is not a tree: <commit>` on every build job.
  5. The same failure happens locally if someone runs `tools/git-bolt-release.sh` or `tools/crates-release.sh` from a shallow clone whose `HEAD` is detached at a commit not reachable from any local branch or tag.

- **What it means for a user:** `Medium` — breaks the documented `workflow_dispatch` dry-run with a commit SHA and prevents rebuilding from shallow detached-HEAD checkouts.

- **The smallest correction:**
  Replace the `git clone` + `checkout` in `tools/crates-release.sh` (lines 15–16) with:
  ```sh
  git init --quiet "$stage/source"
  git -C "$stage/source" fetch --quiet "$root" HEAD
  git -C "$stage/source" checkout --quiet --detach FETCH_HEAD
  ```
  and make the same change in `tools/git-bolt-release.sh` (lines 28–29, using `"$build/source"`). Fetching `HEAD` directly works for both full repositories (fetching the full history, so `gen-ver.py --check` still has `HEAD^` and its ancestors) and shallow detached-HEAD checkouts with no branches or tags.

- **How sure you are:** High.

---

### 2. `release-artifacts.yml` skips `gen-ver.py --check` and never verifies the BLAKE3 digest in the crate version or in `$TAG`

- **Where:**
  - `.github/workflows/release-artifacts.yml`, job `build` lines 42–46 and job `compare` lines 87–112

- **How it happens:**
  1. In `build` (lines 42–46), `tools/crates-release.sh` runs with `RELEASE_ANY_COMMIT: "1"`, bypassing `python3 tools/gen-ver.py --check`, with the comment:
     ```yaml
     # `git-bolt id` is not here to check the version. The last job compares it with the tag.
     ```
  2. In `compare`, the only check on the version or tag is line 110:
     ```sh
     number=${TAG%%+*}
     [ "$TAG" = v0.0.0 ] || [ -f "git-bolt-${number#v}+b3-"*.crate ]
     ```
     This checks only that the version number matches and that `+b3-` appears in the filename. It does **not** check:
     - that the `+b3-<digest>` in `Cargo.toml`, `Cargo.lock`, and the `.crate` filename actually equals `git-bolt id HEAD^` (what `tools/gen-ver.py --check` verifies), or
     - that the `+b3-<digest>` in `$TAG` (which line 111 stamps into the release's `install.sh`) actually equals `git-bolt id HEAD`.
  3. Concrete scenario: a maintainer runs `python3 tools/gen-ver.py 6.0.0` (setting `Cargo.toml` to `6.0.0+b3-<digest(A)>` in commit `B`), then makes a follow-up fix commit `C` without re-running `gen-ver.py`, tags `C` as `v6.0.0+b3-<digest(C)>`, and publishes the release. `verify-tag.yml` passes (the tag matches `C`), and `release-artifacts.yml` also passes and publishes `git-bolt-6.0.0+b3-<digest(A)>.crate`, whose embedded BLAKE3 digest is wrong for `HEAD^`. Likewise, if a release is published with a mistyped tag digest (or `workflow_dispatch` is run with a wrong `tag`), `release-artifacts.yml` does not catch it before stamping `$TAG` into `install.sh` (since `verify-tag.yml` is a separate workflow that does not gate `release-artifacts.yml`).
  4. `compare` runs on `ubuntu-24.04` and already has the freshly built and hash-verified `git-bolt-x86_64-unknown-linux-gnu` binary available in `release/`.

- **What it means for a user:** `Medium` — the release pipeline can silently package a `.crate` with a stale/wrong BLAKE3 digest in its version or stamp an `install.sh` with a tag digest that disagrees with the built commit, while the comment in `build` implies the `compare` job performs this verification.

- **The smallest correction:**
  In `.github/workflows/release-artifacts.yml`, job `compare`:
  1. Add `fetch-depth: 0` to the `actions/checkout` step for `source` (lines 87–91) so `git-bolt id` has the full commit history.
  2. Replace line 110 with a check using a temporary executable copy of `git-bolt-x86_64-unknown-linux-gnu` (since `actions/download-artifact` does not preserve the executable bit):
     ```sh
     if [ "$TAG" != v0.0.0 ]; then
       bolt=$(mktemp)
       cp git-bolt-x86_64-unknown-linux-gnu "$bolt"
       chmod 755 "$bolt"
       version=$(GIT_BOLT_BIN="$bolt" python3 ../source/tools/gen-ver.py --check)
       [ -f "git-bolt-$version.crate" ]
       digest=$(cd ../source && "$bolt" id HEAD)
       rm -f "$bolt"
       [ "$TAG" = "v${version%%+*}+b3-$digest" ]
     fi
     ```

- **How sure you are:** High.