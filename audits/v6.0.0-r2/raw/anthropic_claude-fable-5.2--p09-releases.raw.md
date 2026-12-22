I found no mistake that I would rate Critical, High or Medium in `p09-releases`. I found two Low ones that I am fairly sure of, and two points I could not settle because the deciding file is not shown. This is from reading only; I ran nothing.

## Mistake 1: the digest in the crate version is never checked in the release workflow

- **Where:** `.github/workflows/release-artifacts.yml`, job `build`, step "Make the crate" (lines 43–48), and job `compare`, step "Check the hashes" (lines 110–111). It concerns `tools/crates-release.sh` line 19 and `tools/gen-ver.py --check`.
- **How it happens:**
  1. The build step sets `RELEASE_ANY_COMMIT=1`, so `crates-release.sh` skips `gen-ver.py --check`. That is the only place that compares the `+b3-<digest>` in the Cargo version with the digest of `HEAD^`.
  2. The comment says "The last job compares it with the tag". The last job only tests `[ -f "git-bolt-${number#v}+b3-"*.crate ]`. That checks the number and that some `+b3-` suffix exists; any digest passes.
  3. A realistic case: the release commit is made with `gen-ver.py 6.0.0`, then rebased because `main` moved (CONTRIBUTING asks for that). Its parent is now different, but `Cargo.toml` still holds the old parent's digest.
  4. If the tag is then made with the correct new name, the workflow goes green and the artifact contains `git-bolt-6.0.0+b3-<stale>.crate`.
- **What it means for a user:** Low. A crate can be released whose version states a digest that belongs to no parent of the release commit. The header of `crates-release.sh` ("HEAD has to be the commit of a release") is not enforced in CI. A version on crates.io cannot be corrected afterwards, only yanked.
- **The smallest correction:** In `compare`, for release events, check out `source` with `fetch-depth: 0`. Then run `chmod +x built/ubuntu-24.04-a/git-bolt-x86_64-unknown-linux-gnu` and `GIT_BOLT_BIN=$PWD/built/ubuntu-24.04-a/git-bolt-x86_64-unknown-linux-gnu python3 source/tools/gen-ver.py --check`. If you do not want that, change the comment to say that only the number is compared.
- **How sure:** High that the check is missing. The severity depends on whether the published crate comes from this artifact, which I cannot see.

## Mistake 2: the macOS binary is not reproducible in the way the script and SECURITY.md say

- **Where:** `tools/git-bolt-release.sh`, header line 4 ("Whoever builds the same commit gets the same bytes") and lines 33–51. Also `tools/git-bolt-release.toolchain`, the sentence in `SECURITY.md` ("anyone can build the same bytes with `tools/git-bolt-release.sh`"), and `diff -r "$os-a" "$os-b"` for `macos-15` in `release-artifacts.yml`.
- **How it happens:**
  1. For `aarch64-apple-darwin` the script checks only `has rustc`. Linking is done by the installed Xcode or Command Line Tools.
  2. Apple's linker writes the SDK version and its own version into the binary (`LC_BUILD_VERSION`). The ad-hoc signature covers these bytes.
  3. So two Macs with the same rustc but different Xcode versions produce different files and different hashes.
  4. `MACOSX_DEPLOYMENT_TARGET` is neither set nor cleared, so a value in the builder's environment also changes the output.
  5. To a smaller degree the same holds on Linux outside the container: clang and binutils are not checked, only `libc6-dev`.
- **What it means for a user:** Low. Somebody who rebuilds the macOS binary to check a release gets a different hash although nothing is wrong. In the release workflow, if the two `macos-15` machines get different runner images during a rollout, `diff -r` fails and the release stops until someone re-runs it.
- **The smallest correction:** Add lines to `tools/git-bolt-release.toolchain` for the macOS SDK and linker, for example from `xcrun --show-sdk-version` and `ld -v`. Check them with `has` in a `*-apple-darwin)` branch, and set `MACOSX_DEPLOYMENT_TARGET` there. Select that Xcode explicitly in the workflow. Otherwise, limit the claim to the container builds.
- **How sure:** Medium to high. I am sure nothing but rustc is checked on macOS. I am fairly sure about the Mach-O contents.

## Points I could not settle

- **`tools/test_install.sh` is not called by anything shown.** `ci.yml`, `tools/land.py` and `release-artifacts.yml` do not run it; the stamped `install.sh` only gets `sh -n`. If no test under `tests/` runs it, the installer is untested in CI. I would have to see `tests/`. The script and `install.sh` agree with each other as far as I can read them.
- **`.github/workflows/ci.yml`, `actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.2.2` (four places).** From memory, v4.2.2 has a different ID, beginning `11bd7190`. I cannot verify this offline, and the same prefix appears as the example in `SECURITY.md`. `git ls-remote https://github.com/actions/checkout refs/tags/v4.2.2` settles it in seconds.

## What I checked and found consistent

- **`install.sh` and `tools/stamp_install.py`:** the mapping from platform to asset to digest variable is the same in both. Nothing is installed when the script is cut short, on a signal, on a wrong hash, or when the binary does not run. The final move is a single rename.
- **`tools/test_install.sh`:** each of the 24 cases can fail for the reason it names; I found none that passes vacuously.
- **`tools/gen-ver.py`:** the version carries the digest of `HEAD^` and the tag carries the digest of `HEAD`, as the docstring says.
- **`release-artifacts.yml`, job `compare`:** every failing comparison stops the job under `set -eu`. The commit is compared across all six builds and with `github.sha`. The hashes are recomputed before `install.sh` is stamped.
- **`tools/ci-tools.sh`:** every download is checked with SHA-256 and BLAKE3 before it is unpacked.
- **`tools/check_history.py`, `tools/land.py`, `tools/smoke_user_env.py`:** I found no step that reports success without having compared.