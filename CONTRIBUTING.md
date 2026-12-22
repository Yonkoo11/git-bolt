# Contributing

Bug reports, questions and pull requests are welcome. For a larger change, please open an issue first so that nobody wastes time. Report security problems [in private](SECURITY.md#report-a-vulnerability).

Contributions are accepted under all four licenses of this repository. Users can choose one: [MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE), [TGPPL-1.0](LICENSE-TGPPL) or [BOSL-1.0](LICENSE-BOSL.txt).

## What you need

- Rust 1.89 or later, with `rustfmt` and `clippy`
- [cargo-nextest](https://nexte.st)
- Git 2.54 or later, because the hooks need it
- Python 3
- For changes to the format: [elan](https://github.com/leanprover/elan), which installs Lean

## Before you open a pull request

```sh
python3 tools/land.py --skip-clean-check
```

This runs most of the checks that CI runs: formatting, `clippy`, the documentation, all tests, the test vectors, a session with the finished program, and the planted faults. It changes nothing in your checkout. While you work, `cargo nextest run` is enough. (Plain `cargo test` does not work, because each test needs its own process.)

If you change the proofs or the format:

```sh
python3 tools/gen_b31_vectors.py --check
cd lean && lake build --wfail && lake exe vectors
```

- **A new test has to fail without your change.** CI checks this with [cargo-causal](https://github.com/servil-software-factory/cargo-causal). If a change cannot have such a test because it only makes something simpler or faster, the documentation for [cargo-causal](https://github.com/servil-software-factory/cargo-causal) says what to write in the commit.
- **If you add a check, add a fault to [`tools/controls.py`](tools/controls.py)** that removes the check, and make sure a test fails.
- **If you change what users see, update the documentation too.** Write plain sentences for somebody who sees `git-bolt` for the first time. The tests look for commands, options and links that do not exist.
- **Please do not add a dependency.** There is one, and we want to keep it that way.

## Stamps

The commits in this repository have [stamps](ADVANCED.md#stamps), enforced by the organization's repository ruleset and CI. Turn them on in your clone before you commit:

```sh
git bolt enable --local --stamp-commits
```

GitHub's merge buttons make new commits without a stamp. So we do not use them: maintainers push the commit to `main` after CI has checked it. If `main` has moved on, we ask for a rebase.
