I found **five concrete correctness issues** in `p09-releases`. Two can give a successful result for something that was not actually checked, two affect release preparation, and one causes a false test failure.

These are findings from static inspection of the supplied files. I have not executed the scripts. The Rust implementation of the digest and hook checks is not present in this part, so I cannot draw conclusions about those checks themselves.

| # | Severity | Finding | Confidence |
|---|---|---|---|
| 1 | Medium | The smoke test can run an old binary instead of the one it just built | Very high |
| 2 | Medium | The release version check accepts a lockfile without a `git-bolt` package | Very high |
| 3 | Medium | Windows line endings can stop release preparation halfway through | Very high |
| 4 | Medium | The version generator accepts version numbers that Cargo rejects | Very high |
| 5 | Low | The installer tests fail when the temporary directory contains spaces | Very high |

## 1. The smoke test can run an old binary instead of the one it just built

**Where:** `tools/smoke_user_env.py`, `main()`, lines 220–228; `Session.__init__()`, lines 32–36. Also relevant: `tools/land.py`, lines 43–49.

**Severity:** Medium  
**Confidence:** Very high

### How it happens

The smoke test builds the program and then independently constructs the path where it expects Cargo to have put it:

```python
subprocess.run(["cargo", "build", "--locked", "--bin", "git-bolt"], cwd=ROOT, check=True)
program = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug" / PROGRAM
```

Cargo supports specifying a build target through `CARGO_BUILD_TARGET`, including the machine's own native target. When a target is specified, Cargo puts the executable in a different directory.

For example, on an x86-64 GNU/Linux machine:

1. Build an earlier revision normally, leaving its executable in `target/debug/git-bolt`.
2. Check out a newer revision.
3. Run:

   ```sh
   CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu \
       python3 tools/smoke_user_env.py
   ```

4. Cargo builds the newer revision into:

   ```text
   target/x86_64-unknown-linux-gnu/debug/git-bolt
   ```

5. The Python script instead copies:

   ```text
   target/debug/git-bolt
   ```

   into the temporary session.

The smoke tests therefore exercise the earlier executable. If that executable passes the tests, the script prints:

```text
Everything a user does here works.
```

If there is no earlier executable, the script fails during `shutil.copy2()` despite a successful build.

There is a related problem with a relative `CARGO_TARGET_DIR` when the script is invoked from outside the repository: Cargo resolves it from `ROOT`, whereas the Python expression resolves it from the caller's working directory.

### What it means for a user

A maintainer can receive a successful smoke-test result for a different revision. Alternatively, a contributor with a perfectly valid Cargo configuration cannot run the landing gate.

This contradicts the purpose of testing the finished program and the description of `land.py` as an exact-commit landing gate.

### Smallest correction

Obtain the executable path from Cargo itself, using `cargo build --message-format=json` and selecting the `compiler-artifact` message for the `git-bolt` binary whose `executable` field is non-null.

Do not reconstruct the path from the environment. That also handles Cargo configuration files and relative target directories.

---

## 2. The release version check accepts a lockfile without a `git-bolt` package

**Where:** `tools/gen-ver.py`, `read_version()`, lines 40–45; `main()`, `--check` branch, lines 67–71.

**Severity:** Medium  
**Confidence:** Very high

### How it happens

`read_version()` is documented as checking that the version is the same in both Cargo files:

```python
found = {
    manifest["package"]["version"],
    *(package["version"] for package in lock["package"]
      if package["name"] == "git-bolt")
}
if len(found) != 1:
    sys.exit(...)
```

The manifest version is unconditionally inserted into the set. If the lockfile contains **zero** matching packages, the set still has exactly one member.

For example, suppose the manifest contains a correctly generated release version, and the lockfile has been damaged or incompletely regenerated so that its package list contains only other packages:

```toml
version = 4

[[package]]
name = "other"
version = "1.0.0"
```

This is sufficient to demonstrate the error in `read_version()`. The resulting `found` set contains only the manifest's version, so the function returns successfully.

On a release commit where the manifest's digest agrees with `HEAD^`, `python3 tools/gen-ver.py --check` consequently prints the version and succeeds without having found the version in `Cargo.lock` at all.

The same set construction also loses information about duplicate matching entries with identical versions.

### What it means for a user

The release preparation check gives a false positive about an inconsistent pair of Cargo files.

A later `cargo package --locked` should catch the missing package entry, so I would **not** conclude that the complete release workflow necessarily publishes such a crate. The demonstrated mistake is in the version checker itself.

### Smallest correction

Require exactly one matching lockfile entry before comparing versions:

```python
version = manifest["package"]["version"]
locked = [
    package["version"]
    for package in lock["package"]
    if package["name"] == "git-bolt"
]
if locked != [version]:
    sys.exit(
        f"Expected one git-bolt package at {version} in Cargo.lock; "
        f"found {locked}"
    )
return version
```

---

## 3. Windows line endings can stop release preparation halfway through

**Where:** `tools/gen-ver.py`, `PLACES`, lines 21–24; `commit_version()`, lines 48–61.

**Severity:** Medium  
**Confidence:** Very high for the specified input

### How it happens

The expression for finding the version in `Cargo.lock` is:

```python
r'^name = "git-bolt"\nversion = "'
```

The file is explicitly opened with:

```python
with open(name, newline="", encoding="utf-8") as file:
```

With `newline=""`, Python preserves the original line endings when reading. It does not turn `\r\n` into `\n`.

Consider a clean checkout with a valid `Cargo.lock` containing CRLF line endings, such as a Windows checkout using line-ending conversion. The relevant bytes are:

```text
name = "git-bolt"\r\nversion = "6.0.0+dev"\r\n
```

Run:

```sh
python3 tools/gen-ver.py 6.0.0
```

Assuming the configured `git-bolt id` succeeds:

1. The clean-tree check passes.
2. The script finds and rewrites the version in `Cargo.toml`.
3. It reads `Cargo.lock`, preserving the CRLF sequence.
4. The expression expects `"` immediately followed by `\n`, but encounters `\r`.
5. The replacement count is zero.
6. The script exits with:

   ```text
   Cargo.lock has no version of git-bolt
   ```

The version is present. The script has also already changed `Cargo.toml`, leaving the checkout dirty.

A second attempt then stops at the initial clean-tree check.

The same problem applies to `--dev` when its first replacement changes the manifest.

Whether this particular repository normally gives Windows users a CRLF `Cargo.lock` depends on the repository's `.gitattributes`, which is not supplied. The failure for a clean CRLF checkout is independent of that.

### What it means for a user

A maintainer cannot prepare a release from an otherwise valid checkout, receives an incorrect explanation, and has to undo a partial edit before trying again.

### Smallest correction

Allow both line endings while preserving the actual matched bytes:

```python
"Cargo.lock": (r'^name = "git-bolt"\r?\nversion = "', True),
```

I would also compute and validate all three replacements before writing any of the files. That prevents an absent or unrecognized version in the last file from leaving the earlier files modified.

---

## 4. The version generator accepts version numbers that Cargo rejects

**Where:** `tools/gen-ver.py`, `NUMBER`, line 19; `main()`, lines 67–77; `commit_version()`, lines 48–61.

**Severity:** Medium  
**Confidence:** Very high

### How it happens

The accepted version-number syntax is:

```python
NUMBER = r"[0-9]+\.[0-9]+\.[0-9]+"
```

This allows leading zeroes in any of the three numeric components. Cargo's semantic version syntax does not.

For example, start from a clean development checkout, with a working installed `git-bolt`, and run:

```sh
python3 tools/gen-ver.py 06.0.0
```

The argument passes `re.fullmatch(NUMBER, number)`.

The script then prepares versions of the form:

```text
06.0.0+b3-<digest>
```

in `Cargo.toml` and `Cargo.lock`, and puts `06.0.0` into the installation command in `README.md`.

`read_version()` checks the strings for equality, but does not check Cargo's version syntax. Consequently, in a repository without an additional commit hook that rejects the change, the script can make the commit and print a release tag.

The `--check` branch uses the same permissive `NUMBER` expression, so it does not reject this version on account of the leading zero either.

Cargo will subsequently reject the version when reading the manifest. This can be demonstrated with:

```sh
cargo metadata --no-deps --format-version 1
```

Other examples include `6.00.0` and `6.0.01`.

### What it means for a user

A typographical mistake in a release number can result in an actual release-preparation commit that Cargo cannot build or package. The error is discovered after the script has performed the operation that should have rejected it.

### Smallest correction

Require the semantic-version spelling of each numeric component:

```python
COMPONENT = r"(?:0|[1-9][0-9]*)"
NUMBER = rf"{COMPONENT}\.{COMPONENT}\.{COMPONENT}"
```

This fixes the demonstrated problem without adding a dependency.

For complete agreement with Cargo, also reject components greater than the maximum unsigned 64-bit integer before writing any files.

---

## 5. The installer tests fail when the temporary directory contains spaces

**Where:** `tools/test_install.sh`, fixture generation, lines 97–109, especially line 104; temporary-directory creation, line 9.

**Severity:** Low  
**Confidence:** Very high

### How it happens

The test creates executable shell-script fixtures using:

```sh
printf '#!%s\n# %s\n[ %s = %s ]\n' \
    "$SH" "$target" "$dir" "$fix" >"$file"
```

The arguments to `printf` are correctly quoted, but the paths written **into the generated shell program** are not quoted.

For example, on Linux with GNU `mktemp`:

```sh
mkdir -p '/tmp/bolt fixture'
TMPDIR='/tmp/bolt fixture' sh tools/test_install.sh
```

The fixture for a binary that is supposed to run successfully will contain a line resembling:

```sh
[ /tmp/bolt fixture/tmp.ABC123/fix = /tmp/bolt fixture/tmp.ABC123/fix ]
```

Instead of comparing two strings, the shell passes multiple arguments to `[`. The test fails even though the two paths are identical.

When `install.sh` subsequently runs the fixture with `--version`, it sees the nonzero status and correctly refuses to install it. The installer test reports a failure caused by the fixture rather than by the installer.

### What it means for a user

Contributors whose temporary-directory names contain spaces cannot reliably run the installer tests. A valid installer change can therefore appear to break installation.

This finding concerns the test harness, not the production installer's handling of spaces.

### Smallest correction

The generated program does not need to contain the paths at all. Decide the expected exit status while creating it:

```sh
if [ "$dir" = "$fix" ]; then
    status=0
else
    status=1
fi
printf '#!%s\n# %s\nexit %s\n' \
    "$SH" "$target" "$status" >"$file"
```

This preserves the distinction between working and failing binaries without making fixture behavior depend on shell parsing of temporary paths.

---

## Release recommendation

I would fix **#1–#4 before 6.0.0**. They are small corrections, and the first two are especially worth addressing because they concern successful checks that do not establish what their callers expect.

I found no basis in these five findings for claiming that the Rust implementation accepts an incorrect object digest or incorrectly permits a Git reference transaction. Those implementation files are outside the supplied material.