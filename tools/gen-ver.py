"""The crate's version: a release's, the code after it, and the check.

    python3 tools/gen-ver.py X.Y.Z    # a release, from a clean tree
    python3 tools/gen-ver.py --dev    # the code after a release: X.Y.Z+dev
    python3 tools/gen-ver.py --check  # the version names this commit truly

One commit, on top of whatever HEAD is, setting the crate's version to
X.Y.Z+b3-<HEAD's canonical 52-char Crockford BLAKE3 ID>, and printing the
digest-bound release tag vX.Y.Z+b3-<release-commit's canonical ID>.
Because a string inside a commit cannot hold the hash of the commit it sits in,
Cargo.toml holds the parent code commit's canonical 256-bit BLAKE3 ID and the
release commit changes version strings alone (`Cargo.toml` and `Cargo.lock`).
"""
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

sys.dont_write_bytecode = True

CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz"
CROCKFORD_52 = r"[0-9a-hjkmnp-tv-z]{51}[01gh]"
RELEASE = re.compile(rf"([0-9]+\.[0-9]+\.[0-9]+)(?:\+(b3-{CROCKFORD_52}|[0-9a-f]{{40}}|dev))?")


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout.strip()


def hex64_to_crockford52(hex64: str) -> str:
    val = int.from_bytes(bytes.fromhex(hex64), "big") << 4
    chars = []
    for _ in range(52):
        chars.append(CROCKFORD[val & 0x1F])
        val >>= 5
    return "".join(reversed(chars))


def bolt_b3_id(rev: str, bolt_bin: str | None = None) -> str:
    exe = bolt_bin or os.environ.get("GIT_BOLT_BIN") or "git-bolt"
    p = subprocess.run([exe, "id", rev], capture_output=True, text=True)
    if p.returncode == 0:
        out = p.stdout.strip().splitlines()[-1].strip()
        if out.startswith("b3:"):
            out = out[3:]
        if re.fullmatch(CROCKFORD_52, out):
            return out
        # 4.x `git-bolt id` prints 64-hex H1; ask for `--v3` (H3) and encode to 52-char Crockford.
        p3 = subprocess.run([exe, "id", "--v3", rev], check=True, capture_output=True, text=True)
        out3 = p3.stdout.strip().splitlines()[-1].strip()
        m = re.fullmatch(r"(?:blake3-v3:)?([0-9a-f]{64})", out3)
        if m:
            return hex64_to_crockford52(m.group(1))
    sys.exit(f"failed to compute canonical BLAKE3 ID for {rev!r} using {exe!r}: {p.stderr.strip()}")


def edit(path: str, pattern: str, replacement: str) -> None:
    with open(path, newline="") as f:
        text, n = re.subn(pattern, replacement, f.read(), count=1, flags=re.M)
    if n != 1:
        sys.exit(f"{path}: no line matches {pattern}")
    with open(path, "w", newline="") as f:
        f.write(text)


def current() -> tuple[str, str | None]:
    manifest = tomllib.loads(Path("Cargo.toml").read_text())
    version = manifest["package"]["version"]
    m = RELEASE.fullmatch(version)
    if not m:
        sys.exit(f"Cargo.toml's version {version!r} is outside X.Y.Z[+b3-<52-crockford>|+dev]")
    return m.group(1), m.group(2)


def check_copies(full: str) -> None:
    manifest = tomllib.loads(Path("Cargo.toml").read_text())
    if manifest["package"]["version"] != full:
        sys.exit(f"Cargo.toml: expected git-bolt {full}, found {manifest['package']['version']!r}")
    lock = tomllib.loads(Path("Cargo.lock").read_text())
    versions = [p["version"] for p in lock["package"] if p["name"] == "git-bolt"]
    if versions != [full]:
        sys.exit(f"Cargo.lock: expected one git-bolt at {full}, found {versions}")


def set_version(full: str) -> None:
    edit("Cargo.toml", r'^version = ".*"$', f'version = "{full}"')
    edit("Cargo.lock", r'^(name = "git-bolt"\nversion = ")[^"]*', rf"\g<1>{full}")
    check_copies(full)


def stamped(full: str, message: str) -> str:
    files = ["Cargo.toml", "Cargo.lock"]
    try:
        set_version(full)
        git("commit", "-q", "--no-verify", "-m", message, "--", *files)
    except BaseException:
        git("checkout", "-q", "HEAD", "--", *files)
        raise
    return git("rev-parse", "HEAD")


def main() -> int:
    os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    if sys.argv[1:] == ["--check"]:
        release, named = current()
        full = f"{release}+{named}" if named else release
        check_copies(full)
        if named and named != "dev":
            if named.startswith("b3-"):
                want = "b3-" + bolt_b3_id("HEAD^")
                if named != want:
                    sys.exit(f"Cargo.toml version {full} names parent {named}, but HEAD^ has {want}")
            elif git("rev-parse", "HEAD^") != named:
                sys.exit(f"Cargo.toml version {full} names parent {named}, but HEAD^ is {git('rev-parse', 'HEAD^')}")
        return 0

    if sys.argv[1:] == ["--dev"]:
        if git("status", "--porcelain"):
            sys.exit("the tree must be clean")
        release, named = current()
        if named == "dev":
            sys.exit(f"the version is {release}+dev already")
        full = f"{release}+dev"
        stamped(full, f"Version {full}: the code after {release}")
        print(full)
        return 0

    if len(sys.argv) != 2 or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", sys.argv[1]):
        sys.exit("usage: python3 tools/gen-ver.py X.Y.Z | --dev | --check")

    version = sys.argv[1]
    if git("status", "--porcelain"):
        sys.exit("the tree must be clean")
    number = lambda v: tuple(map(int, v.split("+")[0].split(".")))
    tags = [number(t[1:]) for t in git("tag", "-l", "v*").split() if re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(\+.*)?", t)]
    if tags and number(version) <= max(tags):
        sys.exit(f"{version} is not newer than the latest tag, v{'.'.join(map(str, max(tags)))}")

    parent_b3 = bolt_b3_id("HEAD")
    full = f"{version}+b3-{parent_b3}"
    stamp = stamped(full, f"Version {full}")
    release_b3 = bolt_b3_id(stamp)
    print(f"version={full}")
    print(f"commit={stamp}")
    print(f"tag=v{version}+b3-{release_b3}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
