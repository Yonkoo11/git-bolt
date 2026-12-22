"""The version of the crate.

    python3 tools/gen-ver.py X.Y.Z    # makes the commit of a release, and prints its tag
    python3 tools/gen-ver.py --dev    # makes the commit after a release, with the version X.Y.Z+dev
    python3 tools/gen-ver.py --check  # prints the version, if this is the commit of a release

The commit of a release only sets the version: to X.Y.Z+b3-<digest> in Cargo.toml and Cargo.lock, and to X.Y.Z
in the command in README.md that installs it. This is the digest of the commit before it, since a commit cannot
have its own in it. That one is in the name of the tag, vX.Y.Z+b3-<digest>. They come from `git-bolt id`, or from
the program that GIT_BOLT_BIN names.
"""

import os
import re
import subprocess
import sys
import tomllib

# Cargo takes no zeros in front of a number.
NUMBER, DIGEST = r"\.".join(["(?:0|[1-9][0-9]*)"] * 3), "[0-9a-hjkmnp-tv-z]{51}[1h]"
# Where the version is, and whether that is the whole version or only the number.
PLACES = {
    "Cargo.toml": (r'^version = "', True),
    "Cargo.lock": (r'^name = "git-bolt"\nversion = "', True),
    "README.md": (r"cargo install git-bolt@", False),
}


def git(*args):
    return subprocess.run(["git", *args], check=True, stdout=subprocess.PIPE, text=True).stdout.strip()


def digest_of(commit):
    program = os.environ.get("GIT_BOLT_BIN") or "git-bolt"
    digest = subprocess.run([program, "id", commit], check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    if not re.fullmatch(DIGEST, digest):
        sys.exit(f"`{program} id` printed {digest!r}, which is no digest of git-bolt 6")
    return digest


def read_version():
    """The version, which has to be the same in both files of Cargo."""
    manifest, lock = (tomllib.load(open(name, "rb")) for name in ("Cargo.toml", "Cargo.lock"))
    version = manifest["package"]["version"]
    locked = [package["version"] for package in lock.get("package", []) if package["name"] == "git-bolt"]
    if len(locked) != 1:
        sys.exit(f"Cargo.lock has git-bolt {len(locked)} times, not once")
    if locked != [version]:
        sys.exit(f"Cargo.toml and Cargo.lock have different versions: {version} and {locked[0]}")
    return version


def commit_version(version, message):
    if git("status", "--porcelain"):
        sys.exit("there are changes that are not committed")
    texts = {}
    for name, (start, whole) in PLACES.items():
        with open(name, newline="", encoding="utf-8") as file:
            new = version if whole else version.partition("+")[0]
            texts[name], count = re.subn(rf'({start})[^\s"]*', rf"\g<1>{new}", file.read(), count=1, flags=re.M)
        if count != 1:
            sys.exit(f"{name} has no version of git-bolt")
    for name, text in texts.items():
        with open(name, "w", newline="", encoding="utf-8") as file:
            file.write(text)
    if read_version() != version:
        sys.exit("the version was not written as it should be; `git checkout .` undoes it")
    git("commit", "-q", "-m", message, "--", *PLACES)


def main():
    os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    match sys.argv[1:]:
        case ["--check"]:
            version = read_version()
            if version.partition("+")[2] != f"b3-{digest_of('HEAD^')}" or not re.match(rf"{NUMBER}\+", version):
                sys.exit(f"this is not the commit of a release: the version is {version}, and the digest of HEAD^ is {digest_of('HEAD^')}")
            print(version)
        case ["--dev"]:
            number = read_version().partition("+")[0]
            commit_version(f"{number}+dev", f"The code after {number}")
        case [number] if re.fullmatch(NUMBER, number):
            commit_version(f"{number}+b3-{digest_of('HEAD')}", f"Version {number}")
            print(f"v{number}+b3-{digest_of('HEAD')}")
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main()
