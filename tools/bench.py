#!/usr/bin/env python3
"""What does git-bolt cost?

    python3 tools/bench.py [--rounds N] [--repo PATH] [NAME=BINARY...]

Times a commit and a fetch of one commit in a small repository, with plain Git and with git-bolt.
With --repo, also the first and the second `git bolt verify` in a copy of that repository. Without a
BINARY it takes target/release/git-bolt; with several, it compares them. Every round tries all of
them in turn, and the medians are printed. Nothing outside a temporary directory is read or written.
Use a machine that does nothing else.
"""

import argparse
import os
import shutil
import statistics
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WHO = {f"GIT_{who}_{what}": value for who in ("AUTHOR", "COMMITTER") for what, value in (("NAME", "Bench"), ("EMAIL", "bench@example.org"))}


class User:
    """A home directory with a clone, and with one git-bolt or none."""

    def __init__(self, base, name, upstream, binary=None, enable=None, fetch=("git", "fetch")):
        self.name, self.fetch, self.times = name, fetch, {}
        self.home, self.clone = os.path.join(base, name.replace(" ", "-")), os.path.join(base, name.replace(" ", "-"), "clone")
        os.makedirs(os.path.join(self.home, "bin"))
        path = [os.path.dirname(shutil.which("git")), os.defpath]
        if binary:
            shutil.copy(binary, os.path.join(self.home, "bin", "git-bolt"))
            path.insert(0, os.path.join(self.home, "bin"))
        kept = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k != "XDG_CONFIG_HOME"}
        self.env = {**kept, **WHO, "HOME": self.home, "GIT_CONFIG_NOSYSTEM": "1", "PATH": os.pathsep.join(path)}
        self.run("git", "clone", "-q", upstream, self.clone, cwd=base)
        if enable:
            self.run("git", "bolt", "enable", *enable)

    def run(self, *command, cwd=None):
        subprocess.run(command, cwd=cwd or self.clone, env=self.env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def time(self, what, *command):
        start = time.perf_counter()
        self.run(*command)
        self.times.setdefault(what, []).append(1000 * (time.perf_counter() - start))

    def show(self, what, unit=1.0, suffix="ms"):
        times = [t / unit for t in self.times[what]]
        print(f"  {self.name:34} {statistics.median(times):9.2f} {suffix}   ({min(times):.2f} to {max(times):.2f})")


def change(repo, n):
    with open(os.path.join(repo, "file"), "w", encoding="utf-8") as f:
        f.write(f"{n}\n")


def small(base, binaries, rounds):
    maker = User(base, "maker", os.path.join(ROOT, ".git"))
    upstream = os.path.join(base, "upstream")
    maker.run("git", "init", "-q", "-b", "main", upstream, cwd=base)
    for i in range(40):
        with open(os.path.join(upstream, f"module{i}.rs"), "w", encoding="utf-8") as f:
            f.write(f"pub fn f{i}(x: u64) -> u64 {{ x.wrapping_add({i}) }}\n" * 40)
    maker.run("git", "add", ".", cwd=upstream)
    maker.run("git", "commit", "-q", "-m", "first", cwd=upstream)
    users = [User(base, "plain Git", upstream)]
    for name, binary in binaries:
        users.append(User(base, f"{name} enable", upstream, binary, ["--global"]))
        users.append(User(base, f"{name} enable --stamp-commits", upstream, binary, ["--global", "--stamp-commits"]))
        users.append(User(base, f"{name} fetch", upstream, binary, fetch=("git", "bolt", "fetch")))
    for n in range(rounds):
        change(upstream, n)
        maker.run("git", "commit", "-q", "-a", "-m", f"upstream {n}", cwd=upstream) if n else maker.run("git", "add", ".", cwd=upstream)
        for user in users[n % len(users):] + users[:n % len(users)]:
            user.time("fetch", *user.fetch)
            change(user.clone, n)
            user.run("git", "add", "file")
            user.time("commit", "git", "commit", "-q", "-m", f"local {n}")
    for what, those in ("commit", [u for u in users if u.fetch[1] != "bolt"]), ("fetch", users):
        print(f"\n{what}, {rounds} rounds")
        for user in those:
            user.show(what)


def whole(base, binaries, repo, rounds):
    users = [User(base, f"{name} on a whole repository", os.path.abspath(repo), binary) for name, binary in binaries]
    for n in range(rounds):
        for user in users[n % len(users):] + users[:n % len(users)]:
            # Everything that git-bolt keeps: in the repository, and up to version 5 in the home directory.
            for kept in (".git/bolt-notebook", ".git/bolt-frontier"):
                shutil.rmtree(os.path.join(user.clone, kept), ignore_errors=True)
            shutil.rmtree(os.path.join(user.home, ".local"), ignore_errors=True)
            user.time("first", "git", "bolt", "verify", "--skip-pins")
            user.time("again", "git", "bolt", "verify", "--skip-pins")
    for what in ("first", "again"):
        print(f"\ngit bolt verify, {what}, {rounds} rounds")
        for user in users:
            user.show(what, 1000.0, "s ")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rounds", type=int, default=11)
    parser.add_argument("--repo")
    parser.add_argument("binaries", nargs="*", metavar="NAME=BINARY")
    args = parser.parse_args()
    binaries = [binary.split("=", 1) for binary in args.binaries] or [["git-bolt", os.path.join(ROOT, "target", "release", "git-bolt")]]
    for name, binary in [["git", shutil.which("git")], *binaries]:
        print(f"{name}: {subprocess.check_output([binary, '--version'], text=True).splitlines()[0]}")
    with tempfile.TemporaryDirectory(prefix="git-bolt-bench-") as base:
        small(base, binaries, args.rounds)
        if args.repo:
            whole(base, binaries, args.repo, max(3, args.rounds // 4))


if __name__ == "__main__":
    main()
