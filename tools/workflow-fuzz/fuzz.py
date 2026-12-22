#!/usr/bin/env python3
"""Looks for a workflow in which GitHub sees an action and `git bolt verify pins` does not.

It makes strange workflows, and gives each to `git-bolt` and to YamlDotNet, the library with which GitHub's runner
reads YAML. `git-bolt` may refuse a file. But if it reads one, it has to find every `uses:` that YamlDotNet finds.

    python3 tools/workflow-fuzz/fuzz.py [SECONDS] [DIRECTORY]

DIRECTORY has checkouts of repositories, whose workflows are changed at random as well. This needs Rust and the
.NET SDK 8 (`dotnet`), and is not a part of CI. It exits with 1 if something was overlooked.
"""

import glob
import multiprocessing
import os
import random
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCANNER = [os.path.join(HERE, "scanner", "target", "release", "scanner")]
LIBRARY = ["dotnet", os.path.join(HERE, "library", "out", "library.dll")]
AT_ONCE = 300

PIECES = [
    "a", "b", "b: ", "c:", ": ", ":", ", ", ",", "{", "}", "[", "]", "{ ", " }", "[ ", " ]", "#", " #", " # ", " ", "  ", "\t",
    "\n", "\n", "\n  ", "\n  ", "\n    ", "\n      ", "\n- ", "\n  - ", "\n    - ", "- ", "-", "? ", "?", "|", ">", "|\n", ">-\n",
    "|2\n", "|+ # c\n", "&x", "&x ", "&x\n", "*x", "*x ", "!", "!t ", "!!str ", "!<a]> ", "!<b}> ", "'", '"', "\\", '\\"', '"k"', "'k'",
    '"k":', '"k": ', '"k # l"', "'k: l'", "\u00a0", "\ufeff", "\u2003", "\u3000", "---", "\n---\n", "\n--- ", "\n...\n", "%", "@",
    "`", "<<: ", "=", "null", "~", "$", "${{ x }}", "\r\n", "\u0085", "name: s", "run: |\n", "steps:", "steps: ", '"steps":', "with:",
    "env: ", "x, ", "}, ", "], ", "[{", "}]",
]
USES = ["uses: evil/a@main"] * 6 + [
    "Uses: evil/a@main", "USES: evil/a@main", "u\u017fes: evil/a@main", '"uses": evil/a@main', '"uses":"evil/a@main"',
    "'uses': evil/a@main", '"\\x75ses": evil/a@main', "uses : evil/a@main", "uses:evil/a@main", "uses:\tevil/a@main",
    "uses: 'evil/a@main'", 'uses: "evil/a@main"', "uses:\n evil/a@main", "uses\n: evil/a@main", "? uses\n: evil/a@main",
    "uses: &z evil/a@main", "uses: evil/a/dir@main", "uses: evil/a@main\n        b", ", uses: evil/a@main", ", uses: evil/a@main}]",
    "uses: evil/a@main}", "uses: ./x", "uses: $/x", "- uses: evil/a@main", "- &y uses: evil/a@main", "&w uses", "*w : evil/a@main",
    '?"uses": evil/a@main', "?uses: evil/a@main", '\n"\\x75ses": evil/a@main}', "\n'uses': evil/a@main}", "\n'uses': evil/a@main}]",
]
FRAMES = [
    ("", ""),
    ("on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n", ""),
    ("jobs:\n  b:\n    steps:\n      - ", "\n        uses: evil/a@main\n"),
    ("jobs:\n  b:\n    steps:\n      - name: ", "\n        uses: evil/a@main\n"),
    ("jobs:\n  b:\n    steps: [{", "}]\n"),
    ("    ", "\n    b: c\n    uses: evil/a@main\n"),
    ("jobs:\n  b:\n    env: ", "\n    steps:\n    - uses: evil/a@main\n"),
    ("jobs: {b: {steps: [{name: ", ", uses: evil/a@main}]}}\n"),
    # A quote in front of the action that has its other half behind it.
    ("steps: [{a: ", ', uses: evil/a@main, b: c"}]\n'),
    ("steps: [{a: ", ", uses: evil/a@main, b: c'}]\n"),
    ("a: ", "\n  uses: evil/a@main\n"),
    ("a:\n  ", "\n  - b\n  uses: evil/a@main\n"),
    ("a: [b, ", "\n , {c: d, uses: evil/a@main}]\n"),
    ("a:\n  b\n    ", '\n"\\x75ses": evil/a@main}\n'),
    ("a:\n    b\n  - ", "\n'uses': evil/a@main}]\n"),
    ("- b\n  ", '\n- "\\x75ses": evil/a@main}\n'),
]


def some_pieces(rnd, least, most):
    pieces = [rnd.choice(PIECES) for _ in range(rnd.randint(least, most))]
    if rnd.random() < 0.8:
        pieces.insert(rnd.randint(0, len(pieces)), rnd.choice(USES))
    return "".join(pieces)


def workflow(rnd, real):
    kind = rnd.random()
    if kind < 0.35:
        return some_pieces(rnd, 1, 9)
    if kind < 0.8 or not real:
        before, after = rnd.choice(FRAMES)
        return before + some_pieces(rnd, 1, 7) + after
    text = rnd.choice(real)
    for _ in range(rnd.randint(1, 3)):
        at = rnd.randint(0, len(text))
        new = some_pieces(rnd, 1, 2) if rnd.random() < 0.7 else ""
        text = text[:at] + new + text[at + rnd.choice([0, 0, 0, 1, 1, 2, 5]):]
    return text


class Reader:
    def __init__(self, command):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def read(self, texts):
        """For each text the values of its `uses:`, or None if the program refuses it."""

        def ask():
            self.process.stdin.write(b"".join(text.encode().hex().encode() + b"\n" for text in texts) + b".\n")
            self.process.stdin.flush()

        # Both directions at once, or a full pipe stops both programs.
        thread = threading.Thread(target=ask)
        thread.start()
        found = []
        while (line := self.process.stdout.readline().rstrip()) != b".":
            if not line:
                sys.exit(f"{self.process.args[0]} ended")
            words = line.split(b" ")
            found.append(None if words[0] == b"refused" else [bytes.fromhex(word.decode()).decode() for word in words[1:] if word])
        thread.join()
        assert len(found) == len(texts)
        return found


def check_readers():
    """A reader that refuses everything would overlook nothing."""
    seen, broken = "steps:\n- uses: evil/a@main\n- uses: ./b\n", "a: [b"
    for command in (SCANNER, LIBRARY):
        reader = Reader(command)
        found = reader.read([seen, broken])
        reader.process.kill()
        if found != [["evil/a@main", "./b"], None]:
            sys.exit(f"{command[-1]} reads a simple workflow as {found}")


def name(value):
    """What git-bolt says for this value: without the directory within the repository, and in lowercase."""
    before, at, ref = value.lower().rpartition("@")
    return value.lower() if value.startswith(("./", ".\\", "$/")) else "/".join(before.split("/")[:2]) + at + ref


def work(seed, seconds, real, results):
    rnd, git_bolt, library = random.Random(seed), Reader(SCANNER), Reader(LIBRARY)
    counts, overlooked = [0, 0, 0], []
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        texts = [workflow(rnd, real) for _ in range(AT_ONCE)]
        read = [(text, found) for text, found in zip(texts, git_bolt.read(texts)) if found is not None]
        counts[0] += len(texts)
        counts[1] += len(read)
        for (text, found), values in zip(read, library.read([text for text, _ in read])):
            found = {value.lower() for value in found}
            for value in values or []:
                counts[2] += 1
                # An empty value names no action, and an image is none.
                if value and not value.lower().startswith("docker://") and name(value) not in found:
                    overlooked.append((text, value))
    git_bolt.process.kill()
    library.process.kill()
    results.put((counts, overlooked))


def main():
    seconds = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=os.path.join(HERE, "scanner"), check=True)
    subprocess.run(["dotnet", "publish", "-c", "Release", "-o", "out", "-v", "quiet", "--nologo"], cwd=os.path.join(HERE, "library"), check=True)
    check_readers()
    real = []
    if len(sys.argv) > 2:
        for path in glob.glob(os.path.join(glob.escape(sys.argv[2]), "*", ".github", "workflows", "*.y*ml")):
            with open(path, encoding="utf-8", errors="ignore", newline="") as f:
                text = f.read()
            if len(text) < 2500:
                real.append(text)
    workers, seed, results = max(1, (os.cpu_count() or 2) // 2), int(time.time()) * 1000, multiprocessing.Queue()
    processes = [multiprocessing.Process(target=work, args=(seed + n, seconds, real, results)) for n in range(workers)]
    for process in processes:
        process.start()
    all_counts, overlooked = [0, 0, 0], []
    for _ in processes:
        counts, some = results.get(timeout=seconds + 60)
        all_counts = [a + b for a, b in zip(all_counts, counts)]
        overlooked += some
    made, read, values = all_counts
    print(f"{made:,} workflows, {len(real)} real ones among those that they are made from; git-bolt read {read:,}, with {values:,} times `uses:` in them")
    for text, value in sorted(set(overlooked), key=lambda one: len(one[0]))[:20]:
        print(f"OVERLOOKED {value!r} in {text!r}")
    print(f"overlooked: {len(overlooked)}")
    sys.exit(1 if overlooked else 0)


if __name__ == "__main__":
    main()
