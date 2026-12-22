#!/usr/bin/env python3
"""The releases of git-bolt are still what they were. This needs a clone with the whole history and all tags.

    python3 tools/check_history.py [BINARY]

Each tag has the digest of its commit in its name, computed by the rules of its time. The names and commits
are written down here as they were published, so that this does not rest on what a server says today. It also
compares what `git bolt check` prints for one of them with the example in README.md.
"""

import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RELEASES = {
    "v1.0.0+blake3-108ab80a3d4c8b8ccec78a558bc8c52a2c281719a489f1121951556fb8556458": "c63df5a3c90d471ff3c82943a692ee9028f8bccd",
    "v1.1.0+blake3-ff9983d541e0de840342b393d04f8507ef1ee4cff8b312f342e2fc56a2795596": "b816fe0f2187e9682f1de9ce91980fcb380531f4",
    "v1.2.0+blake3-c19a4c73a9e308e602cb91df6f1862489835cf0c512d5b14c863692d9a9077e0": "a2ee78f4a29076aa317940322bae8b5fa4df97da",
    "v1.2.1+blake3-2568db003072d1873a5421bb06fb47605848f7589e3de23265c790e6154ee8cd": "7f6eef28c4a4aad58b7e0742df8ca955db078b01",
    "v1.3.0+blake3-eac202bc277e4893a1b4e60d2614218e7ecc7f9a89136ca967d9fc79ac178efd": "30c1a8c1f3dae90df9d16ea4121df3f2389acb65",
    "v2.0.0+blake3-929b0f7553d6b4df867bf0203964b54a742fc7328d7d06317cd391e39277bab0": "7339927d6aa4951ac4494de9578dcd6cf96e8b4e",
    "v3.0.0+blake3-36648df6dc0daa8f540f86bad730bc8e66c960f3f7314a5959f8202a3a6ce520": "c1f3775834e152a77c3bae2366df29a7d1a29f48",
    "v3.0.1+blake3-63f254a8c4d9872aa9646253438c886404ae483b71319748d4b4716ad33c5f77": "8a35bbe4d2be7a18ba17cd1d97416762db452c8e",
    "v4.0.0+blake3-fbe780fa1040bc7bee333c4faf8864e51cc048f017c16a5495d1aaefb47bec67": "47133e94e6c594b3998af61c97ebc9b4d760e14e",
    "v5.0.0+b3-4m2mcjkcrk169vkjkcy2m3n0fx6n8pj6xvy2bvhwjtmz6b4q33v0": "7b740681a24de9f044e3497e4f5a5f223217e55c",
    "v5.1.0+b3-419p3zgycyk9zka1c2k0vrafaxp3hwsryavse6wvcs2wgnctrv40": "009f5d00581a726748447e27a5edd40b3703c170",
}


def main():
    binary = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "target", "debug", "git-bolt"))
    for tag, commit in RELEASES.items():
        # This compares the digest in the name, among everything else.
        checked = subprocess.run([binary, "check", f"refs/tags/{tag}", "--no-shallow", "--json"], cwd=ROOT, check=True, stdout=subprocess.PIPE)
        report = json.loads(checked.stdout)
        if (report["commit"], report["history_ends_at"], report["error"]) != (commit, None, None):
            sys.exit(f"{tag} leads to something else than when it was published: {report}")
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as file:
        tag, example = re.search(r"\$ git bolt check (v.*)\n((?:.+\n)+)```", file.read()).groups()
    printed = subprocess.run([binary, "check", tag], cwd=ROOT, check=True, stdout=subprocess.PIPE).stdout.decode()
    if printed != example:
        sys.exit(f"README.md does not show what `git bolt check {tag}` prints:\n{printed}")
    print(f"All {len(RELEASES)} releases are what they were.")


if __name__ == "__main__":
    main()
