#!/usr/bin/env python3
"""Read-only compatibility replay. Run in a complete git-bolt checkout with tags."""

import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
# Frozen names, peeled Git targets and H1 commitments, not values learned from
# whichever ref a host happens to serve on the test day. No signer claim.
RELEASES = [
    ("1.0.0", "c63df5a3c90d471ff3c82943a692ee9028f8bccd", "108ab80a3d4c8b8ccec78a558bc8c52a2c281719a489f1121951556fb8556458"),
    ("1.1.0", "b816fe0f2187e9682f1de9ce91980fcb380531f4", "ff9983d541e0de840342b393d04f8507ef1ee4cff8b312f342e2fc56a2795596"),
    ("1.2.0", "a2ee78f4a29076aa317940322bae8b5fa4df97da", "c19a4c73a9e308e602cb91df6f1862489835cf0c512d5b14c863692d9a9077e0"),
    ("1.2.1", "7f6eef28c4a4aad58b7e0742df8ca955db078b01", "2568db003072d1873a5421bb06fb47605848f7589e3de23265c790e6154ee8cd"),
    ("1.3.0", "30c1a8c1f3dae90df9d16ea4121df3f2389acb65", "eac202bc277e4893a1b4e60d2614218e7ecc7f9a89136ca967d9fc79ac178efd"),
    ("2.0.0", "7339927d6aa4951ac4494de9578dcd6cf96e8b4e", "929b0f7553d6b4df867bf0203964b54a742fc7328d7d06317cd391e39277bab0"),
]


CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz"


def is_b3_v1(s: str) -> bool:
    return len(s) == 52 and all(c in CROCKFORD for c in s) and s[-1] in ("1", "h")


def main():
    binary = Path(sys.argv[1]).resolve(strict=True)
    for version, commit, digest in RELEASES:
        tag = f"v{version}+blake3-{digest}"
        subprocess.run([binary, "tag", "--verify", tag, "--allow-unsigned", "--strict"], cwd=ROOT, check=True)
        h1_id = subprocess.check_output([binary, "id", "--profile", "h1", commit], cwd=ROOT, text=True).strip()
        if h1_id != digest:
            raise SystemExit(f"historical H1 digest changed for {version}: got {h1_id}, want {digest}")
        raw = subprocess.check_output([binary, "check", "refs/tags/" + tag, "--expect", digest,
                                       "--strict", "--no-shallow", "--json"], cwd=ROOT)
        report = json.loads(raw)
        if not (report["commit_sha1"] == commit and report["ancestry"]["kind"] == "complete_to_roots"
                and report["profile"] == "git-bolt-b31" and is_b3_v1(report["b3"])
                and report["status"] == "verified"
                and report["links"]["legacy_verified"] and not report["links"]["verified"]
                and report["links"]["records"] == 0):
            raise SystemExit(f"historical result changed for {version}: {report}")
    print(f"OK: {len(RELEASES)} legacy tag bindings, exact H1 digests, and complete histories")


if __name__ == "__main__":
    main()
