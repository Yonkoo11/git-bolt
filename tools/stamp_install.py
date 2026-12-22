"""python3 tools/stamp_install.py TAG SOURCE OUT DIR

Writes the tag of the release, and the hashes of the binaries as they stand in the files `*.sha256` and `*.b3` in
DIR, into the empty lines of install.sh. That the binaries have these hashes is checked before.
"""
import pathlib, re, sys

TARGETS = ("X86_64_LINUX", "x86_64-unknown-linux-gnu"), ("AARCH64_LINUX", "aarch64-unknown-linux-gnu"), ("AARCH64_DARWIN", "aarch64-apple-darwin")
sys.tracebacklimit = 0  # An absent or binary file gives a one-line message and exit status 1.
if len(sys.argv) != 5:
    sys.exit(__doc__)
tag, source, out, directory = sys.argv[1:]
if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(\+b3-[0-9a-z]{52})?", tag):
    sys.exit(f"{tag!r} is not the tag of a release")
values = {"TAG": tag}
for key, target in TARGETS:
    for name, ext in ("SHA256", "sha256"), ("B3", "b3"):
        path = pathlib.Path(directory, f"git-bolt-{target}.{ext}")
        line = re.fullmatch(rf"([0-9a-f]{{64}})  git-bolt-{target}\n", path.read_bytes().decode())
        if not line:
            sys.exit(f"{path}: expected '<64 hex>  git-bolt-{target}' and a newline")
        values[f"{name}_{key}"] = line[1]
text = original = pathlib.Path(source).read_bytes().decode()
for name, value in values.items():
    text, count = re.subn(rf"^{name}=''$", f"{name}='{value}'", text, flags=re.M)
    if count != 1:
        sys.exit(f"{source}: expected one line {name}='', found {count}")
blank = text
for name, value in values.items():
    blank = blank.replace(f"{name}='{value}'", f"{name}=''")
if blank != original:
    sys.exit(f"{source}: the stamped text with empty values differs from the source")
pathlib.Path(out).write_bytes(text.encode())
