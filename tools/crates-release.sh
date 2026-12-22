#!/bin/sh
# Makes the crate of a release from a fresh clone of HEAD, with the compiler that
# tools/git-bolt-release.toolchain names, and writes it to dist/ with its SHA-256 and BLAKE3 hashes.
#
#     sh tools/crates-release.sh
#
# HEAD has to be the commit of a release (tools/gen-ver.py). RELEASE_ANY_COMMIT=1 takes any other as well.
set -eu
[ $# -eq 0 ] || { echo "crates-release: this takes no arguments" >&2; exit 2; }
cd "$(git rev-parse --show-toplevel)"
root=$PWD
stage=$(mktemp -d "${TMPDIR:-/tmp}/git-bolt-crate.XXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' INT TERM HUP

git clone --quiet --no-checkout . "$stage/source"
git -C "$stage/source" checkout --quiet --detach "$(git rev-parse HEAD)"
cd "$stage/source"
[ "${RELEASE_ANY_COMMIT:-}" = 1 ] || python3 tools/gen-ver.py --check
want=$(sed -n 's/^rustc //p' tools/git-bolt-release.toolchain)
for tool in rustc cargo; do
	have=$($tool --version | cut -d' ' -f2)
	[ "$have" = "$want" ] || { echo "crates-release: $tool is $have, and tools/git-bolt-release.toolchain names $want" >&2; exit 1; }
done
cargo package --locked --target-dir "$stage/target"

cd "$stage/target/package"
crate=$(echo *.crate)
{ sha256sum "$crate" 2>/dev/null || shasum -a 256 "$crate"; } > "$crate.sha256"
python3 "$stage/source/tools/blake3_ref.py" "$crate" > "$crate.b3"
mkdir -p "$root/dist"
cp "$crate" "$crate.sha256" "$crate.b3" "$root/dist/"
cat "$crate.sha256" "$crate.b3"
