#!/bin/sh
# Builds a binary of a release from a fresh clone of HEAD, with the versions that
# tools/git-bolt-release.toolchain names, and writes it to dist/ with its SHA-256 and BLAKE3 hashes.
# Linux and Windows builds inside the pinned container (tools/git-bolt-release-container.sh) give the
# same bytes on any machine; macOS builds give the same bytes with the same Xcode/SDK.
#
#     sh tools/git-bolt-release.sh [TARGET]
#
# TARGET is this machine (Linux on x86-64 or Arm64, with nothing to load at run time, or macOS on Arm64),
# or x86_64-pc-windows-gnu, which is built on Linux with mingw-w64.
set -eu
stop() { echo "git-bolt-release: $1" >&2; exit "${2:-1}"; }
[ $# -le 1 ] || stop "give one target, or none" 2
target=${1:-$(rustc -vV | sed -n 's/^host: //p')}
program=git-bolt
case "$target" in
x86_64-unknown-linux-gnu | aarch64-unknown-linux-gnu | aarch64-apple-darwin) ;;
x86_64-pc-windows-gnu) program=git-bolt.exe ;;
*) stop "no release has a binary for $target" 2 ;;
esac
cd "$(git rev-parse --show-toplevel)"
root=$PWD

# The same path on every machine: that is the simplest way to keep it out of the binary.
build=/tmp/git-bolt-release-build
mkdir -m 700 "$build" 2>/dev/null || stop "$build is there already. Another build is running, or one was stopped; then delete it"
trap 'rm -rf "$build"' EXIT
trap 'exit 1' INT TERM HUP
git clone --quiet --no-checkout . "$build/source"
git -C "$build/source" checkout --quiet --detach "$(git rev-parse HEAD)"
cd "$build/source"

# has NAME VERSION: this machine has to have the version that is named.
has() {
	want=$(sed -n "s/^$1 //p" tools/git-bolt-release.toolchain)
	[ "$2" = "$want" ] || stop "$1 is $2, and tools/git-bolt-release.toolchain names $want"
}
has rustc "$(rustc --version | cut -d' ' -f2)"
unit=$(printf '\037')
flags="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo${unit}--remap-path-prefix=$(rustc --print sysroot)=/rust${unit}--remap-path-prefix=$build/source=/src"
case "$target" in
*-linux-gnu)
	has libc6-dev "$(dpkg-query -W -f='${Version}' libc6-dev)"
	export CC=clang
	flags="$flags${unit}-Ctarget-feature=+crt-static${unit}-Clinker=clang"
	;;
*-windows-gnu)
	# No time in the header, and nothing to load that does not come with Windows.
	flags="$flags${unit}-Clinker=x86_64-w64-mingw32-gcc${unit}-Clink-arg=-Wl,--no-insert-timestamp${unit}-Clink-arg=-static-libgcc"
	;;
esac
SOURCE_DATE_EPOCH=0 CARGO_ENCODED_RUSTFLAGS="$flags" cargo build --release --locked --target "$target" --target-dir "$build/target"

name=git-bolt-$target${program#git-bolt}
mkdir "$build/dist"
cp "$build/target/$target/release/$program" "$build/dist/$name"
cd "$build/dist"
case "$target" in
*-linux-gnu)
	headers=$(readelf -l "$name")
	case "$headers" in *INTERP*) stop "$name loads something at run time" ;; esac
	"./$name" --version
	;;
*-windows-gnu)
	loads=$(x86_64-w64-mingw32-objdump -p "$name" | sed -n 's/^[[:space:]]*DLL Name:[[:space:]]*//p')
	other=$(echo "$loads" | grep -iEv '^(kernel32|ntdll|msvcrt|ucrtbase|bcrypt|bcryptprimitives|advapi32|userenv|ws2_32|dbghelp|api-ms-win-.*)\.dll$' || :)
	[ -n "$loads" ] && [ -z "$other" ] || stop "$name loads something that does not come with Windows: $other"
	;;
*) "./$name" --version ;;
esac
{ sha256sum "$name" 2>/dev/null || shasum -a 256 "$name"; } > "$name.sha256"
python3 "$build/source/tools/blake3_ref.py" "$name" > "$name.b3"
mkdir -p "$root/dist"
cp "$name" "$name.sha256" "$name.b3" "$root/dist/"
cat "$name.sha256" "$name.b3"
