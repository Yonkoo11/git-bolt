#!/bin/sh
# Install the git-bolt release binary for this platform at $HOME/.local/bin/git-bolt.
# Usage: curl --proto '=https' --tlsv1.2 -fsSL \
#   https://github.com/servil-software-factory/git-bolt/releases/download/<tag>/install.sh | sh
# The release workflow (tools/stamp_install.py) writes the release tag and the digests of the
# three binaries into the seven lines below. The copy in the source tree has empty values.
# POSIX sh.
TAG=''
SHA256_X86_64_LINUX=''
B3_X86_64_LINUX=''
SHA256_AARCH64_LINUX=''
B3_AARCH64_LINUX=''
SHA256_AARCH64_DARWIN=''
B3_AARCH64_DARWIN=''

set -eu
REPO=https://github.com/servil-software-factory/git-bolt

say() {
	printf '%s\n' "git-bolt: $*" >&2
}

die() {
	say "$*"
	exit 1
}

need() {
	command -v "$1" >/dev/null 2>&1 || die "need $1 on PATH"
}

main() {
	[ $# -eq 0 ] || die "install.sh takes zero arguments"
	[ -n "$TAG" ] || die "this is the source copy of install.sh. Get the script from $REPO/releases or run: cargo install git-bolt --locked"
	for tool in uname curl mktemp mkdir chmod mv rm; do
		need "$tool"
	done

	os=$(uname -s)
	cpu=$(uname -m)
	# An x86_64 shell under Rosetta runs on Apple Silicon.
	if [ "$os $cpu" = "Darwin x86_64" ] && command -v sysctl >/dev/null 2>&1 &&
		[ "$(sysctl -n sysctl.proc_translated 2>/dev/null)" = 1 ]; then
		cpu=arm64
	fi
	case "$os $cpu" in
	"Linux x86_64")
		asset=git-bolt-x86_64-unknown-linux-gnu
		sha256=$SHA256_X86_64_LINUX b3=$B3_X86_64_LINUX
		;;
	"Linux aarch64" | "Linux arm64")
		asset=git-bolt-aarch64-unknown-linux-gnu
		sha256=$SHA256_AARCH64_LINUX b3=$B3_AARCH64_LINUX
		;;
	"Darwin arm64" | "Darwin aarch64")
		asset=git-bolt-aarch64-apple-darwin
		sha256=$SHA256_AARCH64_DARWIN b3=$B3_AARCH64_DARWIN
		;;
	*) die "unsupported platform: $os $cpu. Run: cargo install git-bolt --locked" ;;
	esac
	[ ${#sha256} -eq 64 ] && [ ${#b3} -eq 64 ] || die "the digests in this script must have 64 characters each"
	if command -v sha256sum >/dev/null 2>&1; then
		sha256_tool=sha256sum
	elif command -v shasum >/dev/null 2>&1; then
		sha256_tool='shasum -a 256'
	else
		die "need sha256sum or shasum on PATH"
	fi

	case "${HOME:-}" in /*) ;; *) die "HOME must be an absolute path" ;; esac
	dir=$HOME/.local/bin
	mkdir -p "$dir"
	[ ! -d "$dir/git-bolt" ] || die "$dir/git-bolt is a directory"
	# The work directory is in the destination directory, so the last mv is one rename.
	tmp=$(mktemp -d "$dir/.git-bolt.XXXXXX")
	trap 'rm -rf "$tmp"' EXIT
	# A signal becomes an exit, so that each shell runs the EXIT trap.
	trap 'exit 1' INT TERM HUP
	url=$REPO/releases/download/$TAG/$asset
	curl --proto '=https' --tlsv1.2 --max-time 600 -fsSL -o "$tmp/git-bolt" "$url" || die "download failed: $url"

	out=$($sha256_tool <"$tmp/git-bolt") || die "$sha256_tool failed"
	[ "${out%% *}" = "$sha256" ] || die "SHA-256 mismatch for $asset"
	if command -v b3sum >/dev/null 2>&1; then
		out=$(b3sum <"$tmp/git-bolt") || die "b3sum failed"
		[ "${out%% *}" = "$b3" ] || die "BLAKE3 mismatch for $asset"
	else
		say "b3sum is absent from PATH. The SHA-256 digest matched. Install b3sum to add the BLAKE3 check."
	fi

	chmod 755 "$tmp/git-bolt"
	# stdin is /dev/null because a piped script is on stdin.
	"$tmp/git-bolt" --version </dev/null >/dev/null || die "the downloaded binary failed to run. Run: cargo install git-bolt --locked"
	mv -f "$tmp/git-bolt" "$dir/git-bolt"

	say "installed $TAG at $dir/git-bolt"
	[ "$(command -v git-bolt || :)" = "$dir/git-bolt" ] ||
		say "put $dir first on PATH, so that Git finds this git-bolt"
	say 'next: `git bolt enable`, or `git bolt fetch` in place of `git fetch` if Git is older than 2.54'
}

main "$@"
