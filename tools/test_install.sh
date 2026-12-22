#!/bin/sh
# Offline tests for install.sh and tools/stamp_install.py. POSIX sh.
# Usage: sh tools/test_install.sh [path of an install.sh to test]
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
src=${1:-$root/install.sh}
stamp=$root/tools/stamp_install.py
PY=$(command -v python3) CAT=$(command -v cat) SH=$(command -v sh)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fix=$T/fix alt=$T/alt stubs=$T/stubs farm=$T/farm log=$T/curl.log err=$T/err
home=$T/home dest=$T/home/.local/bin/git-bolt good=$T/install.sh
tag=v9.9.9+b3-$(printf %052d 0)
prefix=https://github.com/servil-software-factory/git-bolt/releases/download/$tag
a64=$(printf %064d 0 | tr 0 a)
names="TAG SHA256_X86_64_LINUX B3_X86_64_LINUX SHA256_AARCH64_LINUX B3_AARCH64_LINUX SHA256_AARCH64_DARWIN B3_AARCH64_DARWIN"

fail() {
	echo "FAIL: $*" >&2
	[ ! -s "$err" ] || "$CAT" "$err" >&2
	exit 1
}

# stub NAME BODY: put a shell script with this body first on the test PATH.
stub() {
	printf '#!%s\n%s\n' "$SH" "$2" >"$stubs/$1"
	chmod +x "$stubs/$1"
}

# fresh: default platform, an OLD sentinel at the destination, all stubs, and the tool farm.
fresh() {
	os=Linux cpu=x86_64 rosetta=0 serve=$fix path_tail= run_home=$home
	rm -rf "$home" "$stubs" "$farm"
	mkdir -p "$home/.local/bin" "$stubs" "$farm"
	echo OLD >"$dest"
	for tool in mktemp mkdir chmod mv rm sha256sum shasum; do
		real=$(command -v "$tool") && ln -s "$real" "$farm/$tool"
	done
	stub uname 'case $1 in -s) echo "$UNAME_S" ;; -m) echo "$UNAME_M" ;; esac'
	stub sysctl 'echo "$ROSETTA"'
	stub b3sum "exec '$PY' -c 'import sys; sys.path.insert(0, sys.argv[1]); import blake3_ref
print(blake3_ref.hash(sys.stdin.buffer.read()).hex() + \"  -\")' '$root/tools'"
	stub curl "echo \"\$*\" >>'$log'
while [ \$# -gt 1 ]; do [ \"\$1\" = -o ] && out=\$2; shift; done
case \$1 in '$prefix'/*) exec '$CAT' \"\$SERVE/\${1##*/}\" >\"\$out\" ;; esac
exit 22"
}

# run [SCRIPT [ARG...]]: run the script (from stdin when SCRIPT is absent) and set rc.
run() {
	: >"$log"
	rc=0
	HOME=$run_home PATH=$stubs:$farm$path_tail UNAME_S=$os UNAME_M=$cpu ROSETTA=$rosetta SERVE=$serve \
		"$SH" "$@" 2>"$err" || rc=$?
}

ok() { [ "$rc" -eq 0 ] || fail "$1: exit status $rc"; }

# stopped NAME: exit status 1, the sentinel is unchanged, the work directory is removed.
stopped() {
	[ "$rc" -eq 1 ] || fail "$1: exit status $rc, expected 1"
	[ "$("$CAT" "$dest")" = OLD ] || fail "$1: the destination changed"
	[ "$(ls -A "$home/.local/bin")" = git-bolt ] || fail "$1: a work directory remains"
}

nolog() { [ ! -s "$log" ] || fail "$1: curl ran"; }

# edit NAME VALUE: print the sed expression that sets one stamped value.
edit() { printf "s/^%s=.*/%s='%s'/" "$1" "$1" "$2"; }

# bad NAME MESSAGE SED_EXPRESSION [SETUP]: the stamped script with one edit, or one changed stub,
# must stop with this message.
bad() {
	fresh
	sed "$3" "$good" >"$T/edit.sh"
	eval "${4:-:}"
	run "$T/edit.sh"
	stopped "$1"
	grep -q "$2" "$err" || fail "$1: message"
}

# nostamp NAME MESSAGE TAG SOURCE DIR: the stamp tool must exit 1 with this message and leave
# the output file absent.
nostamp() {
	rc=0
	"$PY" "$stamp" "$3" "$4" "$T/out.sh" "$5" 2>"$err" || rc=$?
	[ "$rc" -eq 1 ] && [ ! -e "$T/out.sh" ] || fail "stamp tool, $1: exit status $rc"
	grep -q "$2" "$err" || fail "stamp tool, $1: message"
}

# sidecars NAME: copy the fixtures to $T/NAME, so that a case can change one sidecar.
sidecars() {
	cp -R "$fix" "$T/$1"
	darwin=$T/$1/git-bolt-aarch64-apple-darwin
}

# Fixtures: three binaries with different bytes in $fix, three that fail to run in $alt, and sidecars.
fresh
if command -v sha256sum >/dev/null 2>&1; then sha256_tool=sha256sum; else sha256_tool='shasum -a 256'; fi
for dir in "$fix" "$alt"; do
	mkdir "$dir"
	for target in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu aarch64-apple-darwin; do
		file=$dir/git-bolt-$target
		printf '#!%s\n# %s\n[ %s = fix ]\n' "$SH" "$target" "${dir##*/}" >"$file"
		digest=$($sha256_tool <"$file")
		printf '%s  %s\n' "${digest%% *}" "git-bolt-$target" >"$file.sha256"
		digest=$("$stubs/b3sum" <"$file")
		printf '%s  %s\n' "${digest%% *}" "git-bolt-$target" >"$file.b3"
	done
done

# 1. Static checks on the source script.
"$SH" -n "$src" || fail "sh -n"
[ "$(($(wc -l <"$src")))" -le 200 ] || fail "install.sh has more than 200 lines"
if grep -v '^[[:space:]]*#' "$src" | grep -q latest; then fail "the word latest is on a code line"; fi
for name in $names; do
	[ "$(grep -c "^$name=" "$src")" -eq 1 ] && grep -q "^$name=''\$" "$src" || fail "placeholder line $name"
done

# 2. The unstamped script stops before any download.
fresh
run "$src"
stopped unstamped && nolog unstamped
grep -q 'source copy' "$err" && grep -q 'cargo install git-bolt --locked' "$err" || fail "unstamped: message"

# 3. The stamp tool changes exactly the seven placeholder lines.
"$PY" "$stamp" "$tag" "$src" "$good" "$fix" || fail "stamp tool"
"$PY" "$stamp" "$tag" "$src" "$T/alt.sh" "$alt" || fail "stamp tool"
[ "$(diff "$src" "$good" | grep -c '^[<>]')" -eq 14 ] || fail "stamp tool: expected 7 changed lines"
"$SH" -n "$good" || fail "sh -n on the stamped script"

# 4. The stamp tool stops on a bad sidecar, a bad source and a bad tag.
sidecars upper
sed 's/[a-f]/A/' "$fix/git-bolt-aarch64-apple-darwin.b3" >"$darwin.b3"
nostamp "uppercase sidecar" 'expected .<64 hex>' "$tag" "$src" "$T/upper"
sidecars two
echo >>"$darwin.sha256"
nostamp "sidecar with two lines" 'expected .<64 hex>' "$tag" "$src" "$T/two"
sidecars other
cp "$fix/git-bolt-x86_64-unknown-linux-gnu.sha256" "$darwin.sha256"
nostamp "sidecar of another target" 'expected .<64 hex>' "$tag" "$src" "$T/other"
grep -v '^TAG=' "$src" >"$T/short.sh"
nostamp "absent placeholder" 'found 0' "$tag" "$T/short.sh" "$fix"
{ "$CAT" "$src" && echo "TAG=''"; } >"$T/twice.sh"
nostamp "placeholder line twice" 'found 2' "$tag" "$T/twice.sh" "$fix"
{ "$CAT" "$src" && echo "# TAG='$tag'"; } >"$T/proof.sh"
nostamp "stamped text in the source" 'differs from the source' "$tag" "$T/proof.sh" "$fix"
nostamp "tag v1" 'not the tag of a release' v1 "$src" "$fix"
nostamp "tag with a quote" 'not the tag of a release' "v1.2.3'; echo x; '" "$src" "$fix"

# 5 and 19. Install on each platform: direct, with the bin directory absent, and piped.
for platform in "Linux x86_64 x86_64-unknown-linux-gnu" "Linux aarch64 aarch64-unknown-linux-gnu" \
	"Darwin arm64 aarch64-apple-darwin"; do
	fresh
	set -- $platform
	os=$1 cpu=$2
	case $os$cpu in
	Linuxx86_64) run "$good" ;;
	Linuxaarch64) rm -rf "$home/.local" && path_tail=:$home/.local/bin && run "$good" ;;
	*) run <"$good" ;;
	esac
	ok "install $3"
	cmp -s "$dest" "$fix/git-bolt-$3" || fail "install $3: destination bytes"
	[ "$(ls -A "$home/.local/bin")" = git-bolt ] || fail "install $3: a work directory remains"
	case $("$CAT" "$log") in
	"--proto =https --tlsv1.2 --max-time 600 -fsSL -o $home/.local/bin/.git-bolt."??????"/git-bolt $prefix/git-bolt-$3") ;;
	*) fail "install $3: curl log: $("$CAT" "$log")" ;;
	esac
	# The PATH note shows only when the destination directory is absent from PATH.
	if grep -q 'first on PATH' "$err"; then note=yes; else note=no; fi
	[ "$note" = "$([ -n "$path_tail" ] && echo no || echo yes)" ] || fail "install $3: PATH note"
done

# 6. An x86_64 shell under Rosetta gets the Darwin asset.
fresh
os=Darwin cpu=x86_64 rosetta=1
run "$good"
ok rosetta
cmp -s "$dest" "$fix/git-bolt-aarch64-apple-darwin" || fail "rosetta: destination bytes"

# 7. An unsupported platform stops before any download.
for platform in "Linux riscv64" "Darwin x86_64"; do
	fresh
	os=${platform% *} cpu=${platform#* }
	run "$good"
	stopped "$platform"
	nolog "$platform"
	grep -q "unsupported platform: $platform.*cargo install git-bolt --locked" "$err" || fail "$platform: message"
done

# 8 to 11, 15, 21. A digest mismatch, a failed hash tool and a wrong tag stop the install.
bad "SHA-256 value" 'SHA-256 mismatch' "$(edit SHA256_X86_64_LINUX "$a64")"
bad "served bytes" 'SHA-256 mismatch' '' 'serve=$alt'
bad "BLAKE3 value" 'BLAKE3 mismatch' "$(edit B3_X86_64_LINUX "$a64")"
bad "b3sum exit 1" 'b3sum failed' '' 'stub b3sum "exit 1"'
bad "wrong tag" 'download failed' "$(edit TAG v9.9.8)"
[ -s "$log" ] || fail "wrong tag: curl did not run"
bad "SHA-256 tool exit 1" 'sha.* failed' '' 'for tool in sha256sum shasum; do stub $tool "\"$farm/$tool\" \"\$@\"; exit 1"; done'
bad "SHA-256 tool prints zero bytes" 'SHA-256 mismatch' '' 'for tool in sha256sum shasum; do stub $tool :; done'

# 20. A stamped digest with a length other than 64 stops the script before the download.
bad "empty SHA-256" '64 characters' "$(edit SHA256_X86_64_LINUX '')" && nolog "empty SHA-256"
bad "short SHA-256" '64 characters' "$(edit SHA256_X86_64_LINUX "${a64%a}")" && nolog "short SHA-256"
bad "empty BLAKE3" '64 characters' "$(edit B3_X86_64_LINUX '')" && nolog "empty BLAKE3"
bad "empty BLAKE3, b3sum absent" '64 characters' "$(edit B3_X86_64_LINUX '')" 'rm "$stubs/b3sum"' && nolog "empty BLAKE3, b3sum absent"

# 12. With b3sum absent the install continues after the SHA-256 match and prints a note.
fresh
rm "$stubs/b3sum"
run "$good"
ok "b3sum absent"
grep -q 'b3sum is absent' "$err" || fail "b3sum absent: note"

# 13. An absent required tool stops the script.
bad "curl absent" 'need curl' '' 'rm "$stubs/curl"'
bad "SHA-256 tools absent" 'need sha256sum or shasum' '' 'rm -f "$farm/sha256sum" "$farm/shasum"' && nolog "SHA-256 tools absent"

# 14. shasum serves when sha256sum is absent.
if command -v shasum >/dev/null 2>&1; then
	fresh
	rm -f "$farm/sha256sum"
	run "$good"
	ok "shasum only"
fi

# 16. A script cut after any line installs zero files and starts zero downloads.
fresh
rm -rf "$home/.local"
n=1
lines=$(($(wc -l <"$good")))
while [ "$n" -lt "$lines" ]; do
	head -n "$n" "$good" | run
	[ ! -e "$home/.local" ] && [ ! -s "$log" ] || fail "script cut after line $n"
	n=$((n + 1))
done

# 17. An argument stops the script before any download.
fresh
run "$good" --help
stopped argument && nolog argument

# 18. A binary that fails --version stays out of the destination.
fresh
serve=$alt
run "$T/alt.sh"
stopped "binary fails --version"
grep -q 'failed to run.*cargo install git-bolt --locked' "$err" || fail "binary fails --version: message"

# 22. A signal during the download removes the work directory and keeps the destination.
fresh
stub curl 'kill -TERM $PPID'
run "$good"
stopped signal

# 23. A directory at the destination stops the script before any download.
fresh
rm "$dest" && mkdir "$dest"
run "$good"
[ "$rc" -eq 1 ] && grep -q 'is a directory' "$err" || fail "directory at the destination"
nolog "directory at the destination"
[ -z "$(ls -A "$dest")" ] || fail "directory at the destination: a file is in it"

# 24. A HOME that is empty, relative or starts with a hyphen stops the script before any download.
for value in "" relative -x; do
	fresh
	run_home=$value
	run "$good"
	stopped "HOME '$value'" && nolog "HOME '$value'"
	grep -q 'HOME must be an absolute path' "$err" || fail "HOME '$value': message"
done

echo "test_install: 24 cases passed"
