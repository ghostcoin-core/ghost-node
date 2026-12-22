#!/usr/bin/env bash
# The release and the independent rebuilds use the same pinned source,
# output name and Go build settings. Never execute a target binary here.
set -euo pipefail

die() { echo "ghost-dash: $*" >&2; exit 1; }
usage() { die 'usage: dashboard.sh pin | native OS-ARCH | build SOURCE OUTDIR OS ARCH | verify BINARY OS ARCH'; }

here="$(cd "$(dirname "$0")" && pwd)"
pin="$(awk 'NR != 1 { exit 1 } { sub(/\r$/, ""); print }' "$here/dashboard-commit")" ||
	die "cannot read a single commit from build/dashboard-commit"
[[ $pin =~ ^[0-9a-f]{40}$ ]] || die "build/dashboard-commit must hold the full 40-character SHA of a ghost-node-dashboard commit"

check_source() {
	local status
	# A linked worktree has a .git file. Go can then stamp the enclosing
	# repository even when git rev-parse HEAD itself reports the right pin.
	[[ -d .git && ! -L .git && $(git rev-parse --git-dir) == .git &&
		$(git rev-parse --git-common-dir) == .git ]] || die "expected a standalone dashboard checkout"
	[[ $(git rev-parse --verify HEAD) == "$pin" ]] || die "checkout does not match build/dashboard-commit"
	status="$(git status --porcelain=v1 --untracked-files=all --ignored)"
	[[ -z $status ]] || die "dashboard checkout is not clean"
}

verify() {
	local file=$1
	[[ -f $file && ! -L $file && ${file##*/} == "$exe" ]] || die "expected a regular $exe file"
	"$here/release-go.sh" check "$file"
	# Require each field exactly once. Reading build info also works for
	# cross-compiled Windows and macOS executables.
	go version -m "$file" | awk -F '\t' -v pin="$pin" -v os="$os" -v arch="$arch" '
		BEGIN {
			want["vcs"] = "git"
			want["vcs.revision"] = pin
			want["vcs.modified"] = "false"
			want["CGO_ENABLED"] = "0"
			want["-trimpath"] = "true"
			want["GOOS"] = os
			want["GOARCH"] = arch
		}
		$2 == "path" {
			if (++paths != 1 || $3 != "github.com/ghostcoin-core/ghost-node-dashboard/cmd/ghost-dash") bad = 1
		}
		$2 == "build" {
			key = substr($3, 1, index($3, "=") - 1)
			if (key in want && (++seen[key] != 1 || $3 != key "=" want[key])) bad = 1
		}
		END {
			for (key in want) if (seen[key] != 1) bad = 1
			if (paths != 1 || bad) exit 1
		}
	' || die "missing or incorrect build metadata for $exe at $pin ($os/$arch)"
}

# Release jobs must be native. Check the requested label before the
# build, even if a configured Go target differs from the installed Go.
native() {
	local host target
	host="$(go env GOHOSTOS)-$(go env GOHOSTARCH)"
	target="$(go env GOOS)-$(go env GOARCH)"
	[[ $host == "$target" && $host == "$1" ]] || die "requested $1, host $host, Go target $target"
	case "$host" in
		linux-amd64) [[ $(uname -s)/$(uname -m) == Linux/x86_64 ]] || die "expected native Linux amd64" ;;
		linux-arm64) [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]] || die "expected native Linux arm64" ;;
		windows-amd64|windows-arm64|darwin-amd64|darwin-arm64) ;;
		*) die "unsupported native target $host" ;;
	esac
}

case ${1:-} in
	pin) [[ $# == 1 ]] || usage; echo "$pin"; exit 0 ;;
	native) [[ $# == 2 && -n $2 ]] || usage; native "$2"; exit 0 ;;
	build) [[ $# == 5 ]] || usage; os=$4; arch=$5 ;;
	verify) [[ $# == 4 ]] || usage; os=$3; arch=$4 ;;
	*) usage ;;
esac
case "$os/$arch" in
	linux/amd64|linux/arm64|darwin/amd64|darwin/arm64) exe=ghost-dash ;;
	windows/amd64|windows/arm64) exe=ghost-dash.exe ;;
	*) die "unsupported dashboard target $os/$arch" ;;
esac
if [[ $1 == verify ]]; then
	verify "$2"
	exit 0
fi

export GOTOOLCHAIN=local
"$here/release-go.sh" check

# The pinned dashboard uses only the standard library. Do not restore or
# consult any host cache, fetch dependencies or select another toolchain.
temp="$(mktemp -d)"
trap 'rm -rf -- "$temp"' EXIT
cache="$(cd "$temp" && pwd -P)"
canonical="$cache/source"
if command -v cygpath >/dev/null 2>&1; then
	cache="$(cygpath -m "$cache")"
fi
export GOCACHE="$cache/build" GOMODCACHE="$cache/modules" GOTOOLCHAIN=local
export GOENV=off GOPROXY=off GOWORK=off GOFLAGS='' GOCACHEPROG=''
mkdir -p "$3"
out="$(cd "$3" && pwd -P)"
[[ ! -e $out/$exe && ! -L $out/$exe ]] || die "output already exists"
input="$(cd "$2" && pwd -P)"
(cd "$input" && check_source)
# Git can report a clean checkout after converting the line endings in
# embedded web assets. Build a fresh, unconverted copy of the pinned tree.
mkdir "$canonical"
(
	cd "$canonical"
	export GIT_ALLOW_PROTOCOL=file
	git init --quiet --template=
	git config core.autocrlf false
	git config core.eol lf
	git fetch --quiet --depth=1 --no-tags --no-recurse-submodules "$input" "$pin"
	git checkout --quiet --detach "$pin"
	check_source
	# A Windows node may need cgo, but the dashboard never does.
	CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
		go build -buildvcs=true -trimpath -ldflags=-buildid= -o "$out/" ./...
	check_source
)
(cd "$input" && check_source)
verify "$out/$exe"
