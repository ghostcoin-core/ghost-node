#!/usr/bin/env bash
# Native release builds for macOS and the unpublished Windows test archives.
# Linux uses linux-release.sh instead.
set -euo pipefail
umask 077
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOFLAGS='' GOCACHEPROG=''
cd "$(dirname "$0")/.."
bash build/release-go.sh check
case "$(go env GOOS)" in
darwin) exe=geth; suffix='' ;;
windows) exe=geth.exe; suffix=.exe ;;
*) echo "expected a macOS or Windows build host" >&2; exit 1 ;;
esac
test "$(go env GOOS)/$(go env GOARCH)" = "$(go env GOHOSTOS)/$(go env GOHOSTARCH)"

temp="$(mktemp -d)"
trap 'rm -rf -- "$temp"' EXIT
cache="$(cd "$temp" && pwd -P)"
if command -v cygpath >/dev/null 2>&1; then
	cache="$(cygpath -m "$cache")"
fi
mkdir "$temp/bin"
export GOCACHE="$cache/build" GOMODCACHE="$cache/modules" CARGO_HOME="$cache/cargo"
# Go trims individual package paths. An assembly include can also refer to
# a sibling directory in the module cache. Keep the standard rewrites and
# remove that cache prefix from source filenames during assembly.
CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o "$temp/bin/ghost-asmtrim$suffix" ./build/asmtrim
export PATH="$temp/bin:$PATH"
# Only the final build should use -trimpath. The driver needs its Go root.
GOFLAGS='-modcacherw -toolexec=ghost-asmtrim' go run build/ci.go install ./cmd/geth
bash build/release-go.sh check "build/bin/$exe"

# Never package a dependency path from this temporary build.
if LC_ALL=C grep -aFiq -- "$GOMODCACHE" "build/bin/$exe"; then
	echo "temporary module path in $exe" >&2
	exit 1
else
	test "$?" = 1
fi
