#!/usr/bin/env bash
# Offline regression. Pass a local checkout or bare repository containing
# the pinned commit. All mutations, including the linked checkout, are local
# to a disposable copy. Cross-built executables are never started.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
helper="$here/dashboard.sh"
pin="$("$helper" pin)"
repo="${1:-${GHOST_DASH_REPO:-dashboard-src}}"
[[ -d $repo ]] || { echo "pass a local dashboard repository" >&2; exit 1; }
repo="$(cd "$repo" && pwd -P)"
export GIT_ALLOW_PROTOCOL=file GOPROXY=off GOWORK=off GOFLAGS='' CGO_ENABLED=0

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
src="$work/dashboard-src"
git init --quiet "$src"
git -C "$src" config core.autocrlf false
git -C "$src" fetch --quiet --depth 1 --no-tags "$repo" "$pin"
git -C "$src" checkout --quiet --detach FETCH_HEAD
os="$(go env GOOS)"
arch="$(go env GOARCH)"
exe=ghost-dash
if [[ $os == windows ]]; then exe=ghost-dash.exe; fi

reject() {
	local reason=$1
	shift
	if "$@" >"$work/failure.log" 2>&1 || ! grep -Fq "$reason" "$work/failure.log"; then
		echo "expected refusal: $reason" >&2
		cat "$work/failure.log" >&2
		exit 1
	fi
}

# Both an incorrect matrix label and overriding Go's target must fail
# before any build. Standalone cross-build verification still works.
other=amd64
if [[ $arch == amd64 ]]; then other=arm64; fi
"$helper" native "$os-$arch"
reject "requested $os-$other" "$helper" native "$os-$other"
reject "Go target $os-$other" env GOARCH="$other" "$helper" native "$os-$arch"
reject "Go target $os-$other" env GOARCH="$other" "$helper" native "$os-$other"

# Compare the original release command to the rebuild in a separate clone.
release() {
	(cd "$src" && GOCACHE="$1.cache" GOMODCACHE="$1.modules" go build -trimpath -ldflags=-buildid= -o "$1/" ./...)
}
release "$work/reference"
copy="$work/second checkout"
git clone --quiet --no-local --no-tags --no-checkout "$src" "$copy"
git -C "$copy" checkout --quiet --detach "$pin"
# The builder must leave inherited cache paths unused.
GOCACHE="$work/unused" GOMODCACHE="$work/unused-mod" "$helper" build "$copy" "$work/out" "$os" "$arch"
[[ ! -e $work/unused && ! -e $work/unused-mod ]]
bin="$work/out/$exe"
cmp "$work/reference/$exe" "$bin"
# A second clean checkout can contain CRLF in go:embed inputs. Both
# checkouts must yield the unconverted release bytes without edits.
converted="$work/converted"
git clone --quiet --no-local --no-tags --no-checkout "$src" "$converted"
git -C "$converted" config core.autocrlf true
git -C "$converted" checkout --quiet --detach "$pin"
if cmp -s "$src/web/index.html" "$converted/web/index.html"; then
	echo "expected a converted dashboard fixture" >&2
	exit 1
fi
cp "$converted/web/index.html" "$work/original.html"
"$helper" build "$converted" "$work/unconverted" "$os" "$arch"
cmp "$bin" "$work/unconverted/$exe"
cmp "$work/original.html" "$converted/web/index.html"

reject "incorrect build metadata" "$helper" verify "$bin" "$os" "$other"

# A different pin must reject both a clean source and a previously valid
# executable. An invalid pin must stop before any build or fetch.
mkdir -p "$work/node/build"
cp "$helper" "$here/release-go.sh" "$work/node/build/"
cp "$here/../go.mod" "$work/node/"
other_helper="$work/node/build/dashboard.sh"
other_pin="$work/node/build/dashboard-commit"
printf '%s\n' 0000000000000000000000000000000000000000 >"$other_pin"
reject "checkout does not match" "$other_helper" build "$copy" "$work/bad" "$os" "$arch"
reject "incorrect build metadata" "$other_helper" verify "$bin" "$os" "$arch"
printf '%s\n' "${pin:0:12}" >"$other_pin"
reject "full 40-character SHA" "$other_helper" pin

# A minimum Go version is not a release pin. Require one exact compiler
# patch level and verify the metadata of every packaged executable.
selector="$work/node/build/release-go.sh"
"$selector" check "$bin"
test "$("$selector" version)" = "version=$(go env GOVERSION | sed 's/^go//')"
printf 'module local.invalid/fixture\ngo 1.20\ntoolchain go1.21.1\n' >"$work/node/go.mod"
test "$("$selector" version)" = version=1.21.1
reject 'expected go1.21.1, found' "$selector" check
printf 'toolchain go1.21.2\n' >>"$work/node/go.mod"
reject "one exact release toolchain" "$selector" version
printf 'go 1.21.1\n' >"$work/node/go.mod"
reject "one exact release toolchain" "$selector" version
printf 'toolchain go1.21\n' >"$work/node/go.mod"
reject "one exact release toolchain" "$selector" version
printf 'ordinary file\n' >"$work/plain"
reject "expected $(go env GOVERSION)" "$here/release-go.sh" check "$work/plain"

git -C "$src" worktree add --quiet --detach "$work/linked" "$pin"
reject "standalone dashboard checkout" "$helper" build "$work/linked" "$work/bad" "$os" "$arch"
printf 'ignored.go\n' >>"$copy/.git/info/exclude"
touch "$copy/ignored.go"
reject "not clean" "$helper" build "$copy" "$work/bad" "$os" "$arch"
printf '\n' >>"$src/go.mod"
reject "not clean" "$helper" build "$src" "$work/bad" "$os" "$arch"
release "$work/modified"
reject "incorrect build metadata" "$helper" verify "$work/modified/$exe" "$os" "$arch"
echo "dashboard pin, clean checkout, release bytes and build metadata verified ($os/$arch)"
