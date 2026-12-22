#!/usr/bin/env bash
# Use the toolchain directive, not the minimum language version. Resolve it
# before setup-go, and check the installed tool and every indicated file.
set -euo pipefail
export GOTOOLCHAIN=local
root="$(cd "$(dirname "$0")/.." && pwd)"
want="$(awk '$1 == "toolchain" {sub(/\r$/, ""); print $2}' "$root/go.mod")"
[[ $want =~ ^go[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
	echo "expected one exact release toolchain in go.mod" >&2
	exit 1
}
if [[ $# == 1 && $1 == version ]]; then
	echo "version=${want#go}"
	exit 0
fi
if [[ ${1:-} != check ]]; then
	echo "usage: build/release-go.sh version | check [binary ...]" >&2
	exit 2
fi
shift
actual="$(go env GOVERSION)"
[[ $actual == "$want" ]] || { echo "expected $want, found $actual" >&2; exit 1; }
for binary in "$@"; do
	# go version reads the metadata without executing the target binary.
	info="$(go version -m "$binary")" || { echo "expected $want in $binary" >&2; exit 1; }
	line=${info%%$'\n'*}
	[[ ${line%$'\r'} == *": $want" ]] || { echo "expected $want in $binary" >&2; exit 1; }
done
