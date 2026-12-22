#!/usr/bin/env bash
# Build a committed Linux release with the same compiler, C library, linker,
# Go and Rust on every host. "check" runs the full build gate in that image.
# No signing credentials, checkout configuration or host caches are mounted.
set -euo pipefail
umask 077
case "${1:-node}" in
node|check) mode=${1:-node} ;;
*) echo "usage: build/linux-release.sh [node|check]" >&2; exit 2 ;;
esac
[[ $# -le 1 && $(uname -s) == Linux ]]
case "$(uname -m)" in
x86_64) arch=amd64 ;;
aarch64) arch=arm64 ;;
*) echo "expected a native Linux amd64 or arm64 host" >&2; exit 1 ;;
esac

root=$(git rev-parse --show-toplevel)
cd "$root"
revision=$(git rev-parse --verify 'HEAD^{commit}')
[[ $revision =~ ^[a-f0-9]{40}$ ]]
git diff --quiet HEAD -- || { echo "commit tracked changes before rebuilding" >&2; exit 1; }
work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work"/{src,home,tmp}
src="$work/src"
# Fetch just the selected commit into a new repository. Even a linked
# worktree or a shallow CI checkout must supply its own revision and date.
git -C "$src" init -q --template=
git -C "$src" fetch --quiet --no-tags --depth=1 --no-recurse-submodules "$root" "$revision"
git -C "$src" checkout --quiet --detach "$revision"
test "$(git -C "$src" rev-parse HEAD)" = "$revision"

# Send only the two pinned image references and copy instructions to the
# builder. Address its output by ID, never by a mutable local name.
docker build --network=none --iidfile "$work/image" - < "$src/build/linux-release.dockerfile"
image=$(cat "$work/image")
[[ $image =~ ^sha256:[a-f0-9]{64}$ ]]
run=(docker run --rm -i --pull=never --read-only --user "$(id -u):$(id -g)"
	--cap-drop=ALL --security-opt=no-new-privileges
	--mount "type=bind,src=$work,dst=/work" --workdir /work/src
	-e HOME=/work/home -e TMPDIR=/work/tmp -e TZ=UTC
	-e CARGO_HOME=/work/cargo -e GOPATH=/work/go -e GOFLAGS=-modcacherw
	-e GOMAXPROCS=4 -e CARGO_BUILD_JOBS=4)

# Only dependency retrieval uses the network. Do not accept changes to
# tracked inputs, including either set of dependency checksums.
"${run[@]}" "$image" bash -euo pipefail -s -- "$arch" <<'FETCH'
	test "$(go env GOOS)/$(go env GOARCH)" = "linux/$1"
	test "$(go env GOVERSION)" = "$(awk '/^toolchain / {print $2}' go.mod)"
	test "$(rustc --version | cut -d' ' -f2)" = "$(awk -F'"' '/^channel = / {print $2}' rust-toolchain.toml)"
	go version
	rustc --version
	gcc --version
	go mod download
	go mod verify
	cargo fetch --locked --manifest-path ghostverifier/Cargo.toml
	git diff --exit-code HEAD --
	test -z "$(git ls-files --others)"
FETCH
"${run[@]}" --network=none -e GOPROXY=off -e CARGO_NET_OFFLINE=true \
	"$image" bash -euo pipefail -s -- "$revision" "$mode" "$arch" <<'BUILD'
	test "$(git rev-parse HEAD)" = "$1"
	if [ "$2" = check ]; then
		bash build/ci-gate.sh build
	else
		go run build/ci.go install ./cmd/geth
	fi
	file build/bin/geth | grep "statically linked"
	build/bin/geth version > /work/version
	grep -Fx "Git Commit: $1" /work/version
	stamp=$(git show -s --format=%ct HEAD)
	day=$(date -u -d "@$stamp" +%Y%m%d)
	grep -Fx "Git Commit Date: $day" /work/version
	grep -Fx "Architecture: $3" /work/version
	grep -Fx "Operating System: linux" /work/version
	git diff --exit-code HEAD --
BUILD

test "$(git rev-parse HEAD)" = "$revision"
git diff --quiet HEAD --
[[ -f $src/build/bin/geth && ! -L $src/build/bin/geth ]]
[[ ! -L build/bin && ! -L build/bin/geth ]]
mkdir -p build/bin
install -T -m 755 "$src/build/bin/geth" build/bin/geth
cmp "$src/build/bin/geth" build/bin/geth
sha256sum build/bin/geth
