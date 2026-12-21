#!/usr/bin/env bash
# Check the offline approval before allowing the online signing step.
# Run from the reviewed source tree with an untrusted candidate directory.
set -euo pipefail
export LC_ALL=C
dist=$1
file="$dist/install.sh"
# The second argument is built from the protected source, outside dist.
checker=${2:?missing reviewed candidate checker}
refuse() { echo "update approval: $*" >&2; exit 1; }
# Reject any extra entry, including dotfiles, directories, pre-existing
# signing outputs and links. The detached approval was added by the job.
[[ -d "$dist" && ! -L "$dist" ]] || refuse "invalid candidate directory"
expected=(install.sh install.sh.root.sig install.ps1 install.cmd
          ghost-setup-windows-{amd64,arm64}.exe
          ghost-verify-{linux,darwin}-{amd64,arm64}
          ghost-node-{linux,darwin}-{amd64,arm64}.tar.gz)
shopt -s dotglob nullglob
actual=("$dist"/*)
(( ${#actual[@]} == ${#expected[@]} )) || refuse "unexpected candidate entries"
for asset in "${expected[@]}"; do
  [[ -f "$dist/$asset" && ! -L "$dist/$asset" && -s "$dist/$asset" ]] || refuse "missing or invalid $asset"
done
for input in "$file" "$file.root.sig"; do
  [[ -f "$input" && ! -L "$input" && $(wc -c <"$input") -le 1048576 ]] || refuse "bad approval input"
done
"$checker" "$file" || refuse "offline authorization failed"
[[ "$SHA" =~ ^[a-f0-9]{40}$ && "$(sed -n 's/^release_commit=//p' "$file")" == "$SHA" ]] ||
  refuse "wrong source commit"
part='(0|[1-9][0-9]{0,2})'
[[ "$TAG" =~ ^v$part\.$part\.$part$ ]] || refuse "invalid release tag"
build=$(( BASH_REMATCH[1] * 1000000 + BASH_REMATCH[2] * 1000 + BASH_REMATCH[3] ))
[[ "$build" -gt 0 && "$(sed -n 's/^release_build=//p' "$file")" == "$build" ]] || refuse "wrong build"
for ext in ps1 cmd; do
  sum=$(sha256sum "$dist/install.$ext" | cut -d' ' -f1)
  [[ "$(sed -n "s/^windows_$ext=//p" "$file")" == "$sum" ]] || refuse "unapproved install.$ext"
done
for arch in amd64 arm64; do
  exe="ghost-setup-windows-$arch.exe"
  sum=$(sha256sum "$dist/$exe" | cut -d' ' -f1)
  [[ "$(sed -n "s/^windows_setup_$arch=//p" "$file")" == "$sum" ]] ||
    refuse "unapproved $exe"
  [[ "$(sed -n "s/^windows_archive_$arch=//p" "$file")" == DISABLED && ! -e "$dist/ghost-node-windows-$arch.tar.gz" ]] ||
    refuse "Windows nodes must stay unpublished"
done
for platform in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
  archive="ghost-node-$platform.tar.gz"
  for name in "ghost-verify-$platform" "$archive"; do
    label=$name
    if [[ $name != "$archive" ]]; then label=$platform; fi
    sum=$(sha256sum "$dist/$name" | cut -d' ' -f1)
    [[ $(awk -v label="$label" '$1 == label {print $2}' "$file") == "$sum" ]] ||
      refuse "unapproved $name"
  done
done
