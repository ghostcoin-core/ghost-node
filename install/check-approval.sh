#!/usr/bin/env bash
# Check the offline approval before allowing the online signing step.
# Run from the reviewed source tree with an untrusted candidate directory.
set -euo pipefail
export LC_ALL=C
dist=$1
file="$dist/install.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
refuse() { echo "update approval: $*" >&2; exit 1; }
root=$(sed -n 's/^update_root=//p' install/install.sh)
[[ "$root" =~ ^MCowBQYDK2VwAyEA[A-Za-z0-9+/]{43}=$ ]] ||
  refuse "provision the independent public key in the reviewed installer first"
printf '%s' "$root" | base64 --decode >"$tmp/root.der"
openssl pkey -pubin -inform DER -in "$tmp/root.der" -out "$tmp/root.pub"
openssl pkey -pubin -in install/release-key.pub -outform DER -out "$tmp/release.der"
if cmp -s "$tmp/root.der" "$tmp/release.der"; then refuse "approval and release keys must differ"; fi
[[ $(wc -c <"$file.root.sig") -eq 64 ]] || refuse "the approval must be 64 bytes"
openssl pkeyutl -verify -pubin -inkey "$tmp/root.pub" -rawin -in "$file" -sigfile "$file.root.sig" ||
  refuse "the offline signature does not match these installer bytes"
[[ "$(sed -n 's/^update_root=//p' "$file")" = "$root" ]] || refuse "authority changed"
sed -n '/^-----BEGIN PUBLIC KEY-----$/,/^-----END PUBLIC KEY-----$/p' "$file" >"$tmp/online.pub"
cmp "$tmp/online.pub" install/release-key.pub || refuse "unapproved release key"
issued=$(sed -n 's/^update_issued=//p' "$file")
now=$(date -u +%s)
if [[ ! $issued =~ ^[1-9][0-9]{0,9}$ ]] || (( issued > now || now - issued >= 30*86400 )); then
  refuse "approval is expired or not yet valid"
fi
part='(0|[1-9][0-9]{0,2})'
[[ "$GITHUB_REF_NAME" =~ ^v$part\.$part\.$part$ ]] || refuse "invalid release tag"
build=$(( BASH_REMATCH[1] * 1000000 + BASH_REMATCH[2] * 1000 + BASH_REMATCH[3] ))
[[ "$build" -gt 0 && "$(sed -n 's/^release_build=//p' "$file")" == "$build" ]] || refuse "wrong build"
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
