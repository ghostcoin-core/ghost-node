#!/usr/bin/env bash
# Run on the protected runner after both the offline check and online signing.
# Upload a draft. Compare every asset with the local inputs before publication,
# then require the same immutable release, tag, asset IDs and signed provenance.
set -euo pipefail
export LC_ALL=C
refuse() { echo "release: $*" >&2; exit 1; }
[[ $GH_REPO = "$GITHUB_REPOSITORY" ]] || refuse "unexpected destination"
repo="repos/$GITHUB_REPOSITORY"
title="Ghost node $TAG"
notes="Ghost node built from $SHA. Verify install.sh with its offline .root.sig and online .sig before running it. Windows node installation remains disabled."
files=(ghost-node-{linux,darwin}-{amd64,arm64}.tar.gz
       ghost-setup-windows-{amd64,arm64}.exe
       ghost-verify-{linux,darwin}-{amd64,arm64}
       install.sh install.ps1 install.cmd)
names=("${files[@]}" "${files[@]/%/.sig}" install.sh.root.sig SHA256SUMS)
shopt -s dotglob nullglob
actual=(dist/*)
[[ -d dist && ! -L dist && ${#actual[@]} = "${#names[@]}" ]] || refuse "unexpected signed files"
for name in "${names[@]}"; do
  [[ -s dist/$name && -f dist/$name && ! -L dist/$name ]] || refuse "missing or invalid $name"
done
(cd dist && sha256sum "${files[@]}") | cmp -s - dist/SHA256SUMS || refuse "wrong checksums"
inventory=$(
  cd dist
  for name in "${names[@]}"; do
    sum=$(sha256sum "$name") || refuse "cannot hash $name"
    size=$(wc -c < "$name") || refuse "cannot measure $name"
    printf '%s\t%s\tsha256:%s\n' "$name" "$size" "${sum%% *}"
  done
)
expected=$(jq -n --arg rows "$inventory" '
  $rows | split("\n") | map(split("\t") | {name:.[0],size:(.[1]|tonumber),digest:.[2]}) | sort_by(.name)')
bash install/check-publication.sh
gh release create "$TAG" "${names[@]/#/dist/}" --draft --verify-tag --target "$SHA" \
  --title "$title" --notes "$notes"
id=$(gh release view "$TAG" --json databaseId --jq .databaseId)
[[ $id =~ ^[1-9][0-9]*$ ]] || refuse "missing draft identifier"
record="$repo/releases/$id"

# Require the complete set. A new file with an old name is not the same
# upload, even if the content happens to match. Compare IDs as well.
check() {
  local draft=$1
  gh api "$record" | jq -e --arg id "$id" --arg tag "$TAG" --arg title "$title" \
    --arg notes "$notes" --argjson draft "$draft" '
    (.id|tostring) == $id and .tag_name == $tag and .name == $title and
    .body == $notes and .prerelease == false and .draft == $draft and
    (if $draft then .published_at == null
     else .published_at != null and .immutable == true end)' >/dev/null || refuse "unexpected release record"
  gh api --paginate --slurp "$record/assets?per_page=100" |
    jq -ce --argjson expected "$expected" '
      if type == "array" and all(.[]; type == "array") then add | sort_by(.name)
      else error("missing asset inventory") end |
      if map({name,size,digest}) == $expected and
        all(.[]; .state == "uploaded" and (.id | type == "number" and . > 0 and floor == .)) and
        (map(.id) | unique | length) == length
      then map(.id) else error("release inventory differs from the signed assets") end'
}
uploads=$(check true)
# Review and order may have changed during the upload. Exclude only
# this checked, still-unpublished draft from the version history.
bash install/check-publication.sh "$id"
gh api -X PATCH "$record" -F draft=false -f make_latest=true --silent
published=$(check false)
[[ $published = "$uploads" ]] || refuse "changed asset identity"
latest=$(gh api "$repo/releases/latest" --jq .id)
[[ $latest = "$id" ]] || refuse "not the latest release"
commit=$(gh api "$repo/git/ref/tags/$TAG" --jq .object.sha)
[[ $commit = "$SHA" ]] || refuse "release tag changed"
# The signed release statement can lag publication. Never repeat the
# publication itself or accept an unverified statement.
for delay in 0 2 4 8 16 32; do
  sleep "$delay"
  if verified=$(gh release verify "$TAG" --format json); then
    # Compare the signed subjects, not just the provider's unsigned inventory.
    # The first subject is the lightweight tag. The others bind names to bytes.
    jq -e --argjson files "$expected" --arg repo "$GITHUB_REPOSITORY" --arg tag "$TAG" --arg sha "$SHA" '
      .verificationResult.statement |
      .predicateType == "https://in-toto.io/attestation/release/v0.2" and
      .predicate.tag == $tag and
      .subject[0] == {uri: ("pkg:github/" + $repo + "@" + $tag), digest:{sha1:$sha}} and
      (.subject[1:] | sort_by(.name)) ==
        ($files | map({name,digest:{sha256:(.digest | ltrimstr("sha256:"))}}))'         <<< "$verified" >/dev/null || refuse "signed release subjects differ from the approved files"
    echo "Verified immutable release $id and all ${#names[@]} approved assets."
    exit 0
  fi
done
refuse "no verified release attestation"
