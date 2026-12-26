#!/usr/bin/env bash
# Run on the independent protection app host, from a separately authenticated
# source checkout. The run ID is only a lookup key. Never execute a download.
set -euo pipefail
umask 077
export LC_ALL=C
: "${GH_TOKEN:?a short-lived protection app installation token is required}"
[[ $# == 3 && ( $1 == waiting || $1 =~ ^[1-9][0-9]*$ ) ]] || exit 1
GITHUB_RUN_ID=$1
rebuild=$2
signature=$3
GITHUB_REPOSITORY=ghostcoin-core/ghost-node
repo="repos/$GITHUB_REPOSITORY"
# shellcheck source=install/review-policy.sh
source install/review-policy.sh
[[ $review_app =~ ^[1-9][0-9]*$ ]] || { echo 'No independent app enrolled' >&2; exit 1; }
SHA=$(git rev-parse HEAD)
changes=$(git status --porcelain)
[[ -z $changes && -d $rebuild && -f $signature && ! -L $signature ]]
export SHA
if [[ $GITHUB_RUN_ID == waiting ]]; then
  # Poll only the approved revision. Never choose between competing requests.
  GITHUB_RUN_ID=$(gh api "$repo/actions/workflows/publish.yml/runs?branch=main&event=workflow_dispatch&status=waiting&head_sha=$SHA" |
    jq -er 'if .total_count==0 and .workflow_runs==[] then "idle"
            elif .total_count==1 and (.workflow_runs|length)==1 then .workflow_runs[0].id
            else error("ambiguous publication queue") end')
  if [[ $GITHUB_RUN_ID == idle ]]; then exit 0; fi
  [[ $GITHUB_RUN_ID =~ ^[1-9][0-9]*$ ]]
fi
request=$(gh api "$repo/actions/runs/$GITHUB_RUN_ID")
title=$(jq -er --arg sha "$SHA" --arg id "$GITHUB_RUN_ID" '
  select((.id|tostring)==$id and .repository.id==1423725445 and .head_repository.id==1423725445
    and .path==".github/workflows/publish.yml" and .event=="workflow_dispatch"
    and .run_attempt==1 and .head_branch=="main" and .head_sha==$sha and .status=="waiting")
  | .display_title' <<<"$request")
[[ $title =~ ^Publish\ (v[0-9]+\.[0-9]+\.[0-9]+)\ from\ ([1-9][0-9]*)\ artifact\ ([1-9][0-9]*)$ ]]
export TAG=${BASH_REMATCH[1]}
CANDIDATE=${BASH_REMATCH[2]}
ARTIFACT=${BASH_REMATCH[3]}
run=$(gh api "$repo/actions/runs/$CANDIDATE")
file=$(gh api "$repo/actions/artifacts/$ARTIFACT")
digest=$(jq -er --argjson run "$run" --arg sha "$SHA" --arg tag "$TAG" \
  --arg id "$CANDIDATE" --arg artifact "$ARTIFACT" '
  select(($run.id|tostring)==$id and $run.repository.id==1423725445 and
    $run.path==".github/workflows/release.yml" and $run.event=="push" and
    $run.head_branch==$tag and $run.head_sha==$sha and $run.conclusion=="success" and
    (.id|tostring)==$artifact and .expired==false and .workflow_run.id==$run.id and
    .workflow_run.head_sha==$sha and .name==("release-candidate-"+($run.run_attempt|tostring)))
  | .digest' <<<"$file")
review_context "$digest"
tmp=$(mktemp -d)
trap 'rm -r -- "$tmp"' EXIT
gh api "$repo/actions/artifacts/$ARTIFACT/zip" > "$tmp/package.zip"
echo "${digest#sha256:}  $tmp/package.zip" | sha256sum -c -
# Only flat, unique files matching the independently prepared payload.
env -u GH_TOKEN python3 -I - "$tmp" "$rebuild" <<'PY'
import filecmp, pathlib, re, shutil, sys, zipfile
root, rebuilt = map(pathlib.Path, sys.argv[1:])
dest = root / 'dist'
dest.mkdir()
with zipfile.ZipFile(root / 'package.zip') as archive:
    if len(archive.infolist()) != 13:
        raise SystemExit('wrong file count')
    for item in archive.infolist():
        if not re.fullmatch(r'[a-z0-9][a-z0-9.-]+', item.filename):
            raise SystemExit('unexpected filename')
        expected = rebuilt / item.filename
        if expected.is_symlink() or not expected.is_file() or expected.stat().st_size != item.file_size:
            raise SystemExit('missing or different rebuild')
        target = dest / item.filename
        with archive.open(item) as source, target.open('xb') as output:
            shutil.copyfileobj(source, output)
        if not filecmp.cmp(expected, target, shallow=False):
            raise SystemExit('rebuild mismatch')
PY
cp "$signature" "$tmp/dist/install.sh.root.sig"
env -u GH_TOKEN GOTOOLCHAIN=local GOPROXY=off go build -mod=readonly -o "$tmp/check" ./install/checkcandidate
env -u GH_TOKEN bash install/check-approval.sh "$tmp/dist" "$tmp/check"
# Verify current refs after the build, before releasing the deployment gate.
main=$(gh api "$repo/branches/main" --jq 'select(.name=="main" and .protected==true)|.commit.sha')
tag=$(gh api "$repo/git/ref/tags/$TAG" --jq 'select(.object.type=="commit")|.object.sha')
[[ $main == "$SHA" && $tag == "$SHA" ]]
# A repeated delivery may resume after the decision was recorded. Never
# replace or duplicate a previous decision, even if it was unsuccessful.
count=$(app_reviews | jq -er '.total_count | numbers')
if [[ $count == 0 ]]; then
  gh api --method POST "$repo/check-runs" -f name="$review_name" -f head_sha="$SHA" \
    -f external_id="$review_id" -f status=completed -f conclusion=success >/dev/null
fi
check_app_review
gh api --method POST "$repo/actions/runs/$GITHUB_RUN_ID/deployment_protection_rule" \
  -f environment_name=release -f state=approved -f comment="Verified offline approval and independent rebuild for $TAG" >/dev/null
