#!/usr/bin/env bash
# Local GitHub API double. Never connect to a service.
set -euo pipefail
case "$*" in
  *publish.yml/runs\?*)
    case ${QUEUE:-one} in
      idle) echo '{"total_count":0,"workflow_runs":[]}' ;;
      many) echo '{"total_count":2,"workflow_runs":[{"id":15},{"id":16}]}' ;;
      one) echo '{"total_count":1,"workflow_runs":[{"id":15}]}' ;;
    esac ;;
  *runs/15)
    jq -n --arg sha "$SHA" --arg tag "$TAG" '{
      id:15,repository:{id:1423725445},head_repository:{id:1423725445},
      path:".github/workflows/publish.yml",event:"workflow_dispatch",run_attempt:1,
      head_branch:"main",head_sha:$sha,status:"waiting",
      display_title:("Publish "+$tag+" from 12 artifact 14")}' ;;
  *runs/12)
    jq -n --arg sha "$SHA" --arg tag "$TAG" '{
      id:12,repository:{id:1423725445,full_name:"ghostcoin-core/ghost-node"},
      actor:{type:"User",id:1},triggering_actor:{type:"User",id:2},
      path:".github/workflows/release.yml",event:"push",run_attempt:1,
      head_branch:$tag,head_sha:$sha,conclusion:"success"}' ;;
  *artifacts/14/zip) cat package.zip ;;
  *artifacts/14)
    jq -n --arg sha "$SHA" --arg digest "$DIGEST" '{
      id:14,digest:$digest,expired:false,name:"release-candidate-1",
      workflow_run:{id:12,head_sha:$sha}}' ;;
  *branches/main*|*git/ref/tags/*) echo "$SHA" ;;
  *releases*) echo '[[]]' ;;
  *"POST repos/ghostcoin-core/ghost-node/check-runs "*)
    test ! -e receipt
    args="$*"
    jq -n --arg id "${args#*external_id=}" --arg sha "$SHA" '{
      total_count:1,check_runs:[{app:{id:123},head_sha:$sha,name:"Node release 15",
        external_id:($id|split(" ")[0]),status:"completed",conclusion:"success"}]}' >receipt ;;
  *check-runs\?*) if [[ -f receipt ]]; then cat receipt; else echo '{"total_count":0,"check_runs":[]}'; fi ;;
  *"POST repos/ghostcoin-core/ghost-node/actions/runs/15/deployment_protection_rule "*)
    [[ $* == *"environment_name=release -f state=approved"* ]]
    touch approved ;;
  *) exit 1 ;;
esac
