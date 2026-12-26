#!/usr/bin/env bash
# Shared by the independently operated controller and the protected publisher.
# Team and app review are optional additional controls selected only in source.
# Offline signatures are mandatory for publication. No external reviewer account is needed.
review_app=offline

review_context() {
  [[ "$review_app" =~ ^[1-9][0-9]*$ &&
     "$GITHUB_REPOSITORY" == ghostcoin-core/ghost-node &&
     "$GITHUB_RUN_ID" =~ ^[1-9][0-9]*$ &&
     "$CANDIDATE" =~ ^[1-9][0-9]*$ && "$ARTIFACT" =~ ^[1-9][0-9]*$ &&
     "$TAG" =~ ^v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ &&
     "$SHA" =~ ^[a-f0-9]{40}$ && "$1" =~ ^sha256:[a-f0-9]{64}$ ]] || return 1
  review_name="Node release $GITHUB_RUN_ID"
  review_id="release:v1:$GITHUB_REPOSITORY:$SHA:$TAG:$CANDIDATE:$ARTIFACT:$1:$GITHUB_RUN_ID"
}

app_reviews() {
  gh api "repos/$GITHUB_REPOSITORY/commits/$SHA/check-runs?app_id=$review_app&check_name=Node%20release%20$GITHUB_RUN_ID&filter=all"
}

check_app_review() {
  app_reviews |
    jq -e --arg app "$review_app" --arg name "$review_name" --arg id "$review_id" --arg sha "$SHA" '
      .total_count == 1 and (.check_runs|length) == 1 and
      (.check_runs[0] | (.app.id|tostring) == $app and .head_sha == $sha and
        .name == $name and .external_id == $id and .status == "completed" and .conclusion == "success")
    ' >/dev/null
}
