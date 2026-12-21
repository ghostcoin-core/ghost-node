#!/usr/bin/env bash
# Read GitHub's receipts from the current repository. Nothing in the
# downloaded archive is used as evidence of review or provenance.
set -euo pipefail
export LC_ALL=C
refuse() { echo "publication: $*" >&2; exit 1; }
repo="repos/$GITHUB_REPOSITORY"
part='(0|[1-9][0-9]{0,2})'
build_of() {
  [[ $1 =~ ^v$part\.$part\.$part$ ]] || return 1
  echo $(( BASH_REMATCH[1] * 1000000 + BASH_REMATCH[2] * 1000 + BASH_REMATCH[3] ))
}
positive='^[1-9][0-9]*$'
[[ $GITHUB_REF = refs/heads/main && $GITHUB_REF_PROTECTED = true && $GITHUB_RUN_ATTEMPT = 1 ]] ||
  refuse "start a fresh publication on protected main"
[[ $CANDIDATE =~ $positive && $ARTIFACT =~ $positive && $GITHUB_ACTOR_ID =~ $positive ]] ||
  refuse "invalid identifiers"
build=$(build_of "$TAG") || refuse "invalid release tag"
[[ $SHA =~ ^[a-f0-9]{40}$ && $build -gt 0 ]] || refuse "invalid release revision"
run=$(gh api "$repo/actions/runs/$CANDIDATE")
candidate_file=$(gh api "$repo/actions/artifacts/$ARTIFACT")
reviews=$(gh api "$repo/actions/runs/$GITHUB_RUN_ID/approvals")
jq -en --argjson run "$run" --argjson file "$candidate_file" --argjson reviews "$reviews" \
  --arg sha "$SHA" --arg tag "$TAG" --arg repo "$GITHUB_REPOSITORY" \
  --arg publisher "$GITHUB_ACTOR_ID" --arg candidate "$CANDIDATE" --arg artifact "$ARTIFACT" '
  def user: .type == "User" and (.id | type == "number" and . > 0);
  ($run.id | tostring) == $candidate and $run.event == "push" and
  $run.path == ".github/workflows/release.yml" and $run.conclusion == "success" and
  $run.head_branch == $tag and $run.head_sha == $sha and
  $run.repository.full_name == $repo and ($run.actor | user) and ($run.triggering_actor | user) and
  ($file.id | tostring) == $artifact and $file.expired == false and
  $file.workflow_run.id == $run.id and $file.workflow_run.head_sha == $sha and
  $file.name == ("release-candidate-" + ($run.run_attempt | tostring)) and
  any($reviews[]; .state == "approved" and any(.environments[]; .name == "release") and
    (.user | user) and (.user.id | tostring) != $publisher and
    .user.id != $run.actor.id and .user.id != $run.triggering_actor.id)
' >/dev/null || refuse "missing distinct release approval or mismatched build provenance"

tags=$(gh api --paginate "$repo/releases?per_page=100" --jq '.[].tag_name')
while IFS= read -r previous; do
  if floor=$(build_of "$previous") && (( build <= floor )); then
    refuse "a release at or above this version already exists"
  fi
done <<<"$tags"

# Take the final live references after the slower checks, including all
# pages of history. The branch endpoint returns protection and its commit
# together. A workflow's creation-time protection flag alone is insufficient.
tag_commit=$(gh api "$repo/git/ref/tags/$TAG" --jq .object.sha)
main=$(gh api "$repo/branches/main" --jq 'select(.name == "main" and .protected == true) | .commit.sha')
[[ $tag_commit = "$SHA" && $main = "$SHA" ]] || refuse "the lightweight tag must point to current protected main"
