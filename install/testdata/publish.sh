#!/usr/bin/env bash
# Local gh stand-in. No configuration, credentials or network.
set -euo pipefail
[[ "$GH_REPO" = example/node ]]
case "$*" in
  "release create "*)
    [[ $3 = "$TAG" && $* = *" --draft --verify-tag --target $SHA "* && ! -f uploaded ]]
    shift 3
    while [[ $1 != --draft ]]; do
      echo "$1" >> files
      shift
    done
    diff -u <(LC_ALL=C sort files) <(printf '%s\n' dist/* | LC_ALL=C sort)
    [[ $5 = --title && $7 = --notes && $# = 8 ]]
    jq -n --arg tag "$TAG" --arg name "$6" --arg body "$8" \
      '{id:22,tag_name:$tag,name:$name,body:$body,draft:true,prerelease:false,published_at:null}' > uploaded
    ;;
  "release view "*)
    test -s uploaded
    if [[ $MODE = missing ]]; then echo null; else echo 22; fi;;
  "api repos/example/node/actions/runs/12")
    jq -n --arg v "$SHA" --arg t "$TAG" \
      '{id:12,actor:{id:10,type:"User"},triggering_actor:{id:11,type:"User"},event:"push",
        path:".github/workflows/release.yml",head_branch:$t,head_sha:$v,conclusion:"success",
        repository:{full_name:"example/node"},run_attempt:1}';;
  "api repos/example/node/actions/artifacts/14")
    jq -n --arg v "$SHA" '{id:14,expired:false,name:"release-candidate-1",workflow_run:{id:12,head_sha:$v}}';;
  "api repos/example/node/actions/runs/15/approvals")
    if [[ $MODE = withdrawn && -f uploaded ]]; then echo '[]'; else
      echo '[{"state":"approved","user":{"id":16,"type":"User"},"environments":[{"name":"release"}]}]'
    fi;;
  "api --paginate --slurp repos/example/node/releases?per_page=100")
    if [[ ! -f uploaded ]]; then
      if [[ $MODE = unavailable ]]; then echo '[]'; else echo '[[]]'; fi
    else
      jq -c '[[{id:20,tag_name:"v1.0.0"}],[.]] |
        if env.MODE=="higher" then .[1]+=[{id:23,tag_name:"v2.0.0"}]
        elif env.MODE=="same" then .[1]+=[(.[1][0]|.id=23)]
        elif env.MODE=="duplicate" then .[1]+=.[1]
        elif env.MODE=="gone" then .[1]=[]
        elif env.MODE=="early" then .[1][0].draft=false else . end' uploaded
    fi;;
  "api repos/example/node/git/ref/tags/"*)
    if [[ $MODE = moved && -f public ]]; then echo moved; else echo "$SHA"; fi;;
  "api repos/example/node/branches/main "*)
    if [[ $MODE = main && -f uploaded ]]; then exit 0; fi
    if [[ -f uploaded ]]; then touch reviewed; fi
    echo "$SHA";;
  "api repos/example/node/releases/22")
    if [[ -f public ]]; then
      jq '.draft=false | .published_at="2026-01-01T00:00:00Z" | .immutable=(env.MODE!="mutable")' uploaded
    else
      jq 'if env.MODE=="wrongTag" then .tag_name="v1.0.9"
          elif env.MODE=="wrongTitle" then .name="changed"
          elif env.MODE=="wrongBody" then .body="changed" else . end' uploaded
    fi;;
  "api --paginate --slurp repos/example/node/releases/22/assets?per_page=100")
    if [[ -f public ]]; then stage=after; else stage=before; touch checked; fi
    jq -c --arg step "$stage" '
      if $step=="before" then
        if env.MODE=="extra" then .+=[(.[0]|.id=98|.name="other")]
        elif env.MODE=="id" then .[0].id=.[1].id
        elif env.MODE=="short" then .[0].size-=1
        elif env.MODE=="state" then .[0].state="starter"
        elif env.MODE=="digest" then .[0].digest=null
        elif env.MODE=="omitted" then .[1:]
        else . end
      else
        if env.MODE=="replace" then .[0].id=99
        elif env.MODE=="changed" then .[0].digest="sha256:changed"
        else reverse end
      end | [.[0:13],.[13:]]' assets.json;;
  "api -X PATCH repos/example/node/releases/22 -F draft=false -f make_latest=true --silent")
    [[ -f reviewed && -f checked && ! -f public ]]
    touch public;;
  "api repos/example/node/releases/latest --jq .id")
    if [[ $MODE = other ]]; then echo 21; else echo 22; fi;;
  "release verify "*)
    [[ -f public && $3 = "$TAG" && $4 = --format && $5 = json ]]
    echo x >> attempts
    if [[ $MODE = late ]]; then test "$(wc -l <attempts)" -gt 1; else test "$MODE" != absent; fi
    jq -c '
      [{uri:("pkg:github/example/node@"+env.TAG),digest:{sha1:env.SHA}}] +
        (reverse | map({name,digest:{sha256:(.digest | ltrimstr("sha256:"))}})) |
      if env.MODE=="unlisted" then .[0:-1]
      elif env.MODE=="renamed" then .[1].name="renamed"
      elif env.MODE=="otherDigest" then .[2].digest.sha256="other"
      elif env.MODE=="otherCommit" then .[0].digest.sha1="other"
      elif env.MODE=="otherRepo" then .[0].uri="other" else . end |
      {verificationResult:{statement:{
        predicateType:"https://in-toto.io/attestation/release/v0.2",
        predicate:{tag:env.TAG},subject:.}}}' assets.json;;
  *) echo "unknown request" >&2; exit 5;;
esac
