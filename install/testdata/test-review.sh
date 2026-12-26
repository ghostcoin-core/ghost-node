#!/usr/bin/env bash
# Use the two-signature fixture and verifier from TestOfflinePublication.
set -euo pipefail
here=$PWD
cd "$1"
mkdir bin
cp "$here"/{check-publication,check-approval,review-release}.sh install/
sed 's/^review_app=team$/review_app=123/' "$here/review-policy.sh" >install/review-policy.sh
cp "$here/testdata/review.sh" bin/gh
# shellcheck disable=SC2016
printf '%s\n' '#!/bin/bash' 'case "$1" in rev-parse) echo "$SHA";; status) exit 0;; *) exit 1;; esac' >bin/git
# shellcheck disable=SC2016
printf '%s\n' '#!/bin/bash' '[[ -z ${GH_TOKEN:-} && $3 == -o ]] && cp checkcandidate "$4"' >bin/go
chmod +x bin/*
export PATH="$PWD/bin:$PATH" GH_TOKEN=fixture GITHUB_REPOSITORY=ghostcoin-core/ghost-node
export GITHUB_RUN_ID=15 GITHUB_RUN_ATTEMPT=1 GITHUB_REF_PROTECTED=true GITHUB_REF=refs/heads/main
export CANDIDATE=12 ARTIFACT=14 GITHUB_ACTOR_ID=3
python3 -I - "$2" <<'PY'
import pathlib, sys, zipfile
with zipfile.ZipFile("package.zip","w") as z:
    for f in pathlib.Path(sys.argv[1]).iterdir():
        if f.name != "install.sh.root.sig":
            z.write(f, f.name)
PY
DIGEST=sha256:$(sha256sum package.zip | cut -d' ' -f1)
export DIGEST
deny() {
  if "$@" >refusal.log 2>&1; then echo "unexpected approval: $*" >&2; exit 1; fi
}
deny bash install/check-publication.sh
deny bash install/review-release.sh 15 "$2" "$2/install.sh"
deny env DIGEST="sha256:$(printf '%064d' 0)" bash install/review-release.sh 15 "$2" "$2/install.sh.root.sig"
cp -r "$2" changed
echo changed >changed/install.ps1
deny bash install/review-release.sh 15 changed "$2/install.sh.root.sig"
[[ ! -e approved && ! -e receipt ]]
bash install/review-release.sh 15 "$2" "$2/install.sh.root.sig"
test -f approved
mv approved first
bash install/review-release.sh waiting "$2" "$2/install.sh.root.sig"
test -f approved
bash install/check-publication.sh
deny env GITHUB_RUN_ID=16 bash install/check-publication.sh
deny env DIGEST="sha256:$(printf '%064d' 0)" bash install/check-publication.sh
mv receipt genuine
for change in '.app.id=456' '.conclusion="failure"' '.external_id="other"' '.head_sha="other"'; do
  jq ".check_runs[0] |= ($change)" genuine >receipt
  deny bash install/check-publication.sh
done
