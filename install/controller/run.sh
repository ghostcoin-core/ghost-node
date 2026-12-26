#!/usr/bin/env bash
# The independent operator installs this service in a read-only source tree.
set -euo pipefail
umask 077
unset GH_TOKEN GITHUB_TOKEN GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN
export GH_HOST=github.com
# shellcheck source=install/review-policy.sh
source install/review-policy.sh
[[ $review_app =~ ^[1-9][0-9]*$ ]] || { echo 'Protection app is not enrolled' >&2; exit 1; }
revision=$(cat /etc/ghost-review/revision)
[[ $revision =~ ^[0-9a-f]{40}$ && $(git rev-parse HEAD) == "$revision" ]] ||
  { echo 'Independent source pin mismatch' >&2; exit 1; }
input=/var/lib/ghost-review
[[ -s "$input/install.sh.root.sig" && -d "$input/dist" ]]
GH_TOKEN=$(cat "${CREDENTIALS_DIRECTORY:?}/installation-token")
[[ -n $GH_TOKEN && $GH_TOKEN != *[[:space:]]* ]] || exit 1
export GH_TOKEN
exec bash install/review-release.sh waiting "$input/dist" "$input/install.sh.root.sig"
