# Build a Ghost node from source

There is no mainnet release yet. The current node is experimental.
Use test networks only. Official installers are deferred.

Each operator chooses a revision. A successful protected build signs
a record covering the source archive and the Linux and macOS node
hashes. This records what GitHub Actions built. It cannot tell you whether
the code is correct or whether another operator agrees with the rules.

## Choose the source

Confirm the **full 40-character commit** through a separate trusted
channel. Review the source, build scripts, pinned dependencies and
[CI workflow](../.github/workflows/ci.yml). When a separate mirror exists,
compare it. Never accept a moving branch name as a frozen release.
An operator can keep running an earlier version. Incompatible rules can
split a network.

Use a clean directory, Git, Bash, curl, jq, shasum and a recent GitHub
CLI with the [attestation verification options](https://cli.github.com/manual/gh_attestation_verify)
below. The public source and verification data need no login. Stop at
any error. Set `REV` to the commit you verified before starting.

```bash
set -euo pipefail
[[ ${REV:?supply the full commit} =~ ^[0-9a-f]{40}$ ]]
repo=ghostcoin-core/ghost-node
test ! -e ghost-node
git init -q --template= ghost-node
git -C ghost-node fetch --no-tags --depth=1 --no-recurse-submodules \
  "https://github.com/$repo.git" "$REV"
test "$(git -C ghost-node rev-parse 'FETCH_HEAD^{commit}')" = "$REV"
git -C ghost-node -c tar.umask=0022 archive --format=tar "$REV" > ghost-node.tar
digest=$(shasum -a 256 ghost-node.tar | cut -d' ' -f1)
curl -q -fsS "https://api.github.com/repos/$repo/attestations/sha256:$digest?per_page=100" |
  jq -ce '.attestations[].bundle' > source.jsonl
gh attestation verify ghost-node.tar --bundle source.jsonl --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/ci.yml" \
  --source-ref refs/heads/main --source-digest "$REV" \
  --deny-self-hosted-runners --format json > verified.json
jq -e --arg digest "$digest" '
  [.[].verificationResult.statement
    | select(.predicate.buildDefinition.internalParameters.github.event_name == "push")
    | .subject | sort_by(.name)
    | select(map(.name) == ["geth-darwin-amd64", "geth-darwin-arm64",
        "geth-linux-amd64", "geth-linux-arm64", "ghost-node.tar"])
    | select(.[4].digest.sha256 == $digest)
    | select(all(.[]; .digest.sha256 | test("^[0-9a-f]{64}$")))]
  | unique | if length == 1 then .[0] else error("missing or conflicting record") end
' verified.json > hashes.json
git -C ghost-node checkout -q --detach "$REV"
test -z "$(git -C ghost-node status --porcelain --ignored)"
```

Keep the commit, archive, verification bundle and build receipts. A mirror
can supply the same Git objects and saved bundle. Verify them against the
same independently confirmed commit. GitHub's automatically generated
download archives differ from the Git archive above. An old tag or a
successful pull request check cannot substitute for this record.

## Build and compare

Run the following in the same Bash session. Linux needs Docker on a
native amd64 or arm64 host. The build fetches locked dependencies before
compiling offline. On macOS install the [release toolchain](../README.md#building)
first. Windows is excluded. The standalone node needs no dashboard.

```bash
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) exit 1 ;;
esac
case "$(uname -s)" in
  Linux) os=linux; (cd ghost-node && bash build/linux-release.sh node) ;;
  Darwin) os=darwin; (cd ghost-node && bash build/native-release.sh) ;;
  *) exit 1 ;;
esac
actual=$(shasum -a 256 ghost-node/build/bin/geth | cut -d' ' -f1)
expected=$(jq -er --arg name "geth-$os-$arch" \
  '.[] | select(.name == $name) | .digest.sha256' hashes.json)
test "$actual" = "$expected"
printf 'Verified %s on %s-%s at %s\n' "$actual" "$os" "$arch" "$REV"
```

Anyone can compare their own results on the same target and
toolchain without registering with the publisher. Stop on disagreement.
To exercise the verified executable on
the [internal test network](internal-network.md), skip the development
build step. Running `make geth` would replace your verified file.

```sh
(cd ghost-node && GETH="$PWD/build/bin/geth" bash scripts/internal-net.sh 100)
```

Repeat verification for every upgrade. A matching record grants no access
to signing devices, starts no node and does not authorize a change to
[launch conditions](launch-readiness-evidence.md).
