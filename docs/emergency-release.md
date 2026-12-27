# Releases and emergency updates

The first public launch uses [verified source builds](source.md).
Official installers are deferred. The offline signing devices, enrollment
and migration steps below apply to binary distribution only. A source
record cannot authorize an installer or release an update to an existing
installation. Keep binary publication disabled.

A fix that cannot wait follows the same approval process as every other
release. Prepare sensitive changes in a private security advisory fork,
obtain independent review, and follow [the backport policy](../SECURITY-BACKPORTS.md)
for upstream fixes. A merge to `main` does not publish a release.

## Before the first co-signed release

**Activation is pending while `update_root=UNCONFIGURED`.** The workflow stops
before signing. Existing releases and existing installations still follow
their original policy. This procedure covers numbered Linux and macOS node
installers and the seed updater. Windows node installation stays disabled.

Use the [disconnected approval procedure](../install/recovery/authority/README.md)
for separate key generation, verified backup recovery and review on each device.
Keep an Ed25519 approval key and a
[SLH-DSA-SHAKE-128s](https://csrc.nist.gov/pubs/fips/205/final) approval
key. Keep both on separate devices isolated from the offline Ed25519 release
signer, build machines, hosting accounts and repository credentials. The approval
keys must be generated independently. Never upload either private key.
Before enrollment, recover each key on an isolated machine from its
encrypted backup and verify a fresh, non-release challenge. Keep that
receipt, the key fingerprints and recovery log off the build host.

The public pin is one ASCII line. Join the standard padded base64 of the
Ed25519 DER SubjectPublicKeyInfo and the standard padded base64 of the
32 raw SLH-DSA public key bytes with a single period. Set both
`update_root` in `install/install.sh` and `updateRoot` in
`install/winsetup/approval.go` to that pin. Authenticate the pin by a
separate channel. Refuse any classical-only pin or signature.

Keep publication disabled during enrollment. Restrict the release environment
to protected main, prohibit administrator bypass and require two-factor
sign-in for organization members. Keep existing reviewer restrictions until
the replacement has passed an isolated rehearsal and real offline custody
and recovery have been verified. After verified migration, use the protected
environment with offline
signatures in place of account-based release approval. An account login
cannot supply an approval. Keep branch protection and code review intact.

## Founder-led releases

If binary distribution resumes, one pseudonymous maintainer may operate
the three disconnected signing devices and authorize a binary release alone.
Separate keys protect against loss of a single key. They do not provide
independent human approval. A malicious or compromised maintainer could
distribute harmful software. Operators should verify the source, reproduce
the build and decide whether to install it. No release signature changes
the rules enforced by an existing node.

### Independent verification without personal accounts

The same maintainer may operate the separate disconnected verifier.
The `witness` command is a program running on that machine. It needs no
GitHub login or second person. Restore each actual backup on a clean
isolated recovery machine, away from the working key. Verify a fresh
challenge on the original verifier for every exercise. Never move private
material to the verifier. Stop on any failed or uncertain check.

Keep an offline record of the source revision, tool hashes, public key
fingerprints, time, challenge digest and outcome. Mark it as self-verified.
A successful response proves possession only. Never claim independent
observation for a solo exercise. If an independent observer participates,
authenticate their project-only alias separately and retain their signed
record offline. Exclude personal identifiers, private keys, codes and
backup locations in either case.

For public verification, publish the source revision, independently
reproduced file hashes, release public key, authenticated approval pin and
detached signatures. Operators should compare their own builds and validate
the signatures against their prior pins. A signature establishes use of a
particular key. It cannot prove independent custody or consensus correctness.

### First installation and migration

Authenticate a local checker, the public pin, the expected build number
and the expected SHA-256 of the complete installer independently of the
download site and previous signer. For example, build the checker from
a previously authenticated checkout with
`go build -mod=readonly -o ghost-verify ./install/verify`. In a fresh
private directory place the checker, the pin in `update-root.pub`, and
the downloaded `install.sh`, `install.sh.sig` and `install.sh.root.sig`.
With `BUILD` and `SHA256` set to the independently confirmed values, run

```sh
umask 077
./ghost-verify --verified-installer update-root.pub "$BUILD" "$SHA256" install.sh > checked.sh &&
  sh ./checked.sh
```

The checker writes only the exact bytes it verified. No downloaded shell
code runs before approval. Never pipe a download directly into a shell.
Existing machines keep their old schedules until the operator changes
them. Pause the previous timer or launch agent before migration. Older
updaters used the same request for scheduled and manual updates. This
installer refuses that handoff. Run the independently verified installer
once to migrate. A legacy host needs a higher build. Check the running
executable and new receipt. An automatic update cannot enroll a missing
authority.

For seeds, provision the local checker and public pin as described in
[the seed guide](../install/seed/README.md).

## Who builds

GitHub Actions builds the tagged commit and the dashboard revision in
`build/dashboard-commit`. Follow the [release build steps](../README.md#check-a-release) on a
separately controlled machine. On Linux use the pinned build environment.
Check the actual dashboard and node bytes against the tagged candidate
before approving it. If either differs, stop and reconcile the inputs.
The release and offline tools both package the two programs with the
same build file and fixed archive headers. Rebuild with the pinned
toolchain. Identical packaging cannot make different binaries agree.

## Release signing key recovery

Use the [disconnected recovery exercise](../install/recovery/README.md)
to check an encrypted backup against the independently trusted release
public key. The separate tool creates a recovery recipient and checks a
fresh challenge. It cannot sign a release. It does not replace testing
the recovery of both offline approval keys.

## Who signs

Use three separate disconnected devices. Two sign the exact installer
under the [independent approval procedure](../install/recovery/authority/README.md).
The third signs the approved files and a statement binding all signatures
to the repository, commit, version, candidate run and artifact. GitHub
receives public signatures only. No approval service is required.

Rotate any previously hosted release key before activating this workflow.
On the separate release signing device, use a fresh private directory
on encrypted offline storage. Follow the [console and backup procedure](../install/recovery/README.md).
Never transfer a private key to an exchange volume, build host or repository.

```sh
umask 077
mkdir private && openssl genpkey -algorithm ED25519 -out private/release.pem
openssl pkey -in private/release.pem -pubout -out release-key.pub
```

Independently authenticate the public fingerprint, verify recovery and
enroll the public key in the installer, release public file and associated
pins together. Preserve the migration controls for existing installations.
After verifying the replacement and backup, retire old hosted credentials
through the authorized process. Do not re-enable publication while any
release private key is available to Actions.

From independently authenticated sources in `install/recovery`, build the
signer with the pinned Go version and verified offline dependencies.

```sh
go mod verify
go test -mod=readonly ./...
CGO_ENABLED=0 go build -trimpath -buildvcs=false -mod=readonly -o offline-sign ./sign
```

## How a release is cut

1. Review the change and checks on the merged commit. Create a lightweight tag at the protected branch tip named
   `vMAJOR.MINOR.PATCH`, with each component from 0 to 999 and no leading
   zeros. Build number `MAJOR*1000000 + MINOR*1000 + PATCH` must be positive
   and greater than every published release. Never reuse a version.
2. The [release workflow](../.github/workflows/release.yml) builds the tag.
   Preparation pins checkers, archives, Windows setup files and launchers by
   SHA-256, embeds the source commit, build and UTC issue time, and saves the exact candidate artifact.
   Verify the tag, commit, artifact ID and installer digest for this attempt.
3. The offline reviewer independently checks the source, release public key,
   URL, version, issue time, checker, setup and archive hashes against clean
   rebuilds. Compare the entire installer to the reviewed template with
   those substitutions. Check the exact bytes, including the outer shell.
   Refuse unexplained differences. Sign the exact file with both offline
   keys. Concatenate the raw 64-byte Ed25519 signature and the 7,856-byte
   pure SLH-DSA-SHAKE-128s signature, in that order. Use the ASCII context
   `ghost-node/installer-approval/v1` only for SLH-DSA. The result is
   `install.sh.root.sig`. Neither signature is optional.
4. On the release signing device, use a read-only staging directory
   containing the 13 independently verified candidate files and
   `install.sh.root.sig`. From the root of the trusted source checkout,
   run the following command with the reviewed version, full commit,
   numeric candidate run and immutable artifact ID. Verify the displayed
   values on the local console. Never execute a candidate file.

   ```sh
   offline-sign "$TAG" "$COMMIT" "$RUN" "$ARTIFACT" "$STAGED" "$PRIVATE_KEY_PATH" signatures.txt
   ```

   Only transfer the one-line **public** bundle back. The publisher
   verifies both authority signatures, each file signature and the
   binding to this candidate. A new artifact needs a new bundle.
5. Dispatch the [publication workflow](../.github/workflows/publish.yml)
   on protected main with the four public inputs. Check the destination
   and identity before submitting. Keep publication serialized.

   ```sh
   gh workflow run publish.yml --ref main -f tag="$TAG" -f candidate_run="$RUN" \
     -f artifact="$ARTIFACT" -f signatures="$(cat signatures.txt)"
   ```

   The workflow cannot sign files. It rechecks the exact release before
   draft creation and again before publication. Start a fresh dispatch
   for a retry. A moved branch requires a new candidate and signatures.

### Verify the published files

Keep immutable releases enabled. Before approving, verify that setting
on the intended repository. The publication job has no administrative
access. It creates a draft, compares all 28 file names, lengths and SHA-256
digests with the signed directory, then rechecks the approval, version
order, tag and protected branch. Only that exact draft ID is excluded
from the version comparison. Only that ID may be published.

A draft is mutable. These operations are separate requests. The job checks
the published release ID, tag, latest pointer, immutable flag, upload IDs,
file lengths and digests again. It verifies the signed release statement
with the GitHub CLI and compares all its asset subjects with the local
files and its tag subject with the approved source. This platform receipt
supplements the independent signatures. It cannot replace them.

A failure during upload can leave a draft. Never publish that draft by
hand or resume a failed run. Investigate and preserve the receipts. A
failure after publication can leave a visible release. Verify its actual
status, halt rollout and follow the incident procedure. If necessary,
prepare a higher release with fresh approval. Never reuse a tag.

## What installed nodes enforce

The scheduled updater uses its own pinned checker and offline public key
to authenticate the new installer **before** executing it. All three signatures
must match the same bytes. Offline approval authorizes the embedded
release key only for that installer and the files it pins. A numbered
installer repeats the checks on its own release, compares its running
installer body and checks the archive hash and signature before unpacking.
Each update records the build,
installer SHA-256 and offline public key together in one atomic replacement
of `~/.ghost-node/update-approval`. A compatibility file at
`~/.ghost-node/release-build` mirrors the build. The higher recorded number
applies if interrupted. A legacy installation with only a build number
requires a strictly newer release for enrollment. Downgrades are refused.
Manual installs and scheduled updates use the same kernel lock, then
recheck the build and digest. The approved minimum is recorded before binary activation. Retrying a build
requires the exact same approved installer even if an interruption left the
old updater on disk. The minimum stays in place if startup fails.

Approval starts at the signed issue time and ends exactly 30 days later,
using the local clock. Keep the clock accurate. Publish a higher approved
build before expiry to support continuing installations. Expiry stops new
installs and updates to that release. It does not stop a running node or
prevent checking a newer release after a long absence. An approval cannot
guarantee availability or prove that the newest release was served.

## Revoking a release key

1. Suspend publication and investigate the affected builds. Disable the
   affected signer, withdraw access to the release environment, revoke
   associated credentials and restore control of the build and publication
   accounts. Preserve the signed artifacts and audit records.
2. Stop approving that key. Independently verify a replacement offline key.
   Change the reviewed public key file, installer and matching pins together,
   keep the offline authority unchanged, and provision the replacement
   signer on a separate disconnected device.
3. Publish a higher build through the procedure above. The installed
   checker accepts the replacement only with the offline authority's
   approval of the exact new installer. A signature from the old release key
   alone cannot authorize another build. Previously approved bytes can
   remain usable until expiry on nodes that have not advanced past them.
   Revocation therefore takes effect at different times on different nodes.
4. Announce the affected builds, the new build and any consensus impact in
   the security advisory and release notes. Verify independently that
   enrolled nodes update, reject the old build and retain their state.
   Manually enroll legacy installations. If a host ran untrusted software,
   isolate it and recover from trusted media before re-enrollment.

If the offline authority is lost or suspected compromised, stop automatic
updates. Authenticate a replacement authority and checker out of band and
re-enroll each host. Preserve the existing data, a trusted backup and
the highest accepted build independently. Do not erase the approval
receipt or lower the floor. Restore the original authority from its
verified offline backup when safe. A genuinely different authority needs
a fresh, separately authenticated installation above the old floor on
trusted media. Check its running binary and receipt before restoring
data or enabling automatic updates. No downloaded installer may silently
replace that root.

## How operators are told

Publish a GitHub security advisory and release notes identifying affected
versions, the replacement build, its expiration and any consensus changes.
Link both from the [protocol repository](https://github.com/ghostcoin-core/ghost).
Include manual enrollment instructions for legacy nodes and recovery
instructions for hosts where the update fails. Check adoption independently.

## Release signing is not chain authority

Release signing is not chain authority. Operators choose which release to
run. New installations and reinstalls default to manual updates. Review
the release notes, including any consensus changes, before running
`~/.ghost-node/update` to install the latest verified release. To choose
a specific version, authenticate its installer separately. A running node
can keep its version after the approval expires, though incompatible rules
may split the network.

Only `GHOST_AUTO_UPDATE=1` at installation enables daily upgrades.
`GHOST_NO_UPDATE=1` overrides that choice. Both paths enforce the same
signature, expiry and downgrade checks.

## Optional additional review

The [controller](../install/controller/README.md) remains dormant under the
offline policy. Switching the source policy to a team or app would require
a separate reviewed change. Neither can generate the mandatory signatures.
