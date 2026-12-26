# Releases and emergency updates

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
for separate key generation, witnessed recovery and review on each device.
Under independent offline custody, keep an Ed25519 approval key and a
[SLH-DSA-SHAKE-128s](https://csrc.nist.gov/pubs/fips/205/final) approval
key. Keep both separate from the online Ed25519 release signer, build
machines, hosting accounts and repository administrators. The approval
keys must be generated independently. Never upload either private key.
Before enrollment, recover each key on an isolated machine from its
encrypted backup and verify a fresh, non-release challenge. Keep that
receipt, the key fingerprints and custodians' sign-off off the build host.

The public pin is one ASCII line. Join the standard padded base64 of the
Ed25519 DER SubjectPublicKeyInfo and the standard padded base64 of the
32 raw SLH-DSA public key bytes with a single period. Set both
`update_root` in `install/install.sh` and `updateRoot` in
`install/winsetup/approval.go` to that pin. Authenticate the pin by a
separate channel. Refuse any classical-only pin or signature.

Allow only the protected `main` branch in the release environment. Require
independent reviewers, prevent self-review and prohibit bypass. Restrict
publication access, require two-factor sign-in and check the settings
separately. A different account is necessary but does not establish
independent custody.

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
Pause legacy automatic updates before enrollment. A legacy host needs a
higher build. Confirm the running executable and new receipt, then enable
the new updater. An automatic update cannot enroll a missing authority.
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

## Online signing key recovery

Use the [disconnected recovery exercise](../install/recovery/README.md)
to check an encrypted backup against the independently trusted release
public key. The separate tool creates a recovery recipient and checks a
fresh challenge. It cannot sign a release. It does not replace testing
the recovery of both offline approval keys.

## Who signs

The offline custodian approves the exact installer. The release workflow
signs the files with the online Ed25519 key corresponding to
[the release public key](../install/release-key.pub). Keep the online key
in the protected `release` environment. Require two-factor authentication
for organization members and an independent reviewer for publication.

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
4. Transfer only that signature as one line of base64 to the protected
   `release` environment setting `GHOST_UPDATE_APPROVAL_B64` before the
   deployment is approved. The approval is public. It is bound to exactly
   one installer, including its issue time. A new candidate needs fresh
   review and approval. Overlapping releases must be serialized.
5. Start the [publication workflow](../.github/workflows/publish.yml)
   on protected `main` with the tag, candidate run ID and artifact ID.
   The independent environment reviewer checks the exact candidate and
   approves the matching run. The reviewer must differ from both the
   publisher and the people who started the candidate build. Start a
   fresh publication for a retry. A moved branch needs a new candidate.
   Publication checks the recorded approval, source, artifact, build
   order and offline approval against the reviewed source and downloaded
   candidate before using `GHOST_RELEASE_SIGNING_KEY`. The online signer
   produces a separate raw `.sig` for each file. The published assets
   include `install.sh.root.sig` and `SHA256SUMS`. Verify the published
   bytes independently. Remove the spent approval from the environment.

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
online key only for that installer and the files it pins. A numbered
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

## Revoking an online release key

1. Suspend publication and investigate the affected builds. Disable the
   affected signer, withdraw access to the release environment, revoke
   associated credentials and restore control of the build and publication
   accounts. Preserve the signed artifacts and audit records.
2. Stop approving that key. Independently verify a replacement online key.
   Change the reviewed public key file, installer and matching pins together,
   keep the offline authority unchanged, and provision the replacement
   signer through the protected release environment.
3. Publish a higher build through the procedure above. The installed
   checker accepts the replacement only with the offline authority's
   approval of the exact new installer. A signature from the old online key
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

Release signing is not chain authority. Network participants
choose the consensus rules they run. Automatic updates can be disabled at
installation with `GHOST_NO_UPDATE=1`.

## Automated deployment approval

The independent deployment reviewer can be a dedicated GitHub App.
This changes only step 5. Both disconnected signatures, the witnessed
recovery procedure and the separate online release signature remain required.
Neither the controller nor GitHub receives offline private keys, recovery
receipts, backup codes or access to a signing device.

### Enrollment

Keep publication disabled during enrollment. The default
[review policy](../install/review-policy.sh) requires the existing team.
Use a separately administered controller with its own approved source
checkout and build inputs. The publisher, build service and repository
administrators must not control its application credentials or files.

1. Install a dedicated [deployment protection app](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/create-custom-protection-rules)
   only on the node repository. It needs Actions and Contents read,
   Checks and Deployments write. Keep its private key outside this
   repository and Actions. Use short-lived installation tokens.
2. Enable its custom rule on the protected release environment. Retain
   the team gate while checking the rule. Through a reviewed source
   change set `review_app` to the numeric app ID, not the installation
   ID. Never select the approver through dispatch inputs. App mode
   refuses team approvals and requires the enrolled app's check.
3. Rehearse with disposable credentials and no publication key in an
   isolated environment. Verify denial on mismatches and loss of the
   controller. Only transition away from the team gate once the custom
   rule and app identity have been independently verified. Preserve
   branch restrictions and prohibit administrator bypass. Disable
   publication before rotating or retiring a controller.

### Controller

Run on Linux from the independently authenticated exact revision, with
its Go dependencies already cached, GitHub CLI, Python 3, Bash and jq.
Prepare a separate flat directory of the 13 unsigned files following the
release workflow's build and packaging steps. Use the independently
confirmed issue timestamp in place of the workflow clock. Include the
patched installer, both launchers, both Windows setup files, four archives
and four verifiers. This is distinct from the disconnected reviewer's
unpacked input directory. Never populate it from the candidate download.

With an installation token injected as GH_TOKEN, invoke once per waiting
request from a serialized controller. The final argument is the public
binary signature pair already returned from the offline ceremony.

```sh
bash install/review-release.sh waiting /review/dist /review/install.sh.root.sig
```

An authenticated deployment webhook handler may supply the numeric run ID
instead of `waiting`. Neither mode checks out a requested revision. The
controller checks the exact protected source, run, tag and artifact digest,
compares every byte to its own payload and verifies the offline authorization
before reporting success. The publisher rechecks the app's decision before
signing and publication. A repeated delivery can resume a matching decision.
Never approve ambiguous, missing or conflicting records. The controller
does not publish or hold the online release key.

For a dedicated Linux host, see the [systemd controller](../install/controller/README.md).
