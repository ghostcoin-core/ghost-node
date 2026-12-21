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

Keep an Ed25519 approval key under independent, offline custody, separate
from the release signer, build machines, hosting accounts and repository
administrators. Keep a tested recovery copy offline. Never upload the private
key to the build system. Review and publish only the public key in the
`update_root` line in `install/install.sh` and the matching `updateRoot`
constant in `install/winsetup/approval.go`. Encode the DER SubjectPublicKeyInfo
as one line of base64. Distribute its fingerprint by a separate authenticated
channel. The two keys must differ. Set up the release environment to restrict
access to approved tags and independent reviewers. Require two-factor
authentication for organization members. Check these settings separately.

For a first install or migration, authenticate the public key, the expected
release and a local copy of `ghost-verify` independently. For example, build
the checker from a previously reviewed, authenticated checkout with
`go build -o ghost-verify ./install/verify`. Download `install.sh`,
`install.sh.sig` and `install.sh.root.sig` as files in a private directory.
With a trusted checker on the path and the independent public key in
`update-root.pub`, check the exact installer before executing it.

```sh
root=$(openssl pkey -pubin -in update-root.pub -outform DER | openssl base64 -A) &&
  ghost-verify --approve "$root" ./install.sh > approved-release.pub
```

Only proceed on success. Check the signed build against the expected release,
then run that same file with `sh ./install.sh`. A script fetched directly into
a shell can run before it tries to check itself. A key obtained solely from
the download site or the previous single signer cannot establish independent
trust. Enroll older installations through this same verified first-install
process. An automatic update refuses to enroll a missing authority.
For seeds, provision the local checker and public key as described in
[the seed guide](../install/seed/README.md).

## Who builds

GitHub Actions builds the tagged commit and the dashboard revision in
`build/dashboard-commit`. Rebuild the candidate on an independent machine
and compare its contents with the tagged build before approving it.

## Who signs

The offline custodian approves the exact installer. The release workflow
signs the files with the online Ed25519 key corresponding to
[the release public key](../install/release-key.pub). Keep the online key
in the protected `release` environment. Require two-factor authentication
for organization members and an independent reviewer for publication.

## How a release is cut

1. Review the change and checks on the merged commit. Tag it
   `vMAJOR.MINOR.PATCH`, with each component from 0 to 999 and no leading
   zeros. Build number `MAJOR*1000000 + MINOR*1000 + PATCH` must be positive
   and greater than every published release. Never reuse a version.
2. The [release workflow](../.github/workflows/release.yml) builds the tag.
   Preparation pins checkers, archives and Windows setup files by SHA-256, embeds
   the build and UTC issue time, and saves the exact candidate artifact.
   Verify the tag, commit, artifact ID and installer digest for this attempt.
3. The offline reviewer independently checks the source, release public key,
   URL, version, issue time, checker, setup and archive hashes against clean
   rebuilds. Compare the entire installer to the reviewed template with
   those substitutions. Check the exact bytes, including the outer shell.
   Refuse unexplained differences. Sign that file once with the offline
   authority. Use a raw 64-byte Ed25519 detached signature.
4. Transfer only that signature as one line of base64 to the protected
   `release` environment setting `GHOST_UPDATE_APPROVAL_B64` before the
   deployment is approved. The approval is public. It is bound to exactly
   one installer, including its issue time. A new candidate needs fresh
   review and approval. Overlapping releases must be serialized.
5. The independent environment reviewer checks the tag and candidate, then
   approves the matching run. Publication checks the tag on `main`, build
   order and offline approval against the reviewed source and downloaded
   candidate before using `GHOST_RELEASE_SIGNING_KEY`. The online signer
   produces a separate raw `.sig` for each file. The published assets
   include `install.sh.root.sig` and `SHA256SUMS`. Verify the published
   bytes independently. Remove the spent approval from the environment.

## What installed nodes enforce

The scheduled updater uses its own pinned checker and offline public key
to authenticate the new installer **before** executing it. Both signatures
must match the same bytes. The offline signature authorizes the embedded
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
re-enroll each host. No downloaded installer may silently replace that root.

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
