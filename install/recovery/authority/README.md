# Independent release approval

Build this command separately from the release signer recovery command.
It has no network or publishing step. It emits a recovery response, a
public receipt, one offline signature or a verified pair of signatures.
The enrolled installer and the protected release job still enforce their
own checks. Existing nodes do not gain a new authority by installing
this tool.

## Equipment and trust

Follow the [disconnected console precautions](../README.md). Use different
offline devices for the two approval keys. One founder may operate both under the
[founder-led policy](../../../docs/emergency-release.md#founder-led-releases).
Isolate both from the release signing device, repository credentials,
hosting and build machines. Use a separate witness machine. Keep all three private
keys, the encrypted backups and their paper codes off exchange media.
Never put secrets in a command, file name, chat or terminal log. Keep
private equipment disconnected and shut down after each session.

Authenticate the source and Go toolchain independently. Build from this
directory in a full checkout, with the version in `../go.mod`. The local
module replacement uses the parent source for the same approval verifier
and packaging code as the release. Verify both programs independently on
separately controlled machines before use.

```sh
go mod verify
go test -mod=readonly ./...
CGO_ENABLED=0 go build -trimpath -buildvcs=false -mod=readonly -o offline-approval .
```

A remote session or CI is refused. A program cannot verify that a computer
is disconnected, that an actual backup was restored, that an
operator is authorized, or that the clock and source are trustworthy.
Stop if any of those conditions is uncertain.

## Generate and recover each key

1. On one device run `./offline-approval new ed25519 private`.
   On the other run `./offline-approval new slh-dsa private`. Each
   command creates one fresh key, shows a fresh paper code and requires
   re-entry. It writes an encrypted age file and reads it back before
   making the public file. Keep each code separate from its own backups.
   A failure requires a new directory. Never discard a working copy.
2. Transfer only `ed25519.pub` and `slh-dsa.pub` to the witness. Check
   the complete public files independently on their originating devices. Obtain
   the authenticated release `release-key.pub` separately. Run
   `./offline-approval join release-key.pub ed25519.pub slh-dsa.pub pin`.
   Verify both parts of the displayed pin with each originating device.
   Record it and its digest on a separate trusted medium. The digest
   covers the pin line without its newline. Each device must use this
   independently verified pin, never a pin from a candidate download.
3. On the witness run `./offline-approval witness pin exchange recovery.receipt`.
   Keep the witness program running. Transfer a copy of the fresh
   `exchange/challenge` to each device. Restore from the actual backups,
   using the paper codes, and run only the matching command per device.

   ```sh
   ./offline-approval respond pin ed25519 private/ed25519.age exchange
   ./offline-approval respond pin slh-dsa private/slh-dsa.age exchange
   ```

4. Return only the two `.response` files to the original exchange directory
   and press Enter on the witness within 30 minutes. The witness retains
   the original challenge in memory and checks both responses against
   the same pair. On failure start a fresh round. Repeat for the other
   backup copies. Keep the public receipt with the authenticated pin and
   record each recovery time and whether it was self-verified or
   independently observed. No personal account is needed.
   The receipt shows
   possession at a challenge. It cannot establish continuing recovery,
   independence or authorization to dispose of any key.

Follow [the enrollment and migration procedure](../../../docs/emergency-release.md)
only after recovery has been verified and the public pin authenticated.
An unconfigured source tree cannot produce an approvable installer.

## Review a release

Independently authenticate the protected revision, candidate run and
artifact, published history including older tags, release public key and
release time. Confirm the source has already enrolled the exact pin.
Rebuild the pinned sources on clean, separately controlled builders using
the versions and targets in the [release workflow](../../../.github/workflows/release.yml).
Use an authenticated, read-only directory named `rebuilt` with these files.

- The reviewed source copies of `install.sh`, `install.cmd`, `install.ps1`
  and `release-key.pub`, plus the witnessed `recovery.receipt`.
- For each of `linux-amd64`, `linux-arm64`, `darwin-amd64` and
  `darwin-arm64`, the matching `ghost-verify-PLATFORM` executable and
  a `PLATFORM` directory containing that build's `geth` and `ghost-dash`.
- The two rebuilt setup programs named `ghost-setup-windows-amd64.exe`
  and `ghost-setup-windows-arm64.exe`. Windows nodes remain disabled.

Never populate this directory from the proposed release. Use the separate
candidate installer only as the comparison target. The checker recomputes
the archive bytes with fixed headers, the Windows script hashes, pinned
URLs, build number and complete outer script. The issue time comes from
the candidate. Verify it against the run record. Check every asset and
the download inventory independently. Stop on any mismatch, including
an unexplained build difference.

Set `PREVIOUS` to the highest previously published numbered tag, `TAG` to
the exact proposed tag and `COMMIT` to the reviewed full revision. These
are public inputs. Each approval device independently runs the review.

```sh
./offline-approval review pin rebuilt candidate/install.sh "$PREVIOUS" "$TAG" "$COMMIT"
```

Compare the displayed pair fingerprint, tag, time, revision and entire
installer digest through a separate authenticated channel. Only after
approval of this exact release, run the matching command on each device.
The command repeats the review and requires explicit confirmation of the
tag and full digest before reading the paper code.

```sh
./offline-approval approve pin rebuilt candidate/install.sh "$PREVIOUS" "$TAG" "$COMMIT" ed25519 private/ed25519.age ed.sig
./offline-approval approve pin rebuilt candidate/install.sh "$PREVIOUS" "$TAG" "$COMMIT" slh-dsa private/slh-dsa.age slh.sig
```

Return only the signatures. On the witness use the same trusted inputs.

```sh
./offline-approval combine pin rebuilt candidate/install.sh "$PREVIOUS" "$TAG" "$COMMIT" ed.sig slh.sig install.sh.root.sig
```

The result is the raw detached approval. The command rechecks both
signatures and the release public key with the production verifier.
On the disconnected release device, place the public signature pair
beside the approved installer as `install.sh.root.sig`. Then follow the
[offline signing procedure](../../../docs/emergency-release.md#how-a-release-is-cut). A recovery response cannot be used as release approval.
No command here publishes an asset, changes an installed node or
authorizes a downgrade.
