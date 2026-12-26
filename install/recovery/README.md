# Recovering the offline release signer

This procedure checks an encrypted backup against a previously authenticated
Ed25519 public key. It creates no signing key and grants no release approval.
The offline keys have a [separate approval and recovery procedure](authority/README.md).
The only supported signer input is an age-encrypted, canonical unencrypted
PKCS#8 Ed25519 PEM file. Other encodings require a separate review. Never
send a private key or recovery code through an issue, chat, log or shell
argument.

## Prepare the equipment

Use a trusted disconnected recovery machine and a separate disconnected
witness machine. Start clean, with local consoles, no screen capture,
terminal recording, network, swap, crash dumps or persistent session history.
Use controlled removable media. Never run the recovery program from an
untrusted exchange volume. Go may retain copies of keys and codes in memory.
Power off after use. Remote and CI environment checks are only guardrails.
They cannot establish who controls a device or whether it is disconnected.

Under the [founder-led policy](../../docs/emergency-release.md#founder-led-releases)
one maintainer may operate both machines. The witness machine verifies
responses without receiving private material. On each machine authenticate
the source commit,
the Go toolchain, the age tool and the trusted release public key before use.
On a clean build host, from this directory, use the module's pinned versions.
Compare reproducible builds of the same target on separately controlled
machines before transferring the programs.

```sh
go mod verify
go test -mod=readonly ./...
CGO_ENABLED=0 go build -trimpath -buildvcs=false -mod=readonly -o release-recovery .
```

## Make and check a backup

1. On the recovery machine run `./release-recovery prepare private`.
   Copy the generated code onto paper and re-enter it when prompted. Keep
   the paper separately from the backup media. The fresh directory contains
   a passphrase-encrypted age identity and its public recipient. The program
   reads back the encrypted identity and verifies its recipient. An interrupted
   setup requires a fresh directory. Preserve any previous working backup.
2. Transfer **only** `recipient.txt` to the authorized signer operator.
   Verify the complete file digest over a separate authenticated channel.
   It must contain exactly the one hybrid age recipient created in step 1.
   Any substitution, including extra recipients, would change who can read
   the backup. Stop if the recipient or its provenance is uncertain.
3. On the separate signer host, use age 1.4 to encrypt the
   existing signer directly to that recipient in a fresh private directory.
   Use `age --encrypt --recipients-file recipient.txt --output signer.age "$SIGNER_FILE"`.
   Keep the input in place. Never transfer the unencrypted signer. Transfer
   the complete encrypted file to the recovery machine and store it as
   `private/signer.age` alongside `private/identity.age`. Store independent
   copies securely and repeat the recovery exercise from each actual backup.
4. On the witness device run
   `./release-recovery witness trusted-release.pub exchange`. Use the
   authenticated public key, independent of the input backup. Leave the
   process running. Copy the new exchange directory to separate media.
5. On the disconnected recovery machine, using the backup and paper code,
   run `./release-recovery prove trusted-release.pub private exchange`.
   Compare both displayed public key fingerprints against the prior record.
   The fingerprint hashes the raw 32-byte Ed25519 public key. The only
   response is a signature over a recovery-specific message containing that
   fingerprint and the fresh challenge. The signing key is never exported.
6. Return just the response to the original witness's exchange directory and
   press Enter within 30 minutes. The witness checks its original challenge
   in memory. After a timeout, cancellation or mismatch, investigate and
   repeat with a fresh challenge. Never overwrite an earlier exchange.

Record the time, tool and source fingerprints, public key fingerprint,
challenge digest, outcome and verification mode offline. Follow the
[verification procedure](../../docs/emergency-release.md#independent-verification-without-personal-accounts).
Confirm that the actual backup was restored. A signature alone proves
possession. Confirm retention, availability and separate backup storage before
making any decision about rotation or disposal. A passing check neither
authorizes deleting a copy nor rules out previous exposure.
