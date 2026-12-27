# Launch readiness evidence

Ghost has no announced launch date. This record tracks the checks for an
experimental source-only launch. Operators do not hold signing keys for the
project. They choose the code they run and check the same public inputs.

1. **Prepare the source.** The founder publishes the code for anyone to
   inspect, build, mirror and run. Check a clean build against the signed
   record. Prepare a reachable first node and check starting difficulty
   using measured solo mining performance. Record the assumptions.
2. **Publish the release.** Announce the frozen source and the start rule
   together. Publish the exact commit, signed build record, checksums and
   peer information before the Bitcoin anchor is known. Repeat the build,
   mining and supply checks on the frozen revision.
3. **Start together.** After the selected Bitcoin block reaches six
   confirmations, compare the node and reference derivations. Publish the
   matching block and inputs so every participant can repeat the checks.
   Block zero has no reward or allocation.
   The founder and everyone else can mine block one on the same terms.

An item is **met** only when its check runs and passes on the commit recorded
under [Results](#results). An item that needs something this repository
cannot hold (a frozen release, the Bitcoin anchor, an announcement) is
**open** until that evidence is added here.

Choosing the launch date is the founder's decision and is not part of this
record.

## Status

| # | Item | Status | Evidence |
|---|---|---|---|
| 1 | Zero genesis balances and conservation across rewards, reveals and escrow | Checked on internal chains, open on the frozen release | `TestSupplyChangesOnlyByRewardAndReveal`, Guard lifecycle |
| 2a | No fake-seal mode in release builds | Met | `TestReleaseHasNoFakeSeals` |
| 2b | No verifier swap in release builds | Met | `TestReleaseBuildInstallsNoVerifier` |
| 2c | No checkpoint override in release builds | Met | `TestReleaseHasNoCheckpointOverride` |
| 3 | Node and reference derive identical block zero from the frozen rule | Open | Needs both outputs and the validated header snapshot |
| 4 | Solo mining through getWork with an existing RandomX miner configured for Ghost | Protocol and adapted miner exercised locally. Open for the frozen release | `TestSoloMiningExternalMiner`, [mining.md](mining.md) |
| 5 | Authenticated reproducible source | Open | Frozen source record and matching clean build required |
| 5a | The one-command installer verifies signatures | Deferred | Retain the approval and refusal tests for any future binary release |
| 5b | A normal downloadable app exists | Deferred | Separate decision required before binary distribution |
| 6 | The outline's pre-launch list is complete | Open | Needs the list checked item by item |
| 7 | The frozen source and announcement were public before the cutoff and before the selected Bitcoin block was known | Open | Needs the frozen release and the announcement |

For a source-only launch, keep items 1 through 7 as gates. Items 5a and
5b apply only to future binary distribution. No volunteer has to sign up,
run a mirror, submit a rebuild or approve the release. Anyone can perform
these checks independently. Publish what was checked and by whom. A local
rebuild does not demonstrate third-party review or decentralization.

"Release build" below means this tree built with the `ghostrelease` tag, the
tag `build/ci.go` builds `geth` with. No release has been frozen yet, so
every check here must be run again on the frozen release's commit, and that
commit recorded under [Results](#results), before the gate closes.

## 1. Genesis supply and mint paths

**Check:** `TestSupplyChangesOnlyByRewardAndReveal` in
`core/genesis_supply_test.go`.

```sh
go test ./core/ -run '^TestSupplyChangesOnlyByRewardAndReveal$' -v
```

The test runs a `core.BlockChain` on the internal network's genesis
(`params/ghost.InternalNetGenesis`, whose `Alloc` is empty) and builds,
seals with RandomX and imports blocks through exported interfaces only. It
reads the total balance of every account from the whole account trie, so an
account the test does not know of still counts. It checks:

- the total balance and the hidden set after the genesis are both zero;
- across empty blocks, an ML-DSA-44 transfer, a commit and a reveal, each
  block changes the total balance by exactly the block reward, plus what a
  reveal credits (its out and its tip), less the base fee burned and the
  value committed into the hidden set;
- the running total always equals everything minted less everything removed;
- after the reveal the hidden set holds what was committed less what the
  reveal took out, and `total_escrow` is zero.

In the code, the places that credit a balance without debiting another
account are the block reward (`consensus/randomx/consensus.go`,
`Finalize`) and the exits from the hidden set and escrow: a reveal's out and
tip (`core/ghostpriv/reveal.go`), the tips of policy reveals and policy
actions (`core/ghostpriv/policy_reveal.go`, `core/ghostpriv/policy_action.go`)
and escrow payments (`core/ghostpriv/escrow.go`, `PayEscrowSlot`), which pay
out of `total_escrow` that a policy reveal filled from the hidden set. All of
these spend value that a commit first removed from public balances.

**Limits.**

- The test runs on the internal network. The historical startup exercise
  checks an empty allocation. Repeat the balance check against the actual
  launch genesis when it can be derived (item 3).
- The test installs the stub reveal verifier, so it runs in a test build,
  not a `ghostrelease` build. The rules it checks are the same in both; only
  the proof check differs.
- This test exercises the block reward and the plain reveal. The Guard
  tests below cover policy transactions and escrow separately.

### Policy actions and escrow

On Linux or macOS, build the verifier library and run the same scenarios
with the test verifier and with the linked verifier and its proof fixture.

```sh
go run build/ci.go ghostverifier
CGO_ENABLED=1 go test -tags ghostproofs -count=1 -v ./core/ghostpriv/lifecycle \
  -run '^Test(RealProofGuardLifecycle|GuardLifecycle.*)$'
```

Check the output for the real proof count. A skipped test supplies no evidence.
At each [Guard checkpoint](../core/ghostpriv/lifecycle/guard_test.go), all
three nodes check the following equality using the canonical blocks and
receipts, the account trie, recovered coins and remaining escrow slots.

    public balances + unspent hidden coins + escrow + burned fees = block rewards

This includes policy reveals, a cancellation that returns value to the hidden
set, disallowed calls that still burn gas and a payment after the hold.
[The calculation](../core/ghostpriv/lifecycle/guard_helper_test.go) derives
the reveal burn from the paid fee and the including block's base fee.
It assumes the internal reward schedule and wallets covering the test coins.
It checks selected states. Other policies and every intermediate state on a
live network are outside this test.

## 2. Authority checks in release builds

### 2a. No fake-seal mode

**Check:** `TestReleaseHasNoFakeSeals` in
`consensus/ethash/fakeseal_release_test.go`, built only with `ghostrelease`.

```sh
go test -tags ghostrelease ./consensus/ethash/ -run '^TestReleaseHasNoFakeSeals$' -v
```

It checks that `FakeSealsAllowed` is false; that no fake mode counts as fake;
that every constructor of a fake engine (`NewFaker`, `NewFakeFailer`,
`NewFakeDelayer`, `NewPoissonFaker`, `NewFullFaker`, `NewTester`, and `New`
with `ModeFake`, `ModeFullFake`, `ModePoissonFake` or `ModeTest`) panics
instead of building one; and that the release remote sealer verifies every
submitted seal. CI runs it (`build/ci-gate.sh`, "Release builds have no
fake seals").

The RandomX engine, which seals every Ghost chain, has no fake or
skip-verification mode at all (`consensus/randomx` holds none).

### 2b. No verifier swap

**Check:** `TestReleaseBuildInstallsNoVerifier` in
`core/ghostpriv/ghostprivtest/install_default_test.go`.

```sh
go run build/ci.go ghostverifier
LIBRARY_PATH=$PWD/build/cache/ghostverifier/release CGO_ENABLED=1 \
  go test -tags ghostrelease ./core/ghostpriv/ghostprivtest/ -run '^TestReleaseBuildInstallsNoVerifier$' -v
```

The first line builds the proof verifier's static library, which a
`ghostrelease` build with cgo links (see [Results](#results)).

It imports the stub verifier package without the test-depth tag and checks
that the active verifier is not the stub and that it rejects the stub proof
of a coin reveal and of a data reveal.

What keeps a release build from swapping the verifier:

- The stub installs itself only under the `ghosttreetest14` tag
  (`core/ghostpriv/ghostprivtest/install.go`), and `geth` links it only under
  that tag (`cmd/geth/ghostprivtest_install.go`).
- `core/ghosttree/depth_refuse.go` stops any build that has both
  `ghostrelease` and `ghosttreetest14`.
- `ghostpriv.SetVerifier` has no caller outside tests and the stub package.

### 2c. No checkpoint override

**Check:** `TestReleaseHasNoCheckpointOverride` in
`eth/ethconfig/checkpoint_release_test.go`, built only with `ghostrelease`.

```sh
LIBRARY_PATH=$PWD/build/cache/ghostverifier/release CGO_ENABLED=1 \
  go test -tags ghostrelease ./eth/ethconfig/ -run '^TestReleaseHasNoCheckpointOverride$' -v
```

This needs the verifier library built by `go run build/ci.go ghostverifier`,
as in 2b.

It checks that `CheckpointsAllowed` is false; that `ethconfig.Config` has no
checkpoint field; that a configuration file naming `SyncFromCheckpoint`,
`Checkpoint` or `CheckpointOracle` is refused, with any value or none; that
the encoded configuration names no checkpoint; that a chain configuration
with a trusted checkpoint or checkpoint oracle is refused (core-geth and
go-ethereum forms); and that no command-line flag in `cmd/utils` or
`cmd/geth` names a checkpoint. CI runs it with the proof verifier's library
linked (`build/ci-gate.sh`, "Release builds have no checkpoint override").

## 3. Reproduce block zero

**Open.** Run the frozen node and the separate reference on the same
validated Bitcoin headers. Publish the source revisions, the headers,
the selected Bitcoin hash and height, and the resulting genesis bytes
and hash. Anyone can repeat the comparison against their own chain.
No launch time is set and there is no launch genesis yet.

### Rehearse the first block

The [node](../eth/ethconfig/mainnet.go) and the comparison command use
[the same rule](../internal/ghostgenesis). Check the rule against the
separate [reference implementation](https://github.com/ghostcoin-core/ghost/blob/main/scripts/derive_genesis.py)
from a reviewed source revision. The example uses Bitcoin blocks 971712
through 971731. Once built, the command only reads the local header file.

```bash
set -euo pipefail
work=$(mktemp -d)
xxd -r -p cmd/ghost-genesis/testdata/historical.headers.hex > "$work/headers"
go run ./cmd/ghost-genesis derive -tl 1792160678 -headers "$work/headers" > "$work/result"
grep -Fx 'bitcoin-height 971726' "$work/result"
grep -Fx 'confirmations 6' "$work/result"
grep -Fx 'genesis-hash d5f2a2f5974b3517c16a6a0a4fb2f95ecf9af0b00c996cc604b572f59969e3a0' "$work/result"
awk '$1 == "genesis-block" {print $2}' "$work/result" | cmp - cmd/ghost-genesis/testdata/historical.genesis.hex
```

The example time has **no launch significance**. The command's `-tl`
argument is for comparison only. The node takes its launch time from
[the frozen source](../params/ghost/mainnet.go). Zero disables mainnet,
including in a release build. A network ID, a JSON genesis file and
developer mode cannot enable it. The draft peer and chain ID is 6777973.
Check it again before the freeze.

### When a launch has been announced and frozen

1. Confirm the notice, frozen revision and [source record](source.md).
   Check a clean rebuild against the signed target digest.
2. Each operator uses their own fully validating Bitcoin mainnet node.
   Export raw 80-byte headers in order from checkpoint height 971712
   through at least the fifth successor of the first block whose median
   time past reaches the announced time. Use the chain with most work.
   A local file cannot establish what the rest of Bitcoin sees.
3. Compare the node and reference outputs, including
   the selected Bitcoin hash and height, Ghost block hash and exact
   encoded block bytes. If the file lacks six confirmations, wait and
   obtain a fresh snapshot. Stop on any disagreement. Apply the
   [reorganization rule](https://github.com/ghostcoin-core/ghost/blob/main/docs/spec/06-consensus-and-emission.md#84-bitcoin-reorganisations)
   if the selected block changes.
4. Keep the agreed header snapshot. Every start requires
   `--ghost.mainnet <snapshot>` and a dedicated `--datadir <directory>`.
   Use the verified executable and confirmed peer addresses via
   `--bootnodes`. Mainnet has no built-in test seeds. The snapshot
   contains only public headers, no accounts or keys. Archive it with
   the frozen source and the launch records. A later chain cannot
   silently replace the genesis in an existing data directory.

The release tests check the unscheduled state, five-confirmation refusal,
manual genesis refusal, the exact profile, the normal verifying RandomX
engine and a disk reopen. `TestMainNetHistoricalStartup` exercises the
historical data inside the test process only.

## 4. Solo mining through getWork

**Check:** `TestSoloMiningExternalMiner` in `eth/solo_mining_test.go`.

```sh
go test ./eth/ -run '^TestSoloMiningExternalMiner$' -v
```

The test starts a node on the internal network with mining on and no local
CPU threads, as `--mine --miner.threads=-1` does, so only an external miner
can seal. Over the node's HTTP RPC, as a separate miner program would, it:

- takes work with `eth_getWork` and checks it is for block 1 and keyed by
  the genesis hash;
- solves it outside the node's sealer with its own RandomX hash loop, using
  the byte order in [mining.md](mining.md);
- checks that a solution for work the node never handed out is refused;
- submits the solution with `eth_submitWork` and sees block 1 on the chain
  with the submitted nonce, paid to the configured mining address.

[mining.md](mining.md) lists what an existing RandomX miner must set for
Ghost: the Argon2 salt `Ghost-RandomX` followed by `0x01`, rebuilding the
cache when the key changes, big-endian nonce and target comparison, and the
full 8-byte nonce space.

**Limits.** This test uses its own hash loop. The separate
[interoperability run](#internal-rehearsal) used a modified build of a named
miner. Repeat both checks with the frozen node and the miner operators
actually intend to run.

## 5. Source distribution

Use the [source verification instructions](source.md). Record the full
commit, archive digest, signed record and matching clean build digest.
Publish the evidence with the release. Mirrors and independent comparisons
can follow as people join. Investigate any disagreement before proceeding.
Existing installer checks remain in place and cannot authorize mainnet.

### 5a. The one-command installer verifies signatures

**Check:** `TestPinVerifierHashesInstalls` in `install/pin_test.go` (Linux).

```sh
go test ./install/ -run '^TestPinVerifierHashesInstalls$' -v
```

The release pins the SHA-256 of each platform's `ghost-verify` in
`install.sh` (`install/pin-verifier-hashes.sh`) before it signs the script.
The test pins a release folder's checkers and checks that each pinned line
holds its own file's hash, that nothing else in the script changes, that the
pinned script installs a signed release on Linux and on a Mac, and that a
checker whose hash is not the one pinned for its platform is refused before
anything runs.

`install.sh` checks the ed25519 signature of everything it downloads with
the pinned `ghost-verify` and the release key (`install/release-key.pub`)
before it unpacks or runs it. The refusals are covered in
`install/install_test.go`: `TestInstallScriptRefusesTamperedArchive`,
`TestInstallScriptRefusesWrongSignature`,
`TestInstallScriptRefusesUntrustedServer`,
`TestInstallScriptRefusesUnpinnedVerifier`,
`TestInstallScriptRefusesUntrustedNewerRelease` and
`TestInstallScriptRefusesTamperedUpdate`.

### 5b. A normal downloadable app

**Deferred.** Any future binary launch requires separate evidence for the
published app, download page and signature or notarisation.

## 6. The outline's pre-launch list

**Open.** A historical rehearsal or a successful CI run cannot set the date.

| Condition | Evidence still needed |
|---|---|
| Open source and mining software | Final source revision, build record, matching clean build (item 5) |
| Experimental status | Keep the warning in the launch notice. Existing public test coins have no value and cannot migrate |
| Source-only distribution | Verify a fresh build and a solo mining run on the frozen source. Installer and app delivery are deferred |
| Solo mining | Record the external miner and result (item 4) |
| No special balances | Verify zero allocation, empty state and issuance on the frozen source (items 1 and 3) |
| Open participation | Publish a reachable peer and solo mining instructions. Record measured capacity, assumptions and the starting difficulty per spec 06 section 4.5 |
| Equal start | Publish both derivations of the Bitcoin anchor and genesis (item 3). No founder allocation or privileged start |
| Public release order | Public records with dates, source IDs and checksums (item 7) |

## 7. Release timing

**Open.** Record when the source, signed record, checksums, peers and
announcement were publicly available. Use the latest of those times as
the publication time. There is no fixed waiting period.
The frozen cutoff must still be in the future at publication. Independently
observe and save the Bitcoin tip then. If the crossing is already known,
the release is late or the clean rebuild disagrees, stop and publish
a new candidate with a future cutoff.

After the cutoff, use the verified source and the raw header snapshot
from item 3. Save the output only on success.

```bash
set -euo pipefail
work=$(mktemp -d)
go run ./cmd/ghost-genesis launch -headers "${HEADERS:?}" > "$work/launch.txt"
cat "$work/launch.txt"
```

Compare the six output lines with the independent reference on the same
snapshot. Across different tips, depths can differ but each must reach
six. The selected height, Bitcoin hash, median, genesis hash and full
genesis bytes must agree. The command uses the compiled cutoff
and refuses an early start. It cannot authenticate a publication time
or establish when Bitcoin miners first knew the block. Keep independent
publication records. Neither the publisher nor this command can select
another genesis for the node.

A repository move does not change block zero. Keep the original Git objects
and signed records with their original repository identity. Verify new
builds under the new identity and compare the chain ID, rules and genesis
before switching. Do not silently substitute a new repository for an old
attestation.

## Results

### Internal rehearsal

On 2026-12-27, the Linux arm64 node built from
`451ddde56d441fd93cac40a3430fd52408873229` had SHA-256
`1ae25d9bc00005918f32a659ae8888a6fe9b191a93bec293def296f301cb3575`.
The checks for items 1, 2a–2c, 4 and 5a passed with Go 1.26.9 and Rust
1.99.1. With the additional test in this change, the three Guard scenarios
passed on three internal nodes with the test verifier and again with eleven
real proofs. The longest scenario includes the 8,640-block hold.
The independent Go and Python implementations produced identical block
bytes on the historical input, SHA-256
`a08b1eeb7ab535957b66408495da5e5b0933f609f829009cb1a4e4803343201c`.
Both ran under the same administration.

A local adaptation of [Alphaminer](https://github.com/unicitynetwork/alpha-miner/tree/45abad9daa477f05359d3a3e17a328157c0ee2e0)
used the [Ghost work format](mining.md), including the RandomX salt,
40-byte input, big-endian comparison and Ghost RPC calls. The node's CPU
sealer was disabled. On internal network 6777971 at difficulty one, three
distinct jobs produced three linked blocks with the configured recipient
and test nonce `0x0102030405060708`. The third block hash was
`6b1569d60ad9e5870464c154a5487c9b6c566ba3b5000d6ac4bbba9f6076e082`.
A second run imported 8,446 locally generated internal blocks. The miner submitted
five more blocks, including the first change of key at height 8,449.
It switched from the genesis hash to the hash at height 8,192 and rebuilt
the RandomX dataset. Both runs used only loopback.

This exercise does not establish support for an unmodified
download, coverage of the whole nonce range, independent operation or
available hash rate.

### Earlier results

Recorded on 2026-11-05 on the tree of commit `45c831497`, whose code is that
of `a3a43d0b8` (the record changes only this file), on linux/arm64 with
Go 1.26.9 and rustc 1.99.1. The commands above were run in order from the
repository root, as one command that stops at the first failure, with the
verifier library built by `go run build/ci.go ghostverifier` before the
release checks that link `core/ghostpriv`:

| Check | Result |
|---|---|
| `TestSupplyChangesOnlyByRewardAndReveal` | PASS (0.79s) |
| `TestReleaseHasNoFakeSeals` | PASS (0.00s) |
| `go run build/ci.go ghostverifier` | Built (`cargo build --release --locked`) |
| `TestReleaseBuildInstallsNoVerifier` | PASS (0.00s) |
| `TestReleaseHasNoCheckpointOverride` | PASS (0.01s) |
| `TestSoloMiningExternalMiner` | PASS (1.05s) |
| `TestPinVerifierHashesInstalls` | PASS (28.40s): linux, darwin and another platform's checker refused |

A `ghostrelease` build with cgo on Linux or macOS links the proof verifier's
static library (`core/ghostpriv/verifier_cgo.go`), and a release build names
only the library, not its folder. So, as CI does (`build/ci-gate.sh`), the
library is built first and the release checks of packages that link
`core/ghostpriv` (2b and 2c) are run with
`LIBRARY_PATH=$PWD/build/cache/ghostverifier/release CGO_ENABLED=1`. An
earlier run on the same code without them stopped at
`TestReleaseBuildInstallsNoVerifier` with `ld: cannot find -lghostverifier`.

With every row passing, items 2a, 2b, 2c and 5a are met on this tree, item 1
is met on this tree and item 4 is met for the getWork protocol, each within
the limits stated in its section. All of them must be run again on the
frozen release's commit.

## Gaps found

- Recheck supply, source reproducibility and the actual mining setup on
  the frozen commit. The internal rehearsal has no launch significance.
- The release checks of packages that link `core/ghostpriv` build only with
  the proof verifier's library on the linker path, so they cannot be run as
  plain `go test -tags ghostrelease` commands; they need the steps in 2b
  (see [Results](#results)). This is how the release build works, not a
  defect, but anyone rerunning this record must follow those steps.
