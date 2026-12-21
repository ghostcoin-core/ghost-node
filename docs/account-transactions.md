# Account transactions

An account on Ghost is held with a quantum-safe signature from genesis
(spec 09 of the Ghost repository, `docs/spec/09-quantum-safe-accounts.md`).
This node takes the account transaction, a native transaction type of its
own, in blocks and in the transaction pool. This document describes what the
node does; the spec is the authority on the format.

## The type byte

The account transaction is type `0x52`. Spec 09 proposes `0x51`, but `0x51`
is the data reveal in this node (`core/types/tx_ghost_private.go`,
docs/data-commitments.md) and keeps that meaning.

## Encoding

The envelope is the type byte followed by an RLP list of exactly twelve
items (`core/types/tx_ghost_account.go`):

| # | Field | Encoding |
|---|---|---|
| 1 | `chain_id` | integer |
| 2 | `nonce` | integer, 64 bits |
| 3 | `max_priority_fee_per_gas` | integer |
| 4 | `max_fee_per_gas` | integer |
| 5 | `gas_limit` | integer, 64 bits |
| 6 | `to` | 20 bytes, or the empty string for a contract creation |
| 7 | `value` | integer |
| 8 | `data` | bytes |
| 9 | `access_list` | EIP-2930 list |
| 10 | `scheme` | exactly 2 bytes, big-endian |
| 11 | `public_key` | bytes, the scheme's exact length |
| 12 | `signature` | bytes, the scheme's exact length |

Decoding is strict, and nothing is repaired: an envelope is refused for any
other number of items, an integer with a leading zero byte or of more than
256 bits, a non-canonical size, any byte after the list, an unknown scheme or
a key or signature of the wrong length. The transaction hash is
`keccak256(0x52 || rlp(list))`. Receipts of account transactions are typed
receipts with type byte `0x52`. In JSON the transaction carries the fields of
a type `0x02` transaction, without `v`, `r` and `s`, and `scheme`,
`publicKey` and `signature`.

## Schemes

| Scheme | Algorithm | Public key | Signature | Accepted |
|---|---|---|---|---|
| `0x0001` | ML-DSA-44 (FIPS 204, pure mode) | 1,312 bytes | 2,420 bytes | yes |
| `0x0002` | SLH-DSA-SHAKE-128s (FIPS 205, pure mode) | 32 bytes | 7,856 bytes | yes |
| `0x0003` | ML-DSA-44 account with an SLH-DSA rescue key, signed with ML-DSA-44 | 1,344 bytes | 2,420 bytes | until `ML_RESCUE_HEIGHT` |
| `0x0004` | the same account, signed with SLH-DSA-SHAKE-128s | 1,344 bytes | 7,856 bytes | yes |

Scheme `0x0000`, `0x0005` and every other value are refused when the
transaction is decoded, before any signature is verified.

### Rescue-key accounts

Schemes `0x0003` and `0x0004` (spec 09, sections 5.1 to 5.3) are one account
with two keys. Its public key is the 1,312-byte ML-DSA-44 public key followed
by the 32-byte SLH-DSA-SHAKE-128s public key, 1,344 bytes
(`types.GhostRescuePublicKey`). Its address is derived with scheme `0x0003`
for both IDs, `K("ghost/account-address/v1", 0x0003, public_key)`, so a
`0x0003` and a `0x0004` transaction of one key share one nonce and one
balance; `types.GhostAccountAddressOf(0x0004, pk)` returns that address too.
It is not the address of the ML-DSA-44 key alone under `0x0001`.

A `0x0003` signature is verified with ML-DSA-44 under the first 1,312 bytes
of the key, a `0x0004` signature with SLH-DSA-SHAKE-128s under the last 32,
both with the context `ghost/tx/v1`. The scheme is in the signed data, so a
signature of one scheme never verifies under the other, and a `0x0004`
transaction does not depend on the ML-DSA-44 half at all
(`TestGhostRescueTxBlock` moves funds with an ML-DSA-44 half of 1,312 zero
bytes). `types.SignGhostAccountTxRescue` signs `0x0003` with the ML-DSA-44
key and `types.SignGhostAccountTxRescueSLHDSA` signs `0x0004` with the
SLH-DSA key; the keystore and RPC do not sign either.

`ML_RESCUE_HEIGHT` is a consensus parameter, none at genesis
(`ghost.MLRescueHeight`, `ghost.SetMLRescueHeight` and
`ghost.MLRescueSunset` in `params/ghost/accounttx.go`; the upgrade that sets
a network's height is separate work). From that height on a `0x0003`
transaction is refused and `0x0004` stays:

- In a block: `preCheck` of the state transition returns
  `core.ErrGhostAccountSunset` for a `0x0003` message in a block at or above
  the height, so such a block is invalid (`TestGhostRescueSunsetBlock`).
- In the pool: `validateTxBasics` refuses a `0x0003` transaction with
  `core.ErrGhostAccountSunset`, before any signature work, once the next
  block (head + 1) is at or above the height. The reorg step run on every
  new head, reorganisations included, drops every pending and queued
  `0x0003` transaction at that point, those a reorganisation puts back
  included (`TestGhostPoolRescueSunset`).

The signature-verify precompile accepts neither `0x0003` nor `0x0004`.

The key and signature lengths are checked against the scheme before any
signature is verified, when the transaction is decoded and again by the
signer: an ML-DSA-44 key or signature under `0x0002`, or an SLH-DSA key or
signature under `0x0001`, is refused with the length error and never reaches
a verifier (QS-4, `TestGhostAccountTxSLHDSA` and `TestGhostPoolSLHDSA`).

Both schemes come from `github.com/cloudflare/circl` v1.6.5, with the
context string `ghost/tx/v1`:

- ML-DSA-44: package `sign/mldsa/mldsa44`. Signatures are hedged.
- SLH-DSA-SHAKE-128s: package `sign/slhdsa`, parameter set `SHAKE_128s`
  only, pure mode: signing is FIPS 205 algorithm 22 and verification
  algorithm 24, over the 32-byte `sighash` as the message. A signature in
  prehash mode (HashSLH-DSA) or with any other context does not verify.
  `types.SignGhostAccountTxSLHDSA` signs with randomized signatures, and
  refuses a key of any other parameter set.

## Sender and signature

`K(tag, parts...)` is Keccak-256 over one byte holding the tag's length, the
ASCII tag and the parts in order (spec 01, section 2).

```
sender   = first 20 bytes of K("ghost/account-address/v1", scheme, public_key)
unsigned = rlp([chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas,
                gas_limit, to, value, data, access_list, scheme, public_key])
sighash  = K("ghost/account-tx/v1", 0x52, genesis_hash, keccak256(unsigned))
```

The signature is of the transaction's scheme over the 32-byte `sighash`. There is no
public key recovery: the sender is derived from the key the transaction
carries. The key registry of
[key identity and key registration](#key-identity-and-key-registration)
records the key of an account; it never changes how the sender is derived.
The vectors of `TestGhostAccountTxSenderVectors` are
computed independently of the node by the pure Keccak-256 of
`scripts/test_ghost_account_vectors.py`, which also checks them against the
Go test.

The signer is `types.NewGhostAccountSigner(base, genesisHash)`. It handles
type `0x52` itself and passes every other type to the base signer. Its
checks run in order and stop at the first failure: the scheme is accepted,
the key and signature have its lengths, the chain ID is the signer's, the
sender is derived, and the signature is verified last. A signer with a zero
genesis hash refuses every account transaction. Block processing, the chain
makers and the miner use the chain's genesis hash; `core.ApplyTransaction`
does when it is given the chain, and refuses account transactions otherwise.

## Intrinsic gas

```
intrinsic_gas = type 0x02 intrinsic gas
              + 16 * (2 + len(public_key) + len(signature))
              + VERIFY_GAS[scheme]
```

For ML-DSA-44 the extra part is 16 * 3,734 + 3,000 = 62,744 gas, so a plain
transfer takes 83,744 gas. For SLH-DSA-SHAKE-128s it is
16 * (2 + 32 + 7,856) = 126,240 byte gas plus 12,000, 138,240 gas, so a
plain transfer takes 159,240 gas. The rescue schemes take the
`VERIFY_GAS` of the algorithm they verify with: `VERIFY_GAS[0x0003]` is that
of ML-DSA-44 and `VERIFY_GAS[0x0004]` that of SLH-DSA-SHAKE-128s.

| Scheme | Byte gas | `VERIFY_GAS` | Extra part | Plain transfer |
|---|---|---|---|---|
| `0x0001` | 16 * 3,734 = 59,744 | 3,000 | 62,744 | 83,744 |
| `0x0002` | 16 * 7,890 = 126,240 | 12,000 | 138,240 | 159,240 |
| `0x0003` | 16 * 3,766 = 60,256 | 3,000 | 63,256 | 84,256 |
| `0x0004` | 16 * 9,202 = 147,232 | 12,000 | 159,232 | 180,232 |

The extra part is carried as
`core.Message.ExtraIntrinsicGas`, set by `core.TransactionToMessage` and
added where the state transition adds the intrinsic gas. The constants are in
`params/ghost/accounttx.go`.

A scheme whose `VERIFY_GAS` is zero has no transaction accepted (spec 09,
section 13): `core.GhostAccountExtraIntrinsicGas` refuses it.

### Measuring VERIFY_GAS

`VERIFY_GAS = ceil(t_ms * 10,000)` rounded up to the next multiple of 1,000
gas, where `t_ms` is the slowest of at least 1,000 verifications, of valid
and invalid signatures, measured in the work area (spec 09, section 8.2).
`BenchmarkGhostAccountTxVerifySlowest` in `core/types` is that measurement:
2,000 verifications, 1,000 of valid signatures and 1,000 of signatures with
one bit changed, each over a different key and transaction and timed one by
one, the public key decoding included.

| | |
|---|---|
| Scheme | `0x0001`, ML-DSA-44 |
| Machine | linux/arm64 virtual machine, 16 CPUs, implementer `0x61` (Apple silicon) |
| Go | go1.26.9 |
| circl | v1.6.1 |
| Verifications | 2,000 (1,000 valid, 1,000 invalid) |
| Fastest | 0.0448 ms |
| Median | 0.0454 ms |
| Slowest, `t_ms` | 0.2865 ms |
| `ceil(t_ms * 10,000)` | 2,866 |
| `VERIFY_GAS[0x0001]` | **3,000** |

The slowest verification is about six times the median: it is a scheduling
or memory outlier of the machine, which the rule takes on purpose. The value
should be measured again on the slowest machine Ghost means to support before
launch; it is a consensus constant and changes only with a network upgrade.
`BenchmarkGhostAccountTxVerify` measures the typical verification.

`BenchmarkGhostAccountTxSLHDSAVerifySlowest`, beside it, is the same
measurement for SLH-DSA-SHAKE-128s. Signing takes some 0.55 s, so it signs
10 transactions with 10 keys and verifies them in turn: 1,000 verifications
of valid signatures and 1,000 of signatures with one bit changed, a
different bit each time, timed one by one, the public key decoding included.
It was run three times; the table takes the slowest of the 6,000.

| | |
|---|---|
| Scheme | `0x0002`, SLH-DSA-SHAKE-128s |
| Machine | linux/arm64 virtual machine, 16 CPUs, implementer `0x61` (Apple silicon), the machine of the ML-DSA-44 measurement |
| Go | go1.26.9 |
| circl | v1.6.5 |
| Verifications | 3 runs of 2,000 (1,000 valid, 1,000 invalid) |
| Fastest | 0.4565 ms |
| Median | 0.5359, 0.5390 and 0.5372 ms |
| Slowest of each run | 0.9998, 1.1932 and 0.9968 ms |
| Slowest, `t_ms` | 1.1932 ms |
| `ceil(t_ms * 10,000)` | 11,932 |
| `VERIFY_GAS[0x0002]` | **12,000** |

On the same runs ML-DSA-44 verified with a median of 0.046 to 0.048 ms and a
slowest of 0.24 to 0.32 ms, as recorded above: `VERIFY_GAS[0x0001]` stays
3,000.

### Measuring SIGVERIFY_WORD_GAS

The signature-verify precompile at `0x51`
([EVM profile](ghost-evm-profile.md#the-signature-verify-precompile)) charges
`VERIFY_GAS[scheme]` plus `SIGVERIFY_WORD_GAS` for each 32-byte word of the
message. `SIGVERIFY_WORD_GAS = ceil(t_ms * 10,000)`, and at least 1, where
`t_ms` is the slowest of at least 1,000 measured costs of one extra word of
message, of valid and invalid signatures, the same way as `VERIFY_GAS`.
`BenchmarkSignatureVerifyWordGasSlowest` in `core/vm` is that measurement:
for 1,000 valid signatures and 1,000 signatures with one bit changed, each
over a different key, it times the verification of a one-word message and of
a message 1,024 words longer; the cost of one extra word is the difference
divided by 1,024.

| | |
|---|---|
| Scheme | `0x0001`, ML-DSA-44 |
| Machine | linux/arm64 virtual machine, 16 CPUs (the same machine as above) |
| Go | go1.26.9 |
| circl | v1.6.1 |
| Measured costs | 2,000 (1,000 valid, 1,000 invalid) |
| Median | 0.000047 ms per word |
| Slowest, `t_ms` | 0.000398 ms per word |
| `ceil(t_ms * 10,000)` | 4 |
| `SIGVERIFY_WORD_GAS` | **4** |

The value is in `params/ghost/accounttx.go` as `SigVerifyWordGas`, and a test
there keeps it above zero. Like `VERIFY_GAS`, it should be measured again on
the slowest machine Ghost means to support before launch.

## The transaction pool

The legacy pool admits type `0x52` when its chain gives its genesis block
(`core.BlockChain` does): it then wraps its signer with the genesis hash and
lists the type in `Filter` and in the accepted types of its validation. A
pool whose chain gives no genesis block keeps the plain signer and refuses
every account transaction. No pool takes a secp256k1 type (see below).

The cheap checks run before the signature check: the type, the size, the
canonical decoding, the scheme and the lengths, the chain ID, the derived
sender, no code at the sender (EIP-3607), the nonce, the balance and the
intrinsic gas. The signature is verified last, in
`txpool.ValidateTransactionWithState`, and the sender is then cached in the
transaction. A `0x0003` transaction is refused first of all once the next
block is at or above `ML_RESCUE_HEIGHT`, and dropped from the pool at that
head (see [Rescue-key accounts](#rescue-key-accounts)). A rescue
transaction counts as one signature check in the budgets below.

## Bounded signature checks

A signature check costs far more than any other check of a transaction, so
the node bounds them (spec 09, sections 8.3 and 8.4): a peer or an RPC client
sending transactions with invalid signatures cannot make the node verify more
than it can afford.

### Order of the checks

The cheap checks of the pool, above, run first: the stateless ones in
`txpool.ValidateTransaction`, then the state checks under the pool lock. A
transaction that fails one is refused before it takes a slot of the
signature queue, and its signature is never verified. Only then is the
signature verified, on the verifier's workers and outside the pool lock; the
sender is cached in the transaction, so adding it to the pool afterwards does
not verify it again.

### The verifier

`txpool.SigVerifier` (`core/txpool/sigcheck.go`) verifies the signatures of
the legacy pool on a fixed number of workers, from a bounded queue. The queue
is split: 3 slots in 4 are for transactions from peers, 1 in 4 for
transactions submitted locally by RPC (the pool's local transactions). A
slot is held while the check waits or runs. When a transaction finds its
share full:

- from a peer, it is dropped unverified;
- from RPC, the submission fails with the error `signature queue busy`,
  JSON-RPC code `-32005`.

A batch that already has checks of its own in the queue waits for one of them
to free a slot instead; it drops a transaction only when the share is full
without it.

A signature that fails is kept in a bounded cache of recent failures, keyed
by the signature hash and the public key, and the signature itself: the same
failing transaction is refused from the cache, not verified again. The
signature is part of the key because ML-DSA signatures are hedged: another
signature of the same key over the same hash may be valid, and is verified.

### Budgets

Each peer has a budget of account transactions it may have verified per
second, a token bucket refilled every second (`eth/handler.go`). A
transaction beyond it is dropped unverified, and an announcement is fetched
only for as many unknown account transactions as the budget has left. A
transaction already in the pool costs nothing. A transaction from a peer the
node cannot identify is dropped before it takes a slot.

RPC has two budgets, token buckets refilled every second as well
(`internal/ethapi/api.go`): one for each source, and one for all sources
together. A source is the client's IP address without its port, so new
connections from one address share one budget, and an IPv6 address counts
by its /64 (`rpcSource` in `internal/ethapi/ghostlimit.go`). A request from
a loopback address that carries `X-Forwarded-For` came through a proxy on
the same computer, such as the Tailscale Funnel a public node is published
with (which sets the header to the client's address), and its source is the
header's last address; the header of any other caller is ignored. A
transaction first passes the checks the pool would refuse it by that need
neither state nor its signature (chain ID, fee cap against tip, gas against
the head's limit and the least intrinsic gas, a commit's data and value),
and only then takes a check of the budgets, so junk the pool would refuse
spends none. A submission beyond either budget fails with the error
`signature budget exceeded`, JSON-RPC code `-32005`, before it reaches the
pool. A source whose own budget is used up takes nothing of the overall
one, so one source cannot use it up.

### Peers

A peer that sends a transaction whose signature fails, verified or found in
the failure cache, is disconnected. A transaction refused by the state, a
stale nonce or a balance already spent, is not held against the peer.

### The bounds and their measurement

The bounds are node settings, not consensus constants, in
`params/ghost/accounttx.go`. None is zero (`TestSignatureLimitsAreSet`).
They are derived from the slower of the two schemes' slowest verification,
recorded above for `VERIFY_GAS`: SLH-DSA-SHAKE-128s, slowest 1.1932 ms
(`BenchmarkGhostAccountTxSLHDSAVerifySlowest`, 6,000 verifications on the
linux/arm64 machine of 16 CPUs; median 0.537 ms), against 0.2865 ms for
ML-DSA-44. Any transaction may carry the dearer scheme, so every slot of the
queue is paid at that cost:

| Constant | Value | Derivation |
|---|---|---|
| `SigVerifyWorkers` | 4 | a quarter of the 16 CPUs, leaving the rest to block processing and the network: 4 / 1.1932 ms = 3,352 verifications per second at worst, 7,449 at the SLH-DSA median, 88,105 at the ML-DSA-44 median |
| `SigVerifyQueue` | 256 | the last check of a full queue waits 256 × 1.1932 ms / 4 = 76.4 ms at worst, 34.4 ms at the SLH-DSA median; 192 slots for peers, 64 for RPC |
| `SigPeerBudget` | 50 per second | the peers' 3 quarters of the workers, 2,514 per second at worst, over the default 50 peers is 50.3, rounded down |
| `SigRPCBudget` | 800 per second | the RPC quarter of the workers, 838 per second at worst, rounded down |
| `SigRPCConnBudget` | 80 per second | a tenth of the RPC budget, so that one source cannot take it all |
| `SigFailureCacheSize` | 4,096 | entries of 96 bytes, well under 1 MiB; a peer that sends a failure is disconnected, so the cache serves the same failure sent again by other peers |

`TestSignatureLimitsAreSet` checks the peer and RPC budgets against the
dearest scheme's `VERIFY_GAS`, which bounds its slowest verification from
above. An SLH-DSA transaction carries 7,890 bytes of scheme, key and
signature; a plain transfer is some 8 KB, far under the pool's cap of
128 KiB a transaction (`TestGhostPoolSLHDSA`).

The values should be measured again on the slowest machine Ghost means to
support before launch, as `VERIFY_GAS` is. `TestSignatureFloodStaysWithinWorkers`
floods the pool from 24 peers at once and checks that no more signatures are
verified at once than there are workers, that a transaction beyond the
peers' share is dropped unverified, and that none is verified twice.

## Proof-carrying transactions

A frozen policy checks a proof of KNOW_PREIMAGE_v1 by calling the statement
checker at `0x61` ([ghost-evm-profile.md](ghost-evm-profile.md#the-statement-checker);
spec 10, sections 9.3 and 15). Its input, the statement, `y`, the context and
the proof field, is 948,321 bytes, far over the pool's cap of 128 KiB
(`TX_MAX_BYTES`, spec 09, section 8.3). The pool takes such a transaction in
a size class of its own, verifies its proof once, and bounds the work a peer
or a flood can cause. Block processing is not affected: the checker runs
inside the EVM and verifies whatever the calling frame passes.

### The class

A proof-carrying transaction is an account transaction (type `0x52`) whose
`to` is a frozen policy created before the next block
(`ghost.IsCallablePolicy` against the pool's head state at the next block
number) and whose data is at least 948,321 bytes. By convention the **last**
948,321 bytes of the data are the checker input; the bytes before them are
the policy's own calldata (a selector and anything else). The pool builds
the binding itself, with the transaction's `to` as the policy and the chain
id and genesis hash of this chain: a proof made for another policy, one the
policy forwards to for example, is not admitted to the pool.

Every other account transaction keeps the cap of 128 KiB unchanged.

### Order of the checks

1. **Size** (`txpool.ValidateTransaction`, `txpool.CheckProofTxSize`). Up to
   128 KiB a transaction is ordinary. Above `ProofTxMaxBytes` (1 MiB) it is
   dropped unread with `txpool.ErrProofTxOversized` (an
   `ErrOversizedData`), and from a peer it counts as one failed check.
   Between the two it passes provisionally when its data has room for the
   checker input and it has a `to`, and is refused with `ErrOversizedData`
   otherwise.
2. The other cheap checks and the **state checks** of the pool, under the
   pool lock: the nonce and the balance, then the class itself
   (`txpool.CheckProofTxState`): a `to` that is not a frozen policy created
   before the next block is refused with `ErrOversizedData`, a state failure
   that is not held against the peer. Then the cap: the pool holds at most
   `ProofTxMaxHeld` (4) proof-carrying transactions, at most one per sender
   account (a replacement at the same nonce takes the place of the one it
   replaces); past it a transaction is refused with `txpool.ErrProofHeldCap`.
   A held one with a nonce gap gives way to one that can be mined: the
   sender's own gapped one to its executable one at another nonce, and at
   the cap the oldest gapped one of another sender, removed once the new one
   is added. A gapped newcomer never takes a place, so four gapped
   transactions cannot keep the class shut.
3. The **signature**, on the pool's `SigVerifier`, as for any account
   transaction: it is the cheaper check, so it goes first.
4. The **checker input** (`txpool.ProofGate`): its statement code must be
   `0x06`. A wrong one fails without a verification.
5. The **proof**, on the gate's check slots, through the active verifier.

A transaction that fails step 4 or 5 is refused with
`txpool.ErrProofFailed` and its hash remembered: it is refused again with
`txpool.ErrProofRejectedBefore`, from any peer or RPC and at any head,
without a check. A transaction whose proof passed is never verified again:
its public inputs (the chain, the genesis hash, the policy `to`, `y` and the
context) do not depend on the state. Only the ordinary state checks apply to
a held one (the nonce, the balance, the policy still being callable): when
`to` stops being a callable policy after a reorganisation, the transaction
is dropped. A transaction a reorganisation puts back is taken again only if
the gate passed its proof before.

A node whose verifier has no proof system for the statement, which is the
linked verifier today, refuses every proof-carrying transaction with
`txpool.ErrProofUnsupported`, charged to nobody and not remembered; the
checker answers 0 to every proof on such a node.

### Budgets and peers

The gate (`core/txpool/proofcheck.go`) runs at most `ProofCheckSlots` (2)
verifications at once, one slot open to peers and one kept for local RPC,
and `ProofChecksPerHead` (16) in all per chain head, of which
`ProofRPCChecksPerHead` (4) are kept for local RPC: the peers together start
at most 12. One sender account takes at most `ProofSenderChecksPerHead` (2)
of a head, and a sender whose proof failed gets no check for the next
`ProofSenderBarBlocks` (32) blocks, even for a valid proof. A flood of
garbage proofs so costs one verification per funded account, and no one
sender, peer or origin can use up a head's checks. A transaction that
finds its slot taken or the checks open to it used up is dropped unverified
with a busy error (`statement proof checks busy`, `sender statement proof
checks used up` or `sender statement proof checks barred after a failed
proof`, JSON-RPC code `-32005`), no fault of the peer. It remembers
`ProofRejectedMemory` (4,096) hashes of failed proofs, the oldest forgotten
first, and as many senders.

Each peer may deliver `ProofPeerBudget` (4) proof-carrying transactions per
head, refilled when the head moves (`eth/handler.go`); past it they are
dropped unverified with `peer statement proof budget used up`. Each also
takes one check of the peer's signature budget. A peer whose proof checks
fail `ProofFailLimit` (3) times, at any heads, an oversized delivery and a
proof refused before counting as one each, is disconnected, as for a failed
signature: failures are not forgiven when the head moves. A state failure,
a busy check, a used-up budget, a barred sender and a node that cannot
verify the statement are not held against it. A peer's record outlives a
disconnect, so a peer that reconnects has neither its failures back nor, at
the same head, its budget.

The bounds are node settings in `params/ghost/proofadmit.go`:

| Constant | Value | Why |
|---|---|---|
| `AccountTxMaxBytes` | 131,072 | `TX_MAX_BYTES`, the pool's cap of every other account transaction |
| `ProofTxMaxBytes` | 1,572,864 | the checker input and room for the key, the signature, the selector and other calldata |
| `ProofTxMaxHeld` | 4 | at most 4 MiB of proof-carrying transactions held, one per sender |
| `ProofPeerBudget` | 4 per head | as the reveal pool's `PeerRevealsPerBlock` |
| `ProofFailLimit` | 3, kept across heads | as the reveal pool's `PeerMaxFailedProofs` |
| `ProofCheckSlots` | 2 | one for peers, one for RPC |
| `ProofChecksPerHead` | 16 | about 43 ms a verification at the 430,000 gas of `PREIMAGE_VERIFY_GAS`, so under 0.7 s a head whatever the flood |
| `ProofRPCChecksPerHead` | 4 | the checks of a head peers cannot take |
| `ProofSenderChecksPerHead` | 2 | a transaction and one replacement per sender and head |
| `ProofSenderBarBlocks` | 32 | a garbage proof costs its sender's checks for 32 blocks |
| `ProofRejectedMemory` | 4,096 | as the reveal pool's memory of refused hashes; 32-byte hashes with their first refusal |

A proof-carrying transaction is announced, never broadcast whole, as any
transaction above 4 KiB. The serving handler's 2 MiB reply limit lets one
of them follow just under 2 MiB of others, some 3 MiB, well under the
message cap of 10 MiB.

`TestProofTxClassAndSizeBounds`, `TestProofGateBudgetAndSlots`,
`TestProofGateFailedHashRefusedWithoutCheck`,
`TestProofGateFloodStaysInCheckSlots` and
`TestProofGateSharesOfSendersAndPeers` (`core/txpool`) check the class and
the gate; the `TestLegacyPool...ProofTx...` tests (`core/txpool/legacypool`)
the pool, and `TestHandlerDropsPeerAtProofFailLimit` (`eth`) the peers.

## Signatures in a block

A block's signatures are checked only after its seal and header checks pass
(spec 09, section 8.3, item 7). On import (`core/blockchain.go`), the sender
recovery of a block, which verifies the signatures of its account
transactions, starts only once the engine's result for the block's header,
the seal check included, came back clean; a block whose header fails has
none of its signatures verified. The signatures of a block are verified in
parallel on the workers of `core.SenderCacher`, one per CPU, with the
block's own signer bound to the chain's genesis, and the senders are cached
in the transactions, so executing the block does not verify them again.
`TestBlockSignaturesVerifiedOnlyAfterSeal` holds the header results back and
checks that no signature is verified before a block's result, that the
signatures of a block whose header passed are, and that none of a block
whose seal failed is.

## Key identity and key registration

The key identity of an account is the 32-byte name of the public key it
signs with, `K("ghost/account-key/v1", scheme, public_key)`, with scheme
`0x0004` taken as `0x0003` as for the address, so the two halves of a
rescue-key account have one identity (`types.GhostAccountKeyIdentityOf`).

The node records it in the storage of the key registry account
`0x67686f737400000000000000000000000000000b`
(`types.GhostKeyRegistryAccount`), at the key
`K("ghost/key-registry/v1", account)` (`types.GhostKeyRegistryKey`); "the key
identity read from state" is that word (`types.GhostRecordedKeyIdentity`).
It is zero until the account registers its key. The registry holds no code
and no balance and gets nonce 1 when first written; only the node's own
rules write its storage.

Registration also records the scheme. For an ML-DSA-44 key the node
stores the first 32 bytes of the ML-DSA public key hash (`tr[0..32]`) at
`types.GhostMLDSAKeyHashKey(account)`. This separate word is the identity
that the public-root proof checks. Account transactions with their own
signature still use the tagged identity above.

A key registration is an account transaction (type `0x52`, with its raw
signature) to the registry with no value and no data. It runs no code: it
takes the account's nonce and its gas, and records the identity of the key
that signed it, in state for every later transaction of the same block and
of the blocks after it. Any other transaction to the registry, one that is
not an account transaction or that sends value or data, is refused with
`core.ErrGhostKeyRegistration`, and the block that holds it is invalid. Once
an identity is recorded, an account transaction whose key identity is not
the recorded one is refused with `core.ErrGhostAccountKeyIdentity`. An
account that never registers changes no state it did not change before.

## Public root and binding transactions

A public root lets one root proof stand in for the signatures of the
binding transactions of its block (`core/types/tx_ghost_public_root.go`,
`core/ghostpriv/publicroot.go`, `core/state_processor.go`). An account
transaction with its raw signature (type `0x52`) stays valid and unchanged
beside them.

### The binding transaction

A binding transaction, the public transaction of the root, is type `0x57`:
the type byte followed by an RLP list of exactly eleven items, the fields of
an account transaction with the 84-byte binding in place of the public key
and the signature: `chain_id`, `nonce`, `max_priority_fee_per_gas`,
`max_fee_per_gas`, `gas_limit`, `to`, `value`, `data`, `access_list`,
`scheme` (2 bytes) and `binding` (84 bytes). Decoding is as strict as for
type `0x52`; an unknown scheme is refused. Its hash is
`keccak256(0x57 || rlp(list))`, the binding included. A binding is

    account (20) | ML-DSA key hash (32) | transaction hash (32)

where the transaction hash, what the account's key signs and the root
proves, covers every field but the binding:

```
unbound = rlp([chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas,
               gas_limit, to, value, data, access_list, scheme])
tx_hash = K("ghost/binding-tx/v1", 0x57, genesis_hash, keccak256(unbound))
```

(`types.GhostBindingTx.TxHash`). No signer gives a binding transaction a
sender: `types.Sender` refuses it with `types.ErrGhostBindingSender`. Its
sender is the account of its binding, proved by the public root of its
block. Its receipt is a typed receipt of type `0x57`, and in JSON it carries
the fields of an account transaction with `binding` in place of `publicKey`
and `signature`.

### The public root

A public root is type `0x56`, `0x56 || payload`, with hash
`keccak256(0x56 || payload)`. The payload is a fixed layout, not RLP:

| Offset | Length | Field |
|---|---|---|
| 0 | 2 | version, `0x0001` |
| 2 | 8 | chain id |
| 10 | 2 | count, at least 1 |
| 12 | 1,638,400 | root proof, then zeros |
| 1,638,412 | 84 * count | the bindings, in block order |

The envelope is 1,638,413 + 84 * count bytes. Like the reveals and the
bundle it has no sender, nonce or signature (`types.ErrNoSender`).

The node builds the root's public inputs itself, from the binding
transactions of the block that follow the root, in block order, on the
state at the root. For each it uses the account, the registered ML-DSA key
hash from `types.GhostRecordedMLDSAKeyHash` and the recomputed transaction hash
(`ghostpriv.NodeBinding`). Nothing is taken from the proof or from the
root. Then:

- the contents digest `K("ghost/public-root-contents/v1", b_1 || ... || b_n)`
  over those 84-byte bindings;
- the root binding `K("ghost/public-root-binding/v1", fields)` over 77
  bytes: chain id (8), root version `0x0001` (2), domain (32, the genesis
  block hash), purpose `0x09` (public root), the count (2) and the contents
  digest (32).

Neither tag is a reveal's or a bundle's. The root proves the signatures
only: every state-dependent check of a binding transaction still runs at its
execution. The verifier is found as for a bundle, and no verifier but the
stub verifies a public root yet
([private transactions](private-transactions.md#proof-verifier)).

### Block rules

A block holds at most one public root, before every binding transaction it
proves. The root's checks run in this order, and any failure makes the
block invalid:

1. no second public root in the block (`ErrPublicRootRepeated`);
2. shape: type `0x56`, a count of at least 1 and the exact length of that
   count (`ErrPublicRootLength`), version 1 (`ErrPublicRootVersion`);
3. the chain id is this chain's (`ErrPublicRootChainID`);
4. the count is that of the block's binding transactions after the root
   (`ErrPublicRootCount`);
5. each binding the root lists is the node's binding of the block's binding
   transaction at that place (`ErrPublicRootBinding`);
6. the active verifier verifies public roots (`ErrPublicRootUnsupported`)
   and accepts the proof for the inputs the node built
   (`ErrPublicRootProof`).

Each binding transaction is then checked when the block reaches it, and any
failure makes the block invalid too:

1. a public root before it in the block (`ErrPublicRootMissing`) that
   lists a binding for it (`ErrPublicRootCount`);
2. a known scheme and integer fields of at most 256 bits;
3. the chain id is this chain's (`types.ErrInvalidChainId`);
4. the binding carries the registered ML-DSA key hash
   (`ErrPublicKeyIdentity`). The declared scheme must match the recorded
   ML-DSA scheme and remain eligible at the current block
   (`ErrPublicKeyScheme`). Under `ghostpriv.CheckBindingForBlock`,
   an account must register its key before it sends a binding transaction.
5. the binding's transaction hash is the one the node computes
   (`ErrPublicRootBinding`);
6. the node's binding is the next one the root proved
   (`ErrPublicRootBinding`);
7. then it runs as an account transaction from the binding's account, with
   every check of one: nonce, balance, no code at the sender, the fee caps
   and the gas.

At the end of the block a root that lists more bindings than the block
applied makes it invalid (`ErrPublicRootCount`). The errors are those of
`core/ghostpriv`.

### Gas

The public root takes no gas from the block gas pool and changes no state:
its receipt is of type `0x56`, status 1, with no gas and no logs. Each
binding transaction pays its own gas: the intrinsic gas of an account
transaction of its scheme, as if it carried the scheme's public key and
signature, `type 0x02 intrinsic gas + 16 * (2 + len(public_key) +
len(signature)) + VERIFY_GAS[scheme]`
([intrinsic gas](#intrinsic-gas)). A plain transfer of a binding transaction
of scheme `0x0001` takes 83,744 gas, as one of type `0x52`. A scheme whose
`VERIFY_GAS` is zero has no binding transaction accepted.

### Admission

No pool takes a public root or a binding transaction: the transaction pool
takes type `0x52` only and the reveal pool the reveals, so types `0x56` and
`0x57` are refused with `core.ErrTxTypeNotSupported`, from RPC and from
peers alike, and the miner builds neither. `types.CheckTxType` takes both,
so a block that carries them is processed: the state processor and the
chain maker of the tests (`core/chain_makers.go`) apply them.

The [root verification time](private-transactions.md#root-verification-time)
measurement covers private bundle roots. Public root timing remains open.

## Block gas limit and message size

The consensus maximum block gas limit is 30,000,000 gas, `MaxBlockGasLimit`
in `params/ghost/gaslimit.go`. Spec 09, section 8.4, asks for a limit under
41,943,040 (10 MiB at 4 gas per zero calldata byte) minus the header and RLP
overhead; 30,000,000 is also the default gas limit of the internal network.

- The Ghost engine (`consensus/randomx`) refuses a header whose gas limit is
  above it (`TestGasLimitAboveConsensusMaximumRejected`), whatever the step
  from its parent. The older engines keep their own rule.
- The miner clamps its target gas ceiling to it when it prepares a block
  (`miner/worker.go`), so a block it builds never votes the limit above it,
  whatever `--miner.gaslimit` asks for (`TestMinerNeverVotesAboveMaxGasLimit`).

QS-9 (`TestMaxBlockFitsMessageCap`, `eth/protocols/eth`) builds the block
with the most bytes at that limit: a zero calldata byte costs 4 gas, less per
byte than any other part of a transaction, and each transaction costs 83,744
gas of overhead for some 3,800 bytes, so the most bytes come from one account
transaction whose calldata is all zeros and fills the block. It checks every
message that carries the block, and the pooled transactions reply, against
the message cap of 10 MiB (10,485,760 bytes). Measured sizes:

| Message | Bytes | Under the cap by |
|---|---|---|
| The block: 30,000,000 gas used, 7,479,064 calldata bytes | 7,483,375 | |
| New block message, the largest total difficulty a peer accepts (100 bits) | 7,483,393 | 3,002,367 |
| Block bodies response, the largest body alone | 7,482,880 | 3,002,880 |
| Block bodies response, the largest body after one of 2 MiB less one byte | 9,580,031 | 905,729 |
| Pooled transactions reply, transactions of 128 KiB, the largest the pool takes | 2,097,233 | 8,388,527 |

The serving handler stops adding bodies or transactions to a reply once it
holds 2 MiB, so its largest reply is the largest item after just under
2 MiB: the second bodies response above. Any larger block gas limit narrows
the 905,729-byte margin by a quarter byte per gas.

## Node records

A quantum-safe node record (spec 09, section 10.3) is
`rlp([seq, scheme, public_key, ip, tcp_port, udp_port, fork_id, signature])`,
signed by the node's ML-DSA-44 key over
`K("ghost/node-record/v1", rlp of the fields before the signature)`; its node
ID is the `p2p/qsconn` node ID of its scheme and public key. The type, its
decoding and its verification are `enode.QSRecord` (`p2p/enode/qsrecord.go`);
the signing is `qsconn.Identity.SignRecord` (`p2p/qsconn/record.go`). It is
a type of its own next to the secp256k1 ENR of `p2p/enr`, and neither turns
into the other.

A record over 4,096 bytes (`QSRecordMaxSize`) is dropped before it is
decoded; one with an unknown scheme, a public key or signature of the wrong
length, or an IP of neither 4 nor 16 bytes is dropped before its signature
is verified; one whose signature fails is dropped (`TestQSRecordDropped`).

`enode.QSRecordCache` holds verified records, one per node ID, the one of
the highest `seq`, and is the only place records are handed out from, so a
node never relays one that has not verified. A record is verified once
(`TestQSRecordCacheVerifiesOnce`):

- a record whose node ID and `seq` are cached is answered from the cache,
  whatever its signature bytes; an older `seq` is dropped unverified;
- copies of the same record that arrive while it is verified wait for that
  verification;
- a record whose signature failed is remembered by the hash of its encoding,
  in a bounded memory as large as the cache, and refused without verifying
  it again.

The cache drops its least recently used record when full, and verifies a
bounded number of records per second over all sources, a token bucket
refilled every second; a record beyond it is dropped unverified and not
cached (`TestQSRecordCacheBounds`). The limits are node settings in
`p2p/enode/qsrecord.go` (`TestQSRecordCacheLimitsAreSet`):

| Constant | Value | Derivation |
|---|---|---|
| `QSRecordCacheSize` | 4,096 records | 18.0 MB of heap measured for a full cache (`BenchmarkQSRecordCacheMemory`: 17,976,888 bytes, some 4,390 bytes for each record of 3,764 encoded bytes) |
| `QSRecordVerifyRate` | 100 per second | one verification measured at 0.053 ms (`BenchmarkQSRecordVerify`); over 2,000 verifications the median was 0.049 ms and the slowest 0.565 ms, so the budget costs at most 57 ms of one CPU a second, under 6%, and 5 ms at the median |

Measured on the linux/arm64 machine of 16 CPUs used for the signature bounds
above; they should be measured again on the slowest machine Ghost means to
support before launch.

A record is fetched over the authenticated TCP transport, `p2p/qsconn`, and
never over UDP (`p2p/qsrecordfetch.go`). The fetching side dials the IP of
the endpoint that answered its discovery ping at the same port number over
TCP, runs the qsconn handshake for the node ID it asks about, and sends a
record request naming that ID, the first and only message of the
connection. The answering side answers it from `enode.QSRecordCache.Get`
for the asked ID only: one encoded record, or an empty answer when the
cache holds none, so it never hands out a record that has not verified
(`TestQSRecordFetchAnswersFromCacheOnly`). Its own record is signed from
the local node and put in the cache before it is answered. The connection
then closes and never becomes a peer. A server opens its UDP socket on its
TCP listener's port when `DiscAddr` is empty; a node that cannot be reached
this way is not verified, and so not added.

The fetching side accepts a record only when it decodes and verifies through
the record cache, is of the node ID asked for, and its IP and UDP port are
the endpoint that answered the ping (`TestQSRecordVerifierChecksIDAndEndpoint`);
the ID and endpoint are checked before the signature, so a record of
another node never enters the cache. The fetch is bounded by node settings
in `p2p/enode/qsrecord.go`, beside the cache limits
(`TestQSRecordFetchBoundsAnswerAndSource`):

| Constant | Value | What it bounds |
|---|---|---|
| `QSRecordMaxSize` | 4,096 bytes | an answer; a larger frame is refused from its header, before it is read |
| `QSRecordFetchRate`, `QSRecordFetchBurst` | 1 a second, burst 5 | record requests answered for one source IP address, a token bucket; a request over it is closed without an answer. An IPv4 address and its IPv4-mapped IPv6 form share one bucket |
| `QSRecordFetchSources` | 1,024 | source addresses with a bucket, the least recently seen dropped first |
| `QSRecordFetchPerConn` | 1 | record requests answered on one connection; the connection closes after the answer |

An answer costs the answering side no record verification. The bucket is
charged once the qsconn handshake is done, as the request is only known
then; the handshake itself is bounded like that of any accepted connection,
by the pending connection slots of the listener and, for an Internet
address, the one connection per 30 seconds of the inbound throttle.

## Peer discovery

`p2p/qsdisc` finds peers by node ID over UDP (spec 09, section 10.3). It is
built on `qsconn.NodeID` and `enode.QSRecord` alone, with no secp256k1 key
and nothing of the old discovery. Four packets, one type byte and an RLP
body: ping and pong, findnode and neighbors. A ping and a findnode each
carry a random 16-byte token that the pong or neighbors answer echoes. They
carry node IDs and UDP endpoints only, never a record or a
signature, so nothing in them is trusted on its own:

- A packet over 1,280 bytes is dropped before it is decoded, and a neighbors
  packet of more than 16 entries is refused.
- An endpoint is proven when it answers a ping we sent with a pong carrying
  our token, from the same address; a pong is accepted only for a pending
  ping to that address with that token. A node answers a findnode only from
  a proven endpoint, and sends an unproven one nothing larger than its
  request: a ping gets a pong of the same size, and a ping back to prove it.
- Every pong carries a 16-byte cookie for the endpoint and node ID of the
  ping it answers: a keyed hash of the endpoint, the ID and a 6-hour period
  under a secret of the node. It is accepted in its period and the next, so
  it expires at most 12 hours after it was given, with the proof, and the
  requester fetches a new one after 3 hours. The endpoint puts it in its
  later pings and findnodes to the node. A pong gives a cookie only when it
  answers our ping with our token, and it is kept with the endpoint and
  with the table node.
- A findnode is answered only when it carries the cookie the node gave that
  endpoint and ID and the cookie has not expired; any other findnode is
  dropped before it is charged or answered. A proven endpoint alone is not
  enough: a findnode forged from a proven peer's address cannot carry the
  peer's cookie, so it cannot make the node send the peer neighbors packets
  it did not ask for. A neighbors answer is also never larger than twice
  the findnode it answers (`MaxAmplification`); it holds fewer nodes when a
  full one would be larger. A findnode is padded to 640 bytes
  (`FindnodeSize`) so that a full answer of 16 IPv6 endpoints, 921 bytes,
  fits.
- Every ping and findnode of a source IP is charged to its one token bucket,
  whatever its port and cookie, so one source IP gets at most 10 requests a
  second with a burst of 20 however it mixes them. The last 10 packets of
  the bucket (`CookieReserve`) are taken only by a request with the right
  cookie, which packets forged from the address do not carry, so they
  cannot use up the allowance of the peer's live checks of the node and so
  cannot make the peer evict it.
- A neighbors answer completes a lookup's findnode only when it echoes that
  findnode's token and comes from the endpoint asked; a forged answer,
  empty or not, is ignored and the findnode stays pending for the real one.
- A node trusts an endpoint for an ID only after it has proven the endpoint
  (its pong names that ID) and the `RecordVerifier` has fetched the ID's
  record from it and verified it. The record is accepted only when it is of
  the ID asked for and its IP and UDP port are the endpoint that answered;
  anything else is refused, never guessed at. A ping from an unknown ID and
  every entry of a neighbors answer go through this before they enter the
  table, a lookup result or an answer. The real verifier fetches the record
  over qsconn and passes it through `enode.QSRecordCache`, so the signature
  budget is still the 100 verifications a second of `QSRecordVerifyRate`.
- A verification in progress, the one-minute wait between two
  verifications and a failed verification are all kept per node ID and
  endpoint, not per ID alone. Anyone can claim any ID at their own
  endpoint, so a peer that claims an honest ID there and fails cannot hold
  up, or get refused, the honest node at its own endpoint. This does not
  widen the budget: each start still takes one of the at most 8 running
  verifications and one of the at most 1,024 starts a minute, over all IDs
  and endpoints, and the record cache still verifies at most 100
  signatures a second. A failed verification is remembered for 10 minutes,
  so a fetch that failed for a passing reason does not keep an honest peer
  out for longer.
- The verification budgets are also kept per source, an IPv4 /24, an IPv6
  /48 or one LAN address, so that a few hosts cannot use them up. A start
  is charged only once the endpoint has answered our ping and the record
  fetch opens its connection. At most 64 of the 1,024 starts a minute are
  at endpoints of one source, and at most 768 are ones that remote peers
  triggered, so the other 256 stay for the node's own lookups. At most 2 of
  the 8 running verifications are at endpoints of one source, so hosts that
  never finish the connection need four sources to hold every slot. One
  address pinging with a fresh random ID each time and answering the ping
  back makes the node start at most 64 verifications a minute for it and
  does not stop the node's own lookups (`TestVerifyStartBudgets`,
  `TestVerifySlotsPerSource`, `TestRandomIDPingsKeepLookups`).
- A verification a peer triggers while all 8 slots are busy is queued, at
  most 64 queued with the oldest dropped first, and started once a slot is
  free under the same budgets.

The table holds verified nodes in 17 buckets by log distance, checks the
node checked longest ago every second when it was last checked over 10
seconds ago, and replaces a node that does not answer with the newest of the
bucket's replacement candidates. A node is removed when the pong to its live
check named another ID, or when 3 live checks in a row were sent and no pong
came: one lost pong does not evict a live node. A check that could
not be sent, for example because no ping slot was free, removes nothing and
is tried again. Of the 512 pending pings at most 448 can be pings that a
peer triggered (a ping back to an unproven endpoint, or the ping of a
verification it caused) and at most 32 can be challenge pings, so the
rest are always free for the node's own live checks and lookups. A table
node's endpoint proof can be pushed out of the 1,024 endpoints a node
keeps by pings from new sources; when that node pings again, the node
sends it one challenge ping, and answers its findnodes only once the
pong with that ping's token has proven the endpoint again. Challenge
pings have their own 32 slots, so a flood filling the 448 cannot stop
them, and at most one is pending for an endpoint. A lookup asks the closest verified nodes a
few at a time, verifies every node they name and returns verified nodes
only (`TestQSDiscovery`).

Everything a remote peer can make a node hold or do is bounded, by node
settings in `p2p/qsdisc/limits.go` (`TestQSDiscoveryLimitsAreSet`):

| Constant | Value | What it bounds |
|---|---|---|
| `MaxPacketSize` | 1,280 bytes | a packet; the largest a node sends, a neighbors packet of 16 IPv6 endpoints, is 921 bytes |
| `MaxNeighbors` | 16 | entries in a neighbors packet, the bucket size |
| `MaxAmplification`, `FindnodeSize` | 2 times, 640 bytes | a neighbors answer is at most twice the bytes of its findnode; a findnode is padded to 640 bytes so that a full answer fits |
| `NumBuckets`, `BucketSize` | 17 buckets of 16 nodes | the table, as in the old table |
| `MaxReplacements` | 10 per bucket | replacement candidates |
| `BucketIPLimit`, `TableIPLimit` | 2 per /24 in a bucket, 10 in the table | addresses of one subnet, LAN addresses not counted, as in the old table |
| `ProvenTime` | 12 hours | how long an endpoint stays proven |
| `PingTimeout` | 5 seconds | how long a ping waits for its pong |
| `MaxPendingPings` | 512 | pings waiting for a pong |
| `MaxRemotePings` | 448 | of those, pings a peer can trigger |
| `MaxChallengePings` | 32 | of those, challenge pings that prove again the endpoint of a table node whose proof was pushed out; the other 32 stay for the node's own live checks and lookups |
| `MaxVerifications` | 8 | record verifications running at once; one a peer triggers beyond it is queued for a retry |
| `MaxSourceVerifications` | 2 | of those, verifications running or waiting for a slot at endpoints of one source, so that hosts that never finish the connection need four sources to hold every slot; one beyond it is refused |
| `VerifySubnet`, `VerifySubnet6` | /24, /48 | one source of verifications; a LAN address is a source of its own |
| `VerifyInterval` | 1 minute | the least time between two verifications started for one ID at one endpoint |
| `MaxVerifyStarts` | 1,024 | starts remembered, and so the most that start in a minute over all IDs and endpoints. A start is charged only once the endpoint has answered our ping and the record fetch opens its connection |
| `MaxSourceVerifyStarts` | 64 | of those, starts in a minute at endpoints of one source, so that one source pinging with fresh IDs cannot use the whole budget |
| `MaxRemoteVerifyStarts` | 768 | of those, starts in a minute that remote peers trigger; the other 256 stay for the node's own lookups |
| `MaxVerifyRetries` | 64 | verifications a peer triggered queued for a free slot, the oldest dropped first |
| `MaxFailed`, `FailedTime` | 1,024, 10 minutes | the memory of failed verifications, the oldest dropped first; a failure is forgotten after 10 minutes, so that one for a passing reason does not keep an honest peer out |
| `SourceRate`, `SourceBurst` | 10 packets a second, burst 20 | pings and findnodes from one source IP, a token bucket; a packet over it is dropped without an answer. Every request of the source IP, with or without the cookie and from any port, is charged to that one bucket. A findnode without that cookie is dropped and charges nothing. A packet that does not decode is dropped and charges nothing, and a pong or neighbors packet is handled only when it answers a request we sent to that endpoint with its token, and charges nothing, so packets forged from a peer's address can neither stop its answers to our live checks and lookups nor its own live checks and lookups of us |
| `CookieReserve` | 10 packets | the last packets of a source's bucket, taken only by requests carrying the cookie the node gave their endpoint and ID, so that packets forged from the address leave the peer's own live checks of the node an allowance |
| `MaxRevalidateFails` | 3 | live checks in a row a table node may leave unanswered before it is removed |
| `MaxSources` | 1,024 | source IPs with a token bucket and endpoints with a proof, each the least recently seen dropped first; a dropped bucket starts full again, so pushing one out never takes from its peer |
| `LookupAlpha`, `LookupTimeout`, `LookupResults` | 3 at a time, 5 seconds each, 16 nodes | a lookup |

Measured on the linux/arm64 machine of 16 CPUs used for the bounds above:

- `BenchmarkTableMemory`: 3,361,352 bytes of heap (3.36 MB) for a node with
  every bucket and replacement list full (442 nodes), each holding a record
  of full size that nothing else references, 1,024 token buckets, 1,024
  proven endpoints, 1,024 failures, 1,024 remembered starts at 1,024 sources, 64 queued
  retries and 512 pending pings. A table node's record is the one the record cache holds, so in a
  running node most of it is shared with the 18.0 MB of the cache.
- `BenchmarkPacketDecode`: the largest packet, 921 bytes, decodes in
  2.1 µs with 4,076 bytes in 30 allocations. A packet is decoded before it
  is charged to its source, so decoding costs 2.1 µs a packet received, some
  21 ms of one CPU a second for 10,000 packets a second, about the cost of
  receiving them.

They should be measured again on the slowest machine Ghost means to support
before launch.

The p2p server starts `p2p/qsdisc` unless `NoDiscovery` is set, from its
bootstrap nodes (whose UDP endpoint is their IP and TCP port), on `DiscAddr`
or else the TCP listener's address, and feeds the nodes its lookups find and
verify to the dial scheduler (`TestServerDiscoveryTwoNodesConnect`). With
`NoDiscovery` it opens no UDP port and answers no record request
(`TestServerNoDiscoveryOpensNoUDPPort`). There is no other discovery to fall
back to: the `--discv4`, `--discv5` and `--discovery.dns` flags, the
`DiscoveryV4`, `DiscoveryV5` and `BootstrapNodesV5` fields of `p2p.Config`,
the `EthDiscoveryURLs` and `SnapDiscoveryURLs` fields of the eth
configuration and the old `p2p/discover` table are gone
(`TestConfigHasNoOldDiscoveryFields`, `TestOldDiscoveryFlagsRemoved`,
`TestEthConfigHasNoDiscoveryURLs`). A node's record names the IP and TCP
port of its local node and the port of its UDP socket, so a node behind NAT
or listening on all addresses names its public IP with `--nat extip:<IP>`
and forwards the one port number for both TCP and UDP; the UDP port is not
mapped by NAT. Others cannot verify it otherwise.

## Signing in the node and RPC

The node's keystore holds ML-DSA-44 account keys. `personal_newAccount`
creates one, and `personal_importRawKey` takes the 32-byte key seed in hex.
`personal_signTransaction`, `personal_sendTransaction`,
`eth_signTransaction`, `eth_sendTransaction` and `eth_resend` build an
account transaction and sign it with the account's ML-DSA-44 key
(`internal/ethapi/account_tx.go`), using the signer
`types.NewGhostAccountSigner(types.LatestSigner(config), genesisHash)` with
the hash of block 0. They never sign a secp256k1 transaction. A gas price
given is both the fee cap and the tip cap, and so is the new gas price of
`eth_resend`. A gas limit that is estimated has the signature gas of an
ML-DSA-44 transaction added (`16 * 3,734 + 3,000 = 62,744` gas), which a call
does not take; a gas limit given is kept.

`eth_sign`, `personal_sign` and `personal_ecRecover` are not served: no
quantum-safe message format is specified.

In an RPC response (a transaction, a block with full transactions, a pending
transaction and a receipt), an account transaction has `scheme`, its 2 bytes
in hex (`"0x0001"`), and `publicKey` in hex, and its `from` is derived from
them. It has no `v`, `r`, `s`, `yParity` or `signature`. The Go client
(`ethclient`) decodes the 2-byte scheme, derives the sender from the scheme
and the public key, and refuses a server `from` that disagrees, in
`TransactionSender` as well. It fetches the signed transaction with
`eth_getRawTransactionByHash` and refuses one whose hash, scheme or public
key is not that of the JSON.

## The keystore and its command-line tools

The keystore (`accounts/keystore`) holds ML-DSA-44 account keys only. A key
file keeps the password-encrypted version 3 layout around the 32-byte seed of
the key and has `"scheme":1`; its `address` is the address of the scheme and
the public key derived from the seed. A file without `scheme` (a secp256k1
key file of the old format, a version 1 file or a presale wallet), a file of
another scheme, and a file whose seed does not give its address are not
listed, are refused to import and to unlock, and are refused by `DecryptKey`
before the password is tried (`TestKeystoreRefusesECDSAKeys`). Every key file
the keystore writes has `"scheme":1` (`TestKeystoreHasNoECDSAEntryPoints`).

`NewMLDSAAccount` creates a key and `ImportSeed` imports a seed. The
secp256k1 entry points are gone: `NewAccount`, `ImportECDSA`,
`ImportPreSaleKey`, `SignHashWithPassphrase`, `SignTx`, `SignTxWithPassphrase`,
`SignText` and `SignTextWithPassphrase`, and from `accounts.Wallet` the methods
`SignTx`, `SignTxWithPassphrase`, `SignText` and `SignTextWithPassphrase`.
A wallet's `SignData` and `SignDataWithPassphrase`, and `KeyStore.SignHash`
(kept for `accounts/abi/bind`, which still calls it), return the error "the
keystore signs only account transactions" and never sign.

`geth account new` creates an ML-DSA-44 account, `geth account import`
takes a file holding the 32-byte seed as 64 hex digits instead of a
secp256k1 private key, and `geth account update` and `--unlock` work on
ML-DSA-44 key files only; the presale `geth wallet import` is removed. The
`--dev` developer account is an ML-DSA-44 account. `ethkey generate` (from a
random seed or `--seed <file>`) and `ethkey inspect` show the address, the
scheme and the public key of an ML-DSA-44 key file (`--private` shows the
seed), `ethkey changepassword` re-encrypts one, and `ethkey signmessage` and
`ethkey verifymessage` are removed (`TestGenerateInspectMLDSA44`). A secp256k1
key is not converted: its account is not reachable by an ML-DSA-44 key.

## The secp256k1 transaction types

The node refuses the legacy (`0x00`), EIP-2930 (`0x01`), EIP-1559 (`0x02`),
EIP-4844 (`0x03`) and EIP-7702 (`0x04`) transaction types from genesis, on
every chain it runs (spec 09, sections 6 and 12, QS-1). The coin reveal
(`0x50`), the data reveal (`0x51`), the account transaction (`0x52`), the
policy reveal (`0x53`), the policy action (`0x54`), the private bundle
(`0x55`), the public root (`0x56`) and the binding transaction (`0x57`) are
the only types it takes; every other type byte is refused too.

The refusal is by the type byte alone, before any signature work
(`types.CheckTxType`, error `types.ErrSecp256k1TxType`):

- Block processing (`core.StateProcessor.Process`) and
  `core.TransactionToMessage` refuse such a transaction, so a block holding
  one is invalid (`TestBlockWithSecp256k1TxTypeIsInvalid`).
- The transaction pool refuses it in `txpool.ValidateTransaction`, for a
  remote and a local transaction; the legacy pool's `Filter` takes type
  `0x52` only, and the blob pool takes nothing
  (`TestSecp256k1TxTypesRefusedByPool`).
- The node does not decode type `0x04` at all.

The secp256k1 signers (`types.MakeSigner`, `types.LatestSigner` and the
signers they return) still hash and sign the old types, so `types.SignTx` can
build a test transaction, but they recover no sender: their `Sender` refuses
every transaction by its type byte, and there is no public key recovery on
the transaction path.

The Ethereum execution fixtures under `tests/` sign their transactions with
secp256k1, so they are skipped by directory name, each with its reason
(`tests/ghost_secp256k1_test.go`): `GeneralStateTests`, `EIPTests/StateTests`,
`evm-benchmarks/benchmarks`, `BlockchainTests`, `TransactionTests` and the
execution-spec-tests `fixtures/state_tests` and `fixtures/blockchain_tests`.

## Not yet in this node

Signing with keys of scheme `0x0002` outside tests is a separate piece of
work.
