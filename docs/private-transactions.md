# Commit and reveal

The node carries value into and out of the hidden set with two transactions
(spec 03, the coin rules, and spec 04, the private transaction). The code is
in `core/ghostpriv`, with the hooks in `core/state_transition.go`,
`core/state_processor.go`, `core/vm/evm.go` and the reveal type in
`core/types/tx_ghost_private.go`.

- A **commit** is an ordinary transaction from a public account. It burns
  public GHOST and records a coin commitment of exactly the burned value.
- A **reveal** is a native transaction with no account. Against a proof it
  mints public GHOST out of the hidden set, records the remainder as a new
  commitment and pays its fee from hidden value.

Hashes are `K(tag, inputs...)`, the tagged Keccak-256 of `core/ghosttree`.
Amounts are 32-byte big-endian words, valid only below `2^96`
(`V_MAX = 2^96 - 1`). `COIN`, the type of a coin commitment, is two bytes
that follow the commitment format version (spec 01): `0x02 0x01` at version 2
(`ghostpriv.CoinV2`) and `0x01 0x01` at version 1 (`ghostpriv.Coin`).

## Reserved addresses

| Address | Use |
|---|---|
| `0x67686f7374000000000000000000000000000005` | commit entry address |
| `0x67686f7374000000000000000000000000000006` | totals account |

Both are internal-test values in `params/ghost/privaccounts.go`, like the tree
accounts of [trees and headers](trees-and-headers.md); the launch values come
with the transaction-format specification in a constants-only change.

## Commit

A commit is any transaction type the node already accepts, sent top level to
the commit entry address with value `v` and salted commit data of exactly 206
bytes, version 2:

| Offset | Length | Field |
|---|---|---|
| 0 | 2 | version, `0x0002` |
| 2 | 32 | `F` |
| 34 | 16 | salt |
| 50 | 156 | note |

The salt is the coin's 16-byte per-coin salt, carried in the clear so that a
wallet can read it back with the leaf and note. The node refuses the old
190 bytes of version 1 data without a salt from genesis: a new chain has no
version 1 leaves, and two version 1 commits to one key share a marker, so the
second coin could never be revealed.

The node computes the commitment itself,
`C = K("ghost/coin-commitment/v1", COIN, F, v)`, from `F` and `v` only, with
the `COIN` of the data's version, `0x02 0x01` for the 206 bytes of version 2
(`ghostpriv.CommitmentVersion`).
The salt is already in `F` and the node never uses it. The sender chooses
neither the type nor the commitment. For `F = b44338ab…0c4d8b` and
`v = 10^18` at the version 1 tag it is `562d92a9…029458`; the salted vectors of spec 01
are checked the same way (`TestLeafMatchesProofCrateVectors` has the full
values).

The checks run in this order and stop at the first failure; each failure makes
the transaction invalid, so a block carrying it is invalid:

1. ordinary validity: nonce, sender without code, fee caps, intrinsic gas;
2. data of exactly 206 bytes with version 2 (`ErrCommitData`); anything
   else, the 190 bytes of version 1, an extra field or another version
   included, is rejected;
3. `F` not all zero (`ErrCommitZeroF`);
4. `1 <= v <= V_MAX` (`ErrCommitAmount`);
5. the sender's funds cover `v` plus the gas (`core.ErrInsufficientFunds`);
6. the coin tree takes one more leaf (`ErrCommitTree`, wrapping
   `ghosttree.ErrFillingBlock` when the tree filled in this block).

Then one atomic change: `v` is debited from the sender and credited to nobody,
`C` is appended to the coin tree with the receipt log, and `v` is added to the
total in. No code runs and the entry address never holds an account. The gas
is the intrinsic gas, paid and burned as for any transaction. There is no
minimum above 1 wei and no cooldown.

Every call to the entry address from inside the EVM (`CALL`, `CALLCODE`,
`DELEGATECALL`, `STATICCALL`) fails with `vm.ErrCommitEntryCall` and uses up
the gas it was given, so no contract can commit. Value reaching the address in
any other way, such as a `SELFDESTRUCT` beneficiary, is not intercepted.

## Reveal

A reveal, the ordinary class, is the typed transaction `0x50 || payload`,
version 2, 1,311,307 bytes, with hash `keccak256(0x50 || payload)`. The
payload, 1,311,306 bytes, is a fixed layout, not RLP (spec 10, section 4.1):

| Offset | Length | Field |
|---|---|---|
| 0 | 2 | version, `0x0002` |
| 2 | 8 | chain id |
| 10 | 32 | marker |
| 42 | 32 | root |
| 74 | 32 | remainder commitment |
| 106 | 20 | recipient |
| 126 | 32 | out (amount word) |
| 158 | 32 | fee (amount word) |
| 190 | 1,638,400 | proof, then zeros |
| 1,638,590 | 380 | note of the remainder |
| 1,638,970 | 16 | remainder tag, the remainder's lookup tag |

The proof field is 1,638,400 bytes, chosen to hold every proof of
the pinned prover without ever growing. The note is the 380-byte note of
every commitment. The remainder tag (decision 0004) is never zero: a reveal
whose tag is 16 zero bytes is refused at decoding with `ErrRevealTag`. The
node files the remainder under it in the coin lookup index, so a wallet finds
its change coin by a private lookup.

The version 1 reveal is still accepted beside version 2, exactly as before
version 2: the same layout up to the note, then a 156-byte remainder note
(`ghostpriv.RevealNoteSize`), a payload of 1,638,746 bytes and an envelope of
1,638,747 (`types.GhostRevealV1PayloadSize`, `ghostpriv.EnvelopeSizeV1`).
Each length takes only its own version. A version 1 reveal binds with its own
digest (below), takes 26,333,252 gas (16 x 1,638,747 + 21,000 + 92,300,
`types.GhostRevealV1Gas`, `ghostpriv.GasPrivV1`) and pays the window fee for
that gas; its receipt log carries the 156-byte note, which the history stores
zero-padded on the right to 380 bytes. Removing version 1 is later work, once
the verifier of the version 2 proof is linked.

A reveal has no sender, nonce or signature: `types.Sender` returns
`types.ErrNoSender` for it under every signer, and no signer signs it. No
ordinary account can authorise one. Every version 2 reveal takes exactly
`G_PRIV = 26,614,792` gas (16 x 1,638,987 + 21,000 + 370,000,
`types.GhostRevealGas`, `ghostpriv.GasPriv`) from the block gas pool, and a
version 1 reveal its own 26,333,252; a block whose pool holds less is
invalid. Each native type takes its own class's gas (spec 10, section 10):
G_PRIV for `0x50`, G_POLICY for `0x53`, G_DATA for `0x51`. At the internal
network's genesis gas limit of 30,000,000 a block holds one reveal of any
type. Its receipt is a typed receipt of type `0x50` with status 1, the
cumulative gas and one log.

The checks run in this order and stop at the first failure; any failure makes
the block invalid:

1. type `0x50` and an envelope of exactly 1,311,307 or 1,311,067 bytes
   (`ErrRevealLength`);
2. the version of that length, 2 or 1 (`ErrRevealVersion`);
3. out and fee have their 20 leading bytes zero (`ErrRevealAmount`);
4. the chain id is this chain's (`ErrRevealChainID`);
5. the fee equals the window fee for the version's gas, G_PRIV for version 2
   (`ErrRevealFee`); then the recipient is not a registered policy
   (`ErrRevealRecipient`, spec 10, section 4.5), for either version: a
   policy never holds a balance;
6. the node computes the binding digest itself;
7. the root is the coin tree root in the header of a block of the including
   block's own ancestry, strictly below it, of any tree index
   (`ErrRevealRoot`);
8. the marker is not in the coin marker set, which holds the markers of
   earlier reveals of the same block too (`ErrRevealMarker`);
9. backstop: `out + fee <= total_in - total_out` (`ErrRevealBackstop`);
10. the verifier accepts the proof for the inputs the node computed
    (`ErrRevealProof`);
11. nothing to read: the version 2 statement opens the input rule inside the
    proof, and the binding carries no rule; the version 1 inputs carry the
    empty rule as 32 zero bytes;
12. the coin tree takes the remainder (`ErrRevealTree`).

Then one atomic change: the marker is marked spent, `out` is credited to the
recipient as a plain balance credit (no code runs, even for a contract), the
base part of the fee is burned, the tip is paid to the header's coinbase, the
remainder is appended with the receipt log, and `out + fee` is added to the
total out. On any error nothing of it is written.

The ancestry is always walked by parent hash from the including block, never
through the canonical number index, so a root or base fee of a side block the
node happens to store is never used. A header the chain cannot give ends the
walk and the reveal is rejected. The walk for the root goes back to the
genesis if it has to, so its cost grows with the chain; an index of eligible
roots is left for later.

### Binding digest

`K("ghost/coin-reveal-binding/v2", fields)` over 623 bytes (spec 10, section
4.2): chain id (8), version `0x0002` (2), domain (32, the genesis block hash),
statement `0x01`, statement version `0x02`, type COIN version 2 `0x02 0x01`
(2), purpose `0x01`, root, marker and remainder (32 each), recipient (20), out
and fee (32 each), the remainder's note (380) and the remainder tag (16).
There is no rule field. The
node fills in the chain id, version, domain, statement, type and purpose
itself; the proof field is not covered. The remainder is the commitment the
proof opens: a remainder is always version 2 (spec 03),
`K("ghost/coin-commitment/v1", 0x02 0x01, F, v)`, and the node appends it to
the coin tree as given.

A version 1 reveal binds as before version 2: `K("ghost/coin-reveal-binding/v1",
fields)` over 415 bytes, the chain id (8), version `0x0001` (2), domain (32),
statement `0x01`, statement version `0x01`, type COIN `0x01 0x01` (2),
purpose `0x01`, root, marker and remainder (32 each), recipient (20), out and
fee (32 each), the rule, 32 zero bytes for the empty rule, and the 156-byte
note. The proof system also accepts its proof over a salted coin, the same
input with the type `0x02 0x01` (`Reveal.SaltedBindingDigest`).

### Fee

For an including block at height `H`, the window is `w = floor(H / 4)` and
`b_ref` is the base fee of block `4w`, found in the including block's ancestry
(the including block itself when `H = 4w`). With `U0 = b_ref` and
`U(j+1) = U(j) + floor(U(j)/8) + floor(U(j)/20000) + 1`, the price is `U1`.
Each class has its own fee in the same window, for its own gas `G_class`: the
base part `G_class * price`, the tip `ceil(base part / 10)` and the fee
`base part + tip` (`ghostpriv.WindowFeeGas(b_ref, gas)`; `WindowFee(b_ref)` is
the G_PRIV form). The cover rule burns `G_class * max(price, beta)` for the
including block's base fee `beta` and pays the rest as the tip
(`Fee.CoverGas(beta, gas)`; `Fee.Cover(beta)` is the G_PRIV form). For
`b_ref = 10^9` the ordinary fee is 26,448,599,764,588,822 wei, the policy fee
26,736,405,555,644,638 and the data fee 26,100,495,343,659,410; for
`b_ref = 1.1 * 10^9` the ordinary fee is 29,093,459,738,696,822. At
`b_ref = 10^9` the cover limit of the ordinary and the policy fee is
1,237,555,001.

## Policy reveal

A policy reveal (spec 10, section 5) spends a coin of the coin tree into an
escrow slot held for a frozen policy (see `docs/ghost-evm-profile.md`). It is
the typed transaction `0x53 || payload`, version 1, 1,311,451 bytes, with hash
`keccak256(0x53 || payload)` (`types.NewGhostPolicyRevealTx`). Like the other
reveals it has no sender, nonce or signature. It takes exactly
`G_POLICY = 21,604,216` gas (16 x 1,311,451 + 21,000 + 440,000 + 160,000 for
the slot opening, `types.GhostPolicyRevealGas`, `ghostpriv.GasPolicy`). Its
receipt is a typed receipt of type `0x53`. The payload, 1,311,450 bytes:

| Offset | Length | Field |
|---|---|---|
| 0 | 2 | version, `0x0001` |
| 2 | 8 | chain id |
| 10 | 32 | marker |
| 42 | 32 | root |
| 74 | 32 | remainder commitment, of value zero |
| 106 | 32 | out (amount word) |
| 138 | 32 | fee (amount word) |
| 170 | 20 | policy address |
| 190 | 32 | policy code hash |
| 222 | 32 | parameters hash |
| 254 | 32 | action tag |
| 286 | 32 | action salt |
| 318 | 32 | instruction |
| 350 | 1,638,400 | proof, then zeros |
| 1,638,750 | 380 | note of the remainder |

The binding is `K("ghost/policy-reveal-binding/v1", fields)` over 767 bytes:
chain id (8), version `0x0001` (2), domain (32), statement `0x04`, statement
version `0x01`, type COIN version 2 `0x02 0x01` (2), purpose `0x05` (policy
spend), root, marker and remainder (32 each), out and fee (32 each), the
policy address (20), its code hash, the parameters hash, the action tag, the
action salt and the instruction (32 each) and the remainder note (380).

The checks (`ghostpriv.CheckPolicyReveal`) run in this order, stop at the
first failure, and run the proof last:

1. shape: type `0x53`, the exact length (`ErrPolicyRevealLength`) and version
   1 (`ErrPolicyRevealVersion`);
2. encoding: out and fee are amount words (`ErrPolicyRevealAmount`);
3. the chain id is this chain's (`ErrPolicyRevealChainID`);
4. the fee equals the window fee for G_POLICY and the cover rule holds
   (`ErrPolicyRevealFee`);
5. the node computes the binding digest itself;
6. the root is an eligible coin tree root (`ErrPolicyRevealRoot`);
7. the marker is not zero and not in the coin marker set, which the ordinary
   reveal shares, so a coin spent by one class cannot be spent by the other
   (`ErrPolicyRevealMarker`);
8. backstop: `out + fee` is at most the hidden total
   (`ErrPolicyRevealBackstop`);
9. the policy address is a frozen policy the registry records as created in
   an earlier block, its registered code hash and its `EXTCODEHASH` both equal
   the policy code hash, and it is not a reserved address
   (`ErrPolicyRevealPolicy`);
10. the coin tree has room for the remainder (`ErrPolicyRevealTree`);
11. the verifier accepts the proof (`ErrPolicyRevealProof`).

Then one atomic change (`ghostpriv.ApplyPolicyReveal`), which a
reorganisation rewinds with the block: the marker is marked spent; the
remainder is appended with its note and the policy reveal receipt; when
`out > 0` the escrow slot of the marker opens with `remaining = out`, and when
`out = 0` no slot opens; the fee is paid, `G_POLICY * max(price, beta)` burned
and the rest to the coinbase; `out + fee` is added to `total_out` and `out`
to `total_escrow`. No balance is credited but the tip, and no code runs. The
linked proof verifier does not verify the policy statement yet, so a release
node refuses every policy reveal at the proof. The reveal pool takes type
`0x53`, and policy actions (`0x54`), under its own caps and peer budgets.
Both are larger than the 4 KiB the network broadcasts whole, so a node only
announces them; its peers fetch them from the announcement, as they fetch
reveals (`txpool.TxPool.FilterType`,
`TestPolicyTransactionsFetchedFromAnnouncements`).

### Escrow slots

A slot lives in the storage of `ESCROW_ACCOUNT`
(`ghost.EscrowAccount`, `0x67686f7374000000000000000000000000000008`), which
holds no code and gets nonce 1 when first written. Word `i` of the slot of a
marker is at `K("ghost/escrow-slot/v1", marker, i as one byte)`:

| Word | Bytes | Field |
|---|---|---|
| 0 | 0 to 19, 20, 21 to 28 | policy address, open (1 or 0), action nonce |
| 1 | 0 to 11, 12 to 23, 24 to 31 | remaining, out, opening height |
| 2 | 0 to 7, 8 to 19, 20 to 31 | opening timestamp, paid, recommitted |
| 3 | 0 to 11, 12 to 23 | action debits, forfeited |
| 4 to 7 | 0 to 31 | parameters hash, action tag, action salt, instruction |

Amounts are below 2^96 and take 12 bytes; integers are big-endian and the
unused bytes zero. A slot closes when `remaining` reaches zero or on a close;
words 4 to 7 are then cleared and words 0 to 3 kept with `open = 0`, and a
closed slot is never reopened. Every slot change goes through the helpers of
`core/ghostpriv/escrow.go` (`OpenEscrowSlot`, `PayEscrowSlot`,
`RecommitEscrowSlot`, `CloseEscrowSlot`, `DebitEscrowSlot`), which keep for
every slot `out = remaining + paid + recommitted + action_debits + forfeited`
and apply the accounting table of spec 10, section 7.3:

| Event | `total_in` | `total_out` | `total_escrow` |
|---|---|---|---|
| a slot opens with `out` (and the reveal's fee) | unchanged | `+ out + fee` | `+ out` |
| recommit `amount` | `+ amount` | unchanged | `- amount` |
| pay `amount` | unchanged | unchanged | `- amount`, to a balance |
| action debit `debit` | unchanged | unchanged | `- debit` |
| close | unchanged | unchanged | `- remaining`, forfeited |

The policy reveal calls only the opening; the escrow natives that call the
others come with a later change. The slot logs come from the escrow account,
with topic 0 `K(name)` and topic 1 the marker: `ghost/slot-opened/v1` with
the policy address, out and the instruction (32 bytes each),
`ghost/slot-paid/v1` with the destination and the amount,
`ghost/slot-recommitted/v1` with the amount and `ghost/slot-closed/v1` with
the forfeited value.

### Recommit execution budget

A return to the hidden set uses the same append, total-in update and
commit receipt as an ordinary deposit. A completed return also changes
the slot and total escrow and adds two events. The running schedule
charges 31,000 gas for the native. No replacement is active.

The following comparison uses the ordinary execution allowance for the
shared work. It prices each populated word read and changed once at
5,000, including the first read, with no credit for clearing it. Count
other reads separately. The 428 bytes are the commitment input, salt and
note. The comparison retains that byte charge even for an outer
transaction that pays for its own calldata.

| Work | Partial | Complete |
|---|---:|---:|
| Append, total in and deposit log | 200,000 | 200,000 |
| Changed slot and escrow total words | 3 × 5,000 | 8 × 5,000 |
| Other first reads | 6 × 2,100 | 1 × 2,100 |
| Call and second read of the remaining amount | 2 × 100 | 2 × 100 |
| Input | 428 × 16 | 428 × 16 |
| Extra logs with two topics and 32 data bytes each | 1 × 1,381 | 2 × 1,381 |
| Total | 236,029 | 251,910 |

This is a comparison against the existing VM prices. It assumes a
previously opened, funded slot with a nonzero opening timestamp. An
unused metadata word that stays zero needs a read only. The table does
not establish a physical upper bound on disk latency or account for a
different storage layout. The two extra events plus the common commit
receipt give three logs with five topics and 532 data bytes at closure.

`bash build/check-verifier-fixtures.sh returns` compares the running
schedule with two temporary Go test overlays. Neither enters a node
build. Each imports signed blocks with complete and partial returns,
deposits, transfers, a mixture, and that mixture with a Guard cancellation
and a real action proof. All use the same funded parent, the maximum
block gas limit and at least 99% of that gas. The test commits the trie,
reopens the database and checks balances, slots, receipts and logs.
It reports import and trie commit time, allocation, logical writes and
encoded sizes. These samples exclude production consensus, network
latency, initial funding, background compaction and long-run state growth.

| Native gas | Action call | Total action gas | Guard gas left |
|---:|---:|---:|---:|
| 31,000 | 250,000 | 23,311,536 | 215,322 |
| 238,256 | 250,000 | 23,311,536 | 8,066 |
| 253,000 | 265,000 | 23,326,536 | 8,322 |

The earlier estimate of 238,256 combined the current price, append
allowance and all three logs. It fits the existing Guard path but falls
short of the closing comparison. The last row covers that comparison.
It exceeds the 242,489 that Guard can forward under its present limit,
so the test increases both the call allowance and total action gas.

The last row also changes the minimum debit at the same base fee. A
proof binding a smaller debit can be refused. The test imports the
unchanged authorization at a lower base fee before expiry. Neither
that price drop nor renewed authorization is guaranteed. Existing
custom policies may also have fixed call budgets. Any coordinated
upgrade must preserve historical execution, account for outstanding
slots, policies and authorizations, and verify the new schedule on the
target hardware and chain before activation. No activation is specified.

## Private bundle

A private bundle carries one root proof. The wire format can encode up to
1,408 version 2 ordinary reveals, each without its proof
field (`core/types/tx_ghost_bundle.go`, `core/ghostpriv/bundle.go`). It is
the typed transaction `0x55 || payload`, with hash
`keccak256(0x55 || payload)`. The payload is a fixed layout, not RLP:

| Offset | Length | Field |
|---|---|---|
| 0 | 2 | version, `0x0001` |
| 2 | 8 | chain id |
| 10 | 2 | count, 1 to 1,408 |
| 12 | 1,638,400 | root proof, then zeros |
| 1,638,412 | 586 * count | the bodies, in order |

The envelope is 1,638,413 + 586 * count bytes: 1,638,999 for one reveal and
2,463,501 for 1,408 (`types.GhostBundlePayloadSize`). A body is a version 2
reveal payload without its proof field: its first 190 bytes (version 2,
chain id, marker, root, remainder, recipient, out and fee, at the offsets of
the reveal) followed by its 380-byte note and its remainder tag; a zero tag
is no body. Like the reveals, a bundle has no
sender, nonce or signature: `types.Sender` returns `types.ErrNoSender` for
it.

### Root inputs

The node builds the public inputs of the root itself, from the bundle;
nothing is taken from the proof (`ghostpriv.NewBundleInputs`). For each body
in order it computes the reveal's version 2 binding digest `b_i` on this
chain ([Binding digest](#binding-digest)), then:

- the contents digest `K("ghost/bundle-contents/v1", b_1 || ... || b_n)`;
- the bundle binding `K("ghost/bundle-binding/v1", fields)` over 79 bytes:
  chain id (8), bundle version `0x0001` (2), domain (32, the genesis block
  hash), statement `0x01`, reveal version `0x02`, purpose `0x08` (bundle),
  the count (2) and the contents digest (32).

Neither tag is a reveal's, so no reveal's digest or proof stands in for a
root. The root proves that the bundled reveals' proofs are valid, and
nothing of the state.

### Bundle checks

The structural checks run first and read no state; any failure makes the
block invalid before any change of the bundle's (`ghostpriv.CheckBundle`):

1. type `0x55` and a payload that holds the fixed fields
   (`ErrBundleLength`);
2. a count of 1 to 1,408 (`ErrBundleCount`);
3. the exact length of that count (`ErrBundleLength`);
4. version 1 (`ErrBundleVersion`);
5. every body a version 2 reveal whose out and fee are amount words
   (`ErrBundleBody`);
6. the bundle's chain id and every body's are this chain's
   (`ErrBundleChainID`);
7. the active verifier verifies bundle roots (`ErrBundleUnsupported`) and
   accepts the root proof for the inputs the node built (`ErrBundleProof`).

Then each reveal runs, in order and on the state the reveals before it left,
checks 5 to 9 of a lone reveal and the coin tree check: the window fee, a
recipient that is not a registered policy, an eligible root, a marker not
spent (a marker repeated within the bundle included), the backstop and room
in the coin tree for the remainder. A reveal that fails one is skipped: it
pays nothing and writes nothing, no marker, no log and no total, and the rest
of the bundle runs. A reveal that passes makes the very change a lone reveal
makes (`ghostpriv.ApplyBundle`). A bundle whose every reveal is skipped pays
no fee and is rejected with `ErrBundleAllSkipped`, invalidating the block
without mutating state. An ancestry the node cannot read is the
block's failure, not the reveal's.

### Bundle gas and receipt

A bundle takes `G_PRIV + (count - 1) x GhostBundlePerRevealGas` gas from the
block gas pool (`types.GhostBundleGas`), paying `G_PRIV` once for the single
root proof plus `GhostBundlePerRevealGas` (109,376 gas) per additional reveal
body, skipped reveals included; a block whose pool holds less is invalid. At the
consensus maximum block gas limit of 30,000,000
([account transactions](account-transactions.md#block-gas-limit-and-message-size))
a block holds a bundle of one reveal (26,614,792 gas) up to 31 reveals
(29,896,072 gas); a bundle of 32 reveals takes 30,005,448 gas and fits no
block. The production proof has room for 29 batches of 8 reveals, or 232
in total. Neither that capacity nor the wire limit overrides the gas limit.
The reveal pool refuses, with `txpool.ErrGasLimit` and before any verification,
a bundle whose gas is above the head's block gas limit, and never fetches
one announced with such a count. The bundle has no gas price of its own:
each applied reveal pays its window fee as a lone reveal does, and a skipped
reveal pays none.

When building a block locally, the node includes a bundle only if the total
base fees burned by the applied reveals cover the block base fee times the
entire bundle gas, including skipped bodies. It restores the pre-bundle
state and gas on refusal. This is a block selection policy. Import still
applies the existing consensus rules, including the independent fee check
for each applied reveal.

The receipt is one typed receipt of type `0x55`, status 1,
with the bundle's whole gas and the reveal logs of the applied reveals in
order, each the version 2 reveal log of [Receipts](#receipts).

### Bundle admission

The reveal pool takes a bundle, from RPC and from peers, under its bundle
cap and the peer budgets it shares with the reveals; a bundle from a peer
reaches it with that peer, and peers fetch one from an announcement as they
fetch reveals. Its structure is checked first, then its gas against the
head's block gas limit, then that some marker is unspent, and last its root
proof, once. `types.CheckTxType` takes the
type, so a block that carries a bundle is processed: the state processor and
the chain maker of the tests (`core/chain_makers.go`) apply it.

## Proof verifier

`ghostpriv.Verifier` checks a proof against `VerifyInputs`, the binding digest
and public fields the node computed. Block processing uses
`ghostpriv.ActiveVerifier()`, which is `DefaultVerifier()` unless
`ghostpriv.SetVerifier` installed another. In a build without the proof
verifier the default rejects every reveal with `ErrNoVerifier`, so such a node
can process commits but rejects every block that carries a reveal. Release
builds (`ghostrelease`) and builds with the `ghostproofs` tag link the
`ghostverifier` static library instead (`core/ghostpriv/verifier_cgo.go`,
built by `go run build/ci.go ghostverifier`).

The linked verifier checks coin reveals through `ghost_proofs.h`, the pinned
ghost-proofs header, and data reveals and revokes through
`ghostverifier/ghost_data.h`, which the `ghostverifier` crate adds around the
one data verifier of ghost-proofs, `verify_salted_data_reveal`. A data reveal and a
data revoke differ only in the purpose byte that starts the statement: `0x02`
or `0x03` in the codes of ghost-proofs, to which the node maps its own
`PurposeReveal` (`0x01`) and `PurposeRevoke` (`0x02`), then the root, marker, party (the verifier-or-recipient address
left-padded to 32 bytes), fee, rule and the content fingerprint `cf`, 32 bytes
each, 193 bytes in all with `cf` at 161 to 193. `cf` rides in the first 32
bytes of the data reveal's note slot (see `docs/data-commitments.md`); for a
coin reveal `VerifyInputs.Cf` is zero. The pinned prover's coin statement is
the version 1 statement of 368 bytes with a 156-byte note, and a release node
verifies version 1 reveals with real proofs as before version 2. The version 2
reveal's 380-byte note does not fit that statement, and the policy reveal's
statement has no proof system in the library yet, so the linked verifier
refuses both, fail-closed: `VerifyInputs.Version` names the reveal's version,
and any ordinary reveal but version 1, and every policy reveal, is
`ErrProofStatement` wrapping `ErrStatementUnsupported`, returned before the
library is called and before any state change, so no statement but the
368-byte one ever reaches it. A version 1 note with a byte set past its 156
bytes is refused the same way. The stub verifier of the tests verifies both
versions and the policy reveal. Version 2 and policy proofs on a release node
come with a later change that links their verifier. The
crate pins ghost-proofs at revision
`580d08044112786467cc376761d67dfbeaaab5de` of the ghost repository in
`ghostverifier/Cargo.toml` and `Cargo.lock`. A kind or purpose it
does not verify is `ErrProofStatement`, without calling it; every answer but
acceptance is `ErrProofRejected`.

The node settles a data reveal's fee from the fee reserve its data commit
burned (see `docs/data-commitments.md`), and the shipped data verifier of the
pinned ghost-proofs accepts a real proof of a data reveal or revoke whose fee
is at most that reserve, `DATA_RESERVE`, and whose rule is empty. A release
node therefore verifies data reveals and revokes with real proofs, through the
same library and with no cargo feature. A fee above the reserve
(`FeeAboveReserve`) or a non-empty rule (`RuleNotEmpty`, checked before the
proof) is a plain rejection, `GHOST_PROOFS_REJECTED`, which the node reports
as `ErrProofRejected` like any other failed proof; the node's own fee check
refuses a fee above the reserve before the proof in any case. The crate's
tests, `ghostverifier/tests/data_reveal.rs`, prove a real data reveal and
revoke with the pinned prover and check the shipped verifier accepts them,
through the C function too. The cargo feature `unsettled-points-test` stays
declared for the test-only prover of the proof of holding; no test of the data
reveal needs it, and `build/ci.go` and the release build never enable it.
There is no C interface for the proof of holding yet. A test of the data
lifecycle with real proofs on a release node follows in a later change.

`core/ghostpriv/ghostprivtest` holds the stub verifier for tests: it accepts
exactly a proof field whose first 32 bytes are
`K("ghost/test-proof/v1", binding digest)` and whose other bytes are zero, and
checks nothing else; for a version 1 reveal it also accepts the stub of the
salted binding digest. Only `_test.go` files may import it.

A root proof, of a bundle or of a public root
([account transactions](account-transactions.md#public-root-and-binding-transactions)),
is verified through an interface of its own beside `Verifier`:
`ghostpriv.BundleVerifier` and `ghostpriv.PublicRootVerifier`, found by a
type assertion on the active verifier. A verifier without one fails every
root of that kind closed, with `ErrBundleUnsupported` or
`ErrPublicRootUnsupported`, before any change.

The linked verifier verifies both roots through ghost-proofs' own C
functions in `ghost_proofs.h`, `ghost_verify_bundle_root` and
`ghost_verify_public_root`, which the `ghostverifier` library carries
(`core/ghostpriv/verifier_cgo_root.go`). Each takes the root's verifier key,
124 bytes (`ghostpriv.RootKeySize`) whose first word names the root's path,
the root inputs and the 1,638,400-byte root proof field. The node builds the
root inputs itself: an 11-byte binding, the chain id (8, big endian), a
protocol version (2) and a statement version (1), then the ordered items. A
bundle's binding names the reveal version, 2, as both versions, and its items
are its reveals' public values in order, each the reveal's 623-byte binding
input ([Binding digest](#binding-digest)) followed by its binding digest
(`BundleInputs.Reveals`, concatenated, and `BundleInputs.RootInputs`). A public root's binding
names protocol version 2 and statement version 2
(`PublicRootProtocolVersion`, `PublicRootStatementVersion`), and its items
are the 84-byte bindings in block order (`PublicRootInputs.RootInputs`).
Only acceptance passes; every other answer is `ErrProofRejected`, under
`ErrBundleProof` or `ErrPublicRootProof`.

A release build (`ghostrelease`) carries the two production root keys
compiled in (`core/ghostpriv/verifier_cgo_productionroot.go`): the 124-byte
keys exactly as the pinned ghost revision commits them in
`proofs/keys/bundle-root-key.hex` and `proofs/keys/public-root-key.hex`.
At package init the node checks each key's length and path, its SHA-256
against the digest ghost pins in `proofs/keys/bundle-root-key.sha256`
(`5a230c8f…`) or `proofs/keys/public-root-key.sha256` (`d00492b0…`), and
that the linked library takes it for the production key of its path
(`ghost_root_key_is_production`). The release build's `DefaultVerifier()`
then verifies bundle roots and public roots under those keys, with nothing
installed through `ghostpriv.SetVerifier`. A key that fails any check is not
loaded, and that root kind fails closed with `ErrBundleUnsupported` or
`ErrPublicRootUnsupported`. The node never derives a key at start
(`TestProductionRootVerifier`).

For the tests the keys are an input: `ghostpriv.NewRootVerifier(bundleKey, publicKey)`
returns the linked verifier with both, to be installed with
`ghostpriv.SetVerifier`, and refuses a key of the wrong length or path
(`ErrRootKey`). A build with the `ghostproofs` tag pins no production key,
and the verifier it uses without one is `DefaultVerifier()`, which holds no
key. Neither the linked verifier nor the default of a build without it has
either interface yet in that form, so a node built without a production key
still finds every block that carries a bundle or a public root invalid,
failing closed, and never falls back to the stub. The tests use test-shape keys and real test-shape root
proofs made at test time by `ghostverifier/examples/rootfixture.rs`, never
committed: a bundle of one version 2 reveal, whose block imports on a test
chain that commits its coin, and a public root over one ML-DSA-44
known-answer signature (`core/ghostpriv/verifier_cgo_root_test.go`).

A separate release test imports an account registration in block one
and its payment under a production public root in block two. The key field
is the registered ML-DSA hash, distinct from the tagged account identity.
The test checks the exact recipient balance and nonce, refuses the tagged
identity in its place and rejects a changed recipient. The statements job
reads the public fixture `core/ghostpriv/testdata/registered_public_root.bin.gz`.
The optional command `bash build/check-verifier-fixtures.sh registered`
regenerates and verifies a fresh proof with the full prover. The proof
contains one test binding. This is a compatibility check, with no claim
about a full block or the soundness of the proof system.

The release verifier also imports a signed coin commitment followed by a
single bundled reveal. The statements job reads the public test fixture
`core/ghostpriv/testdata/production_bundle_root.bin.gz`. The verifier uses
its compiled key. The copy of the key in the fixture is checked separately
and never installed. The test checks the recipient, hidden value, marker and
change, rejects a changed recipient or proof, and switches to a longer
branch that retains only the commit. Extending the original branch must
restore the payment exactly once.

To regenerate the bundle on a large-memory host, run
`bash build/check-verifier-fixtures.sh bundle`. The Go test first builds
the signed commit and supplies its chain, genesis, fee and coin root.
The Rust example verifies these fields and each intermediate proof. It
uses the release batch, root and shrink shapes with one active reveal
and public test randomness. The parallel prover and the default-feature
verifier are built separately. Neither slow command needs a running node,
a wallet or a network transaction. Neither measures full-block capacity.

Run the same checks as the verifier jobs from the repository root.

```sh
bash build/check-verifier-fixtures.sh roots
bash build/check-verifier-fixtures.sh statements
bash build/check-verifier-fixtures.sh holding
```

The roots check signs and applies the test commit in Go. It passes the chain
ID, genesis hash, block-two fee and parent coin root to the Rust test. Rust
checks these against the frozen example and computes the root again from the
opening. The same proof bytes then pass through the C interface and the node's
linked tests. The latter require a successful block import, payment and spent
marker. Any change in the example requires a separate review of the expected
values. The test keys and small proof shapes exercise integration only.

The statements check uses the default library and release verifier. It
executes a private claim, a partial payment and a full payment on separate
branches from one signed commit. After each use, all three uses are refused
without another state change. Both positive remainders are opened and spent
on their own branches. A longer branch replaces the full payment. These
examples use fixed test openings and notes. They check execution and the
committed value of the change. They make no claim about recovery of notes.

The holding check regenerates the saved data lifecycle bytes. The proof of
holding leaves the second item available. A release and a revocation then
compete for that item. Each is accepted first on its own branch and blocks
the other in the pool and in execution. The old holding proof is refused
against the new marker root. Choosing an authentic current root remains the
verifier's responsibility. The holding prover builds in a separate directory.
The node links the default library in all three checks.

All chains in these tests are isolated and use simulated block seals.
No proof of work, network propagation or finality is tested.

The stub verifier has both interfaces too: it accepts exactly a root proof
field whose first 32 bytes are `K("ghost/test-proof/v1", root binding)` and
whose other bytes are zero (`ghostprivtest.BundleProof`,
`ghostprivtest.PublicRootProof`), and checks nothing of the proofs or
signatures the root stands for.

## Root verification time

Measured on 2026-12-21 UTC on one DGX Spark with 20 Arm cores (10 Cortex-X925
and 10 Cortex-A725) and 121.7 GiB of memory. The linked node verifier took
**166 ms median and 194 ms worst** for four sequential root verifications
per round. All ten measured rounds fit the 3,000 ms budget in spec 07
section 4. One successful verification preceded the timed rounds.

The prover used the parallel release build at `ghost` revision `569709e0ca6d`.
The following times, proof sizes and process memory peaks are measured.
The first batch time excludes its key. Root and shrink times include their
respective keys. Each memory reading is the process high-water mark
(`VmHWM`) through that stage. The shrink did not increase the recorded peak.
Its own separate peak is unknown.

| Stage | Time | Proof bytes before padding | Peak so far |
| --- | ---: | ---: | ---: |
| Batch key | 44.1 s | — | 7.82 GiB |
| First batch of 8 reveals | 465.2 s | 1,949,271 | 49.04 GiB |
| Root over 29 chained batches | 833.0 s | 2,006,415 | 73.19 GiB |
| Shrink of that root | 114.8 s | 1,113,072 | 73.19 GiB |

The measured layers test took 13,209.50 s in total. It reused the same
eight synthetic reveal proofs in each batch, with the running digest carried
forward. The linked test at `ghost-node` revision `d7817d791bc5` checked the
production bundle key and verified the same padded proof (1,638,400 bytes)
and 232 ordered inputs four times per round. This measures warm verification.
The public root and stub are outside this measurement.
It leaves open the cost of four distinct proofs, processing a whole block,
sustained transaction throughput and the time a user waits for a reveal.

To repeat, set `GHOST_ROOT_PROOF_OUT` to an empty directory for the
`layers_bench` run in the proofs repository. Build the linked verifier with
`go run build/ci.go ghostverifier` and point `GHOST_ROOT_PROOF_DIR` at the
same files. With cgo and the built library on the linker search path, run
`go test -count=1 -v -tags ghostproofs -run '^TestLinkedRootVerifierTiming$' ./core/ghostpriv`.

## Accounting

The totals account holds `total_in` in slot 0, `total_out` in slot 1 and
`total_escrow` in slot 2, 32-byte big-endian, and gets nonce 1 when first
written so that the empty-account cleanup never deletes it. The hidden total
is `total_in - total_out` (`ghostpriv.Hidden`); it covers unspent
commitments, not escrow. `total_escrow` (`ghostpriv.TotalEscrow`) is the sum
of `remaining` over all escrow slots, and the public supply leaves it out:
public supply is issuance less burned base fees, the hidden total and
`total_escrow`. Forfeited escrow stays out of supply for good. After every
block:

    sum of public balances + hidden total + total_escrow
      = sum of block rewards and genesis allocations
        - (base fee * gas used of every ordinary transaction
           + burned part of every reveal + forfeited escrow
           + burned and tipped action debits)

`TestAccountingInvariantRandomized` checks this after every block of a seeded
random run of transfers, commits and reveals. The seed is fixed by default,
printed, and set with `GHOST_INVARIANT_SEED`.

## Receipts

These logs have the coin tree account as address.

| Log | Topics | Data |
|---|---|---|
| commit, version 1 | `K("ghost/commit-receipt/v1")` | tree index (4), position (4), leaf (32), `v` (32), note (156): 228 bytes |
| commit, salted | `K("ghost/commit-receipt/v1")` | tree index (4), position (4), leaf (32), `v` (32), note (156), salt (16): 244 bytes |
| reveal, version 2 | `K("ghost/reveal-receipt/v1")`, marker | tree index (4), position (4), remainder (32), note (380), recipient (20), out (32): 472 bytes |
| reveal, version 1 | `K("ghost/reveal-receipt/v1")`, marker | tree index (4), position (4), remainder (32), note (156), recipient (20), out (32): 248 bytes |
| policy reveal | `K("ghost/policy-reveal-receipt/v1")`, marker | tree index (4), position (4), remainder (32), note (380), policy address (20), out (32), instruction (32): 504 bytes |

The log of a salted commit is the version 1 log with the salt appended after
the note. The tree history takes the whole 380-byte remainder note of a
version 2 reveal and of a policy reveal, with no padding, and the 156-byte
note of a version 1 reveal zero-padded on the right to 380 bytes. The
tree history reads both commit lengths and keeps the salt with the leaf and
note ([trees and headers](trees-and-headers.md)); a reveal remainder has no
salt there, its salt is in its note. The layout is an internal-test value,
changed with the transaction-format specification. An append whose tree
index does not fit four bytes is rejected.

## Exported API

For the wallet and the tests that build on this:

- `ghostpriv.Reveal` with `MarshalBinary` (the envelope), `BindingDigest`,
  `BindingInput` and `VerifyInputs`; `ghostpriv.DecodeReveal` (checks 1 to 3);
- `ghostpriv.PolicyReveal` with the same methods,
  `ghostpriv.DecodePolicyReveal` (checks 1 and 2), `CheckPolicyReveal` and
  `ApplyPolicyReveal`; `types.NewGhostPolicyRevealTx(envelope)`;
- the escrow slot helpers of `core/ghostpriv/escrow.go`, `ReadEscrowSlot`,
  `EscrowSlotKey` and `TotalEscrow`;
- `ghostpriv.SaltedCommitData(F, salt, note)`, the 206 bytes of a salted
  commit (`SaltedCommitVersion`, `SaltedCommitDataSize`);
- `ghostpriv.Commitment(F, v)`;
- `ghostpriv.WindowFee(b_ref)`, `ghostpriv.WindowFeeGas(b_ref, gas)` and
  `ghostpriv.WindowStart(H)`;
- `ghostpriv.CheckReveal` and `ghostpriv.ApplyReveal`, which block processing
  calls;
- `types.NewGhostRevealTx(envelope)`, which wraps an envelope into a
  transaction of type `0x50`;
- `ghostpriv.Bundle` with `MarshalBinary` and `Inputs`,
  `ghostpriv.DecodeBundle`, `CheckBundle` and `ApplyBundle`,
  `ghostpriv.BundleBody` and `NewBundleInputs`;
  `types.NewGhostBundleTx(envelope)` and `types.GhostBundleGas(count)`;
- `ghostprivtest.Verifier`, `ghostprivtest.Proof(binding digest)` and
  `ghostprivtest.BundleProof(root binding)`.

## What is not here

Reveals reach a block only through the chain maker of the tests
(`core/chain_makers.go`): the pool, the miner, the RPC submission methods and
the peer protocol do not handle type `0x50` yet. The history store of
[trees and headers](trees-and-headers.md) is not fed from these receipts yet.
The only rule is the empty one. The data tree has its own commit and its own
reveal, type `0x51`, in [data commit and data reveal](data-commitments.md);
a coin reveal is never checked as a data reveal, or the other way round.
