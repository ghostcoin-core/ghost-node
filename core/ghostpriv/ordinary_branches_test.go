// Copyright 2026 The Ghost Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

//go:build cgo && (ghostrelease || ghostproofs) && (linux || darwin)

package ghostpriv_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/ghostpriv/ghostprivtest"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/holiman/uint256"
)

// TestRealProofOrdinaryAlternatives submits three genuine ordinary proofs
// against a common signed commit. Check each possible winner, then spend its
// exact change, where present. No policy, stub, bundle or special prover.
func TestRealProofOrdinaryAlternatives(t *testing.T) {
	dir := os.Getenv("GHOST_ORDINARY_FIXTURE_DIR")
	if dir == "" {
		t.Skip("run bash build/check-verifier-fixtures.sh statements")
	}
	useDefault(t)
	f := newFixture(t, 5*ghostpriv.GasPriv, nil)
	coinIn, marker := fixtureOpening(0x21, uint256.MustFromBig(oneGhost))
	commit := fixtureCommit(f, coinIn)
	recipient := common.BytesToAddress(bytes.Repeat([]byte{0x11}, 20))
	load := func(name string) *ghostpriv.Reveal {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || len(raw) <= coinRevealV2Bytes || len(raw) > coinRevealV2Bytes+ghostpriv.ProofSize {
			t.Fatalf("invalid %s statement and proof (%v)", name, err)
		}
		return ordinaryV2(t, v2Fixture{
			chainID: f.chainID, version: ghostpriv.RevealVersion,
			statement: raw[:coinRevealV2Bytes], proof: raw[coinRevealV2Bytes:],
		})
	}
	claim, partial, full := load("claim"), load("partial"), load("full")
	if !claim.Out.IsZero() || claim.Recipient != (common.Address{}) ||
		!partial.Out.Eq(uint256.NewInt(500_000_000_000_000_000)) || partial.Recipient != recipient ||
		!new(uint256.Int).Add(full.Out, full.Fee).Eq(coinIn.value) || full.Recipient != recipient {
		t.Fatal("unexpected ordinary actions")
	}

	var commonParent common.Hash
	branches := make(map[string][]*types.Block)
	for _, tc := range []struct {
		name  string
		first *ghostpriv.Reveal
		seed  byte
	}{
		{"claim", claim, 0x31}, {"partial", partial, 0x41}, {"full", full, 0x51},
	} {
		first := tc.first
		debit := new(uint256.Int).Add(first.Out, first.Fee)
		left := new(uint256.Int).Sub(coinIn.value, debit)
		change, nextMarker := fixtureOpening(tc.seed, left)
		if first.Marker != marker || first.Remainder != change.commitment() {
			t.Fatalf("%s marker or change differs from the opening", tc.name)
		}
		n := 2
		var second *ghostpriv.Reveal
		if !left.IsZero() {
			n++
			second = load(tc.name + "-change")
			if second.Marker != nextMarker || second.Recipient != recipient ||
				!new(uint256.Int).Add(second.Out, second.Fee).Eq(left) {
				t.Fatalf("%s second spend does not consume the change", tc.name)
			}
		}
		blocks, _ := f.generate(n, func(i int, g *core.BlockGen) {
			switch i {
			case 0:
				g.AddTx(commit)
			case 1:
				g.SetCoinbase(bundleMiner)
				g.AddTx(revealTx(t, first))
			case 2:
				g.SetCoinbase(bundleMiner)
				g.AddTx(revealTx(t, second))
			}
		})
		if commonParent != (common.Hash{}) && blocks[0].Hash() != commonParent {
			t.Fatal("the outcomes do not share one signed history")
		}
		commonParent = blocks[0].Hash()
		branches[tc.name] = blocks
		chain := f.newChain()
		f.insert(chain, blocks[:2])
		firstEnv, starting := nextEnv(t, chain, blocks[0].Header(), bundleMiner)
		raw := envelope(t, first)
		ghostprivtest.CheckSettlement(t, starting, firstEnv, ghosttree.Coin, raw)
		ghostprivtest.CheckRevealRollback(t, starting, ghosttree.Coin, marker, func(state ghostpriv.StateDB) error {
			return ghostpriv.ApplyReveal(state, firstEnv, ghostpriv.ActiveVerifier(), raw)
		})

		at := func(block *types.Block) *types.Receipt {
			t.Helper()
			return ghostprivtest.ReceiptAt(t, block, chain.GetReceiptsByHash(block.Hash()), 0)
		}
		committed, err := ghostpriv.HistoryRecords(types.Receipts{at(blocks[0])})
		if err != nil || len(committed) != 1 || committed[0].Kind != ghosttree.Coin ||
			committed[0].Leaf != coinIn.commitment() || committed[0].Salt == nil ||
			!bytes.Equal(committed[0].Salt[:], bytes.Repeat([]byte{0x24}, ghostpriv.SaltSize)) {
			t.Fatalf("%s commit receipt lost the opening (%v)", tc.name, err)
		}
		checkPayment := func(block *types.Block, want *ghostpriv.Reveal, pos uint32) []ghosttree.Record {
			t.Helper()
			receipt := at(block)
			if len(receipt.Logs) != 1 {
				t.Fatal("expected one included payment")
			}
			log := receipt.Logs[0]
			data := binary.BigEndian.AppendUint32(nil, 0)
			data = binary.BigEndian.AppendUint32(data, pos)
			data = append(data, want.Remainder[:]...)
			data = append(data, want.Note[:]...)
			data = append(data, want.Recipient[:]...)
			value := want.Out.Bytes32()
			data = append(data, value[:]...)
			if log.Address != ghosttree.TreeAccount(ghosttree.Coin) || len(log.Topics) != 2 ||
				log.Topics[0] != ghosttree.K(ghostpriv.TagRevealReceipt) || log.Topics[1] != want.Marker ||
				!bytes.Equal(log.Data, data) {
				t.Fatalf("%s receipt and payment differ at %d", tc.name, pos)
			}
			got, err := ghostpriv.HistoryRecords(types.Receipts{receipt})
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		records := checkPayment(blocks[1], first, 1)
		if len(records) != 2 || records[0].Kind != ghosttree.Coin || records[0].Position != 1 ||
			records[0].Leaf != change.commitment() || records[1].Kind != ghosttree.CoinMarkers || records[1].Leaf != marker {
			t.Fatalf("%s receipt lost the change or marker", tc.name)
		}
		env, st := nextEnv(t, chain, blocks[1].Header(), bundleMiner)
		hidden, err := ghostpriv.Hidden(st)
		if err != nil || !hidden.Eq(left) || !st.GetBalance(recipient).Eq(first.Out) ||
			!ghosttree.IsSpent(st, ghosttree.Coin, marker) || ghosttree.IsSpent(st, ghosttree.Coin, nextMarker) {
			t.Fatalf("%s value, recipient or marker accounting", tc.name)
		}
		proof, err := ghosttree.CoinMarkerWitness(st, 1)
		head := blocks[1].Header()
		if err != nil || head.CoinMarkerRoot == nil || !ghosttree.VerifyCoinMarker(*head.CoinMarkerRoot, marker, 1, proof) {
			t.Fatalf("%s marker does not point to the change", tc.name)
		}
		for _, other := range []*ghostpriv.Reveal{claim, partial, full} {
			state := st.Copy()
			err := ghostpriv.ApplyReveal(state, env, nil, envelope(t, other))
			if !errors.Is(err, ghostpriv.ErrRevealMarker) || state.IntermediateRoot(true) != head.Root || len(state.Logs()) != 0 {
				t.Fatalf("after %s a repeated use was not refused cleanly (%v)", tc.name, err)
			}
		}
		if second == nil {
			continue
		}
		if head.CoinTreeRoot == nil || second.Root != *head.CoinTreeRoot {
			t.Fatalf("%s second spend did not use the new coin root", tc.name)
		}
		ghostprivtest.CheckSettlement(t, st, env, ghosttree.Coin, envelope(t, second))
		f.insert(chain, blocks[2:])
		spent := checkPayment(blocks[2], second, 2)
		if len(spent) != 2 || spent[0].Position != 2 || spent[0].Leaf != second.Remainder ||
			spent[1].Kind != ghosttree.CoinMarkers || spent[1].Leaf != nextMarker {
			t.Fatalf("%s change receipt mismatch", tc.name)
		}
		end, err := chain.State()
		if err != nil {
			t.Fatal(err)
		}
		remaining, err := ghostpriv.Hidden(end)
		if err != nil || !remaining.IsZero() || !ghosttree.IsSpent(end, ghosttree.Coin, nextMarker) ||
			!end.GetBalance(recipient).Eq(new(uint256.Int).Add(first.Out, second.Out)) ||
			ghosttree.CoinMarkerSetCount(end) != 3 {
			t.Fatalf("%s value or marker not conserved after spending the change", tc.name)
		}
	}

	// Replace the complete payout by the longer claim branch. The
	// discarded payout must not remain in the selected ledger.
	chain := f.newChain()
	f.insert(chain, branches["full"])
	f.insert(chain, branches["claim"][1:])
	if chain.CurrentBlock().Hash() != branches["claim"][2].Hash() {
		t.Fatal("the chain did not retain the longer branch")
	}
	state, err := chain.State()
	if err != nil {
		t.Fatal(err)
	}
	if !state.GetBalance(recipient).Eq(load("claim-change").Out) || ghosttree.CoinMarkerSetCount(state) != 3 {
		t.Fatal("the replaced payout survived the change of branch")
	}
}
