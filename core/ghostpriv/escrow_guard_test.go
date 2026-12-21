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

//go:build cgo && ghostrelease && (linux || darwin)

package ghostpriv_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/misc/eip1559"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
)

const (
	originalActionFee = 23_311_536
	reservedActionFee = 23_326_536
)

func guardCases(t *testing.T) string {
	t.Helper()
	path := os.Getenv("GHOST_GUARD_CASES")
	if path == "" {
		t.Skip("run build/check-verifier-fixtures.sh returns")
	}
	return path
}

// The debit is bound by the proof. Use the same two authorizations for
// every schedule under test, including the original, smaller fee.
func guardReturn(f *fixture, gas uint64) (*ghostpriv.Action, []byte) {
	marker := returnMarker(0)
	input := crypto.Keccak256([]byte("cancel(bytes32,bytes16,bytes)"))[:4]
	target := testCoin("guard cancellation", actionOut().ToBig())
	input = append(input, target.f[:]...)
	input = append(input, make([]byte, 32)...)
	input = append(input, word(0x60)...)
	input = append(input, word(uint64(len(target.note)))...)
	input = append(input, target.note...)
	for len(input)%32 != 4 {
		input = append(input, 0)
	}
	base := eip1559.CalcBaseFee(f.gspec.Config, f.genesis.Header())
	burn := new(uint256.Int).Mul(uint256.NewInt(gas), u256(base))
	a := &ghostpriv.Action{
		Version: ghostpriv.PolicyActionVersion, ChainID: f.chainID,
		Marker: marker, ExpectedRemaining: actionOut(), Expiry: 6,
		Debit: new(uint256.Int).Add(burn, actionTip), Calldata: input,
	}
	return a, actionRequest(a.VerifyInputs(f.chainID, f.genesis.Hash(), returnSlot(0)))
}

func TestGuardReturnInputs(t *testing.T) {
	path := guardCases(t)
	f := returnFixture(t)
	for name, gas := range map[string]uint64{"original": originalActionFee, "reserved": reservedActionFee} {
		a, request := guardReturn(f, gas)
		root := testActionRoot(a.Marker)
		if err := os.WriteFile(filepath.Join(path, name+".req"), append(request, root[:]...), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestGuardReturnBlock exercises the deployed Guard bytecode with real
// proofs. A larger charge must never silently increase a signed debit.
func TestGuardReturnBlock(t *testing.T) {
	path := guardCases(t)
	useDefault(t)
	f := returnFixture(t)
	load := func(name string, gas uint64) *ghostpriv.Action {
		a, request := guardReturn(f, gas)
		a.Proof = realActionProof(t, filepath.Join(path, name+".bin.gz"), request, testActionRoot(a.Marker))
		return a
	}
	original := load("original", originalActionFee)
	reserved := load("reserved", reservedActionFee)
	chain := f.newChain()
	env, st := nextEnv(t, chain, f.genesis.Header(), common.Address{})
	check := func(a *ghostpriv.Action) error {
		_, fee, err := ghostpriv.CheckAction(st, env, ghostpriv.DefaultVerifier(), actionEnvelope(t, a))
		if err == nil && (!fee.Total.Eq(a.Debit) || !fee.Burn.Eq(actionBurn(env.Header.BaseFee))) {
			t.Fatal("action cost does not match the authorized debit")
		}
		return err
	}
	switch {
	case ghostpriv.GasAction == originalActionFee && ghostpriv.ActionCallGas == 250_000 &&
		(vm.EscrowRecommitGas == 31_000 || vm.EscrowRecommitGas == 238_256):
		if err := check(original); err != nil {
			t.Fatal(err)
		}
	case ghostpriv.GasAction == reservedActionFee && ghostpriv.ActionCallGas == 265_000 && vm.EscrowRecommitGas == 253_000:
		if err := check(original); !errors.Is(err, ghostpriv.ErrActionDebit) {
			t.Fatalf("expected underfunded action refusal, got %v", err)
		}
	default:
		t.Fatal("unexpected fee schedule")
	}
	if err := check(reserved); err != nil {
		t.Fatal(err)
	}
	if st.IntermediateRoot(true) != f.genesis.Root() {
		t.Fatal("admission changed the state")
	}
	// The action binds its original debit and expiry. A lower base fee
	// in the following block can make it affordable unchanged. Include
	// the original proof, without re-signing or changing the slot.
	blocks, _ := f.generate(2, func(i int, b *core.BlockGen) {
		if i == 1 {
			if b.BaseFee().Cmp(env.Header.BaseFee) >= 0 {
				t.Fatal("expected a lower fee after an empty block")
			}
			b.AddTx(actionTx(t, original))
		}
	})
	f.insert(chain, decodeReturns(t, blocks[0]))
	f.insert(chain, decodeReturns(t, blocks[1]))
	paid, err := chain.State()
	if err != nil {
		t.Fatal(err)
	}
	returnMix{guard: original}.check(t, paid, chain.GetReceiptsByHash(blocks[1].Hash()))
	measureReturns(t, f, "cdpt", reserved)
}
