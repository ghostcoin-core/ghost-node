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

package ghostprivtest

import (
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params/ghost"
	"github.com/holiman/uint256"
)

type settlementTest interface {
	Helper()
	Fatal(...any)
	Fatalf(string, ...any)
}

// Trace the ordinary balance calls in order, including the read after
// each credit. A recipient can also be the block's fee beneficiary.
type posting struct {
	account         common.Address
	amount, balance *big.Int
}

type observedFunds struct {
	*state.StateDB
	credits    []posting
	totals     []common.Hash
	unexpected bool
}

func (s *observedFunds) SetState(a common.Address, key, value common.Hash) {
	if a == ghost.PrivTotalsAccount {
		if key != ghosttree.Slot(ghostpriv.SlotTotalOut) || len(s.credits) != 0 {
			s.unexpected = true
		}
		s.totals = append(s.totals, value)
	}
	s.StateDB.SetState(a, key, value)
}

func (s *observedFunds) SubBalance(a common.Address, v *uint256.Int) {
	s.unexpected = true
	s.StateDB.SubBalance(a, v)
}

func (s *observedFunds) AddBalance(a common.Address, v *uint256.Int) {
	amount := v.ToBig()
	s.StateDB.AddBalance(a, v)
	s.credits = append(s.credits, posting{a, amount, s.GetBalance(a).ToBig()})
}

// fixtureSplit computes the first fee window in unbounded integers.
// No node fee helpers or modular arithmetic enter the expected result.
func fixtureSplit(t settlementTest, env *ghostpriv.BlockEnv, gas uint64, paid *big.Int) (*big.Int, *big.Int) {
	t.Helper()
	anchor := env.Chain.GetHeader(env.Genesis, 0)
	if anchor == nil || ghostpriv.WindowStart(env.Header.Number.Uint64()) != 0 {
		t.Fatal("expected the first fee window")
	}
	ref := anchor.BaseFee
	price := new(big.Int).Add(ref, new(big.Int).Quo(ref, big.NewInt(8)))
	price.Add(price, new(big.Int).Quo(ref, big.NewInt(20000)))
	price.Add(price, big.NewInt(1))
	units := new(big.Int).SetUint64(gas)
	base := new(big.Int).Mul(units, price)
	nominal := new(big.Int).Quo(new(big.Int).Add(base, big.NewInt(9)), big.NewInt(10))
	if new(big.Int).Add(base, nominal).Cmp(paid) != 0 {
		t.Fatal("proof fee differs from the independent window calculation")
	}
	if env.Header.BaseFee.Cmp(price) > 0 {
		price.Set(env.Header.BaseFee)
	}
	burn := new(big.Int).Mul(units, price)
	tip := new(big.Int).Sub(paid, burn)
	if tip.Sign() <= 0 {
		t.Fatal("expected the fixture to exercise a positive tip")
	}
	return burn, tip
}

// CheckSettlement isolates one reveal from block rewards and account gas.
// Check distinct and coinciding recipients under the same default verifier,
// then discard all effects and compare the complete starting state root.
func CheckSettlement(t settlementTest, parent *state.StateDB, env *ghostpriv.BlockEnv, kind ghosttree.Kind, raw []byte) {
	t.Helper()
	var party common.Address
	var out, fee, debit *big.Int
	var gas uint64
	apply := ghostpriv.ApplyReveal
	switch kind {
	case ghosttree.Coin:
		r, err := ghostpriv.DecodeReveal(raw)
		if err != nil || r.Version != ghostpriv.RevealVersion {
			t.Fatalf("ordinary coin: %v", err)
		}
		party, out, fee, gas = r.Recipient, r.Out.ToBig(), r.Fee.ToBig(), ghostpriv.GasPriv
		debit = new(big.Int).Add(out, fee)
	case ghosttree.Data:
		r, err := ghostpriv.DecodeDataReveal(raw)
		if err != nil || !r.Out.IsZero() {
			t.Fatalf("ordinary data: %v", err)
		}
		party, out, fee, gas = r.Verifier, r.Out.ToBig(), r.Fee.ToBig(), ghostpriv.GasData
		debit = ghostpriv.DataReserve.ToBig()
		apply = ghostpriv.ApplyDataReveal
	default:
		t.Fatal("unknown reveal")
	}
	if common.BytesToAddress(raw[107:127]) != party || new(big.Int).SetBytes(raw[127:159]).Cmp(out) != 0 ||
		new(big.Int).SetBytes(raw[159:191]).Cmp(fee) != 0 {
		t.Fatal("credit fields differ from the typed transaction bytes")
	}
	burn, tip := fixtureSplit(t, env, gas, fee)
	forfeit := new(big.Int).Sub(debit, new(big.Int).Add(out, fee))
	if forfeit.Sign() < 0 || (kind == ghosttree.Data && forfeit.Sign() == 0) {
		t.Fatal("unexpected reserve forfeit")
	}
	if env.Header.Coinbase == party {
		t.Fatal("expected a separate beneficiary for the first trial")
	}
	for _, miner := range []common.Address{env.Header.Coinbase, party} {
		ctx := *env
		ctx.Header = types.CopyHeader(env.Header)
		ctx.Header.Coinbase = miner
		start := parent.Copy()
		root := start.Copy().IntermediateRoot(true)
		beforeIn, beforeOut := ghostpriv.Totals(start)
		expected := map[common.Address]*big.Int{}
		for _, a := range []common.Address{party, miner} {
			expected[a] = start.GetBalance(a).ToBig()
		}
		s := &observedFunds{StateDB: start}
		checkpoint := s.Snapshot()
		if err := apply(s, &ctx, ghostpriv.ActiveVerifier(), raw); err != nil {
			t.Fatal(err)
		}
		afterIn, afterOut := ghostpriv.Totals(s)
		target := new(big.Int).Add(beforeOut.ToBig(), debit)
		if s.unexpected || len(s.totals) != 1 || s.totals[0].Big().Cmp(target) != 0 ||
			!beforeIn.Eq(afterIn) || afterOut.ToBig().Cmp(target) != 0 || afterOut.Gt(afterIn) {
			t.Fatal("outgoing and incoming totals do not match the reveal")
		}
		paid := new(big.Int)
		check := func(a common.Address, delta *big.Int) {
			t.Helper()
			if len(s.credits) == 0 {
				t.Fatal("missing credit")
			}
			c := s.credits[0]
			s.credits = s.credits[1:]
			expected[a].Add(expected[a], delta)
			paid.Add(paid, delta)
			if c.account != a || c.amount.Cmp(delta) != 0 || c.balance.Cmp(expected[a]) != 0 {
				t.Fatal("credit beneficiary, amount or resulting balance differs")
			}
		}
		if kind == ghosttree.Coin {
			check(party, out)
		}
		check(miner, tip)
		for a, v := range expected {
			if s.GetBalance(a).ToBig().Cmp(v) != 0 {
				t.Fatal("final balance differs from the ordered credits")
			}
		}
		if len(s.credits) != 0 || new(big.Int).Add(paid, new(big.Int).Add(burn, forfeit)).Cmp(debit) != 0 {
			t.Fatal("public credits, fee burn and reserve forfeit do not balance")
		}
		s.RevertToSnapshot(checkpoint)
		if s.Copy().IntermediateRoot(true) != root || len(s.Logs()) != len(parent.Logs()) {
			t.Fatal("discarded settlement changed the starting state")
		}
	}
}
