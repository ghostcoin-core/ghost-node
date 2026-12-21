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

package vm

import (
	"errors"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/params/ghost"
	"github.com/ethereum/go-ethereum/params/vars"
	"github.com/holiman/uint256"
)

// The ordinary commit allowance covers the shared append, total in and
// commit log. Count the extra slot and escrow-total words separately.
type returnAccess struct {
	StateDB
	t             *testing.T
	reads, writes map[common.Hash]int
}

func returnWord(a common.Address, k common.Hash) bool {
	return a == ghost.EscrowAccount || (a == ghost.PrivTotalsAccount && k == ghosttree.Slot(ghostpriv.SlotTotalEscrow))
}

func (a *returnAccess) GetState(addr common.Address, k common.Hash) common.Hash {
	if returnWord(addr, k) {
		a.reads[k]++
	}
	return a.StateDB.GetState(addr, k)
}

func (a *returnAccess) SetState(addr common.Address, k, v common.Hash) {
	if returnWord(addr, k) {
		old := a.StateDB.GetState(addr, k)
		if old == (common.Hash{}) || old == v {
			a.t.Fatal("expected change to a populated escrow word")
		}
		a.writes[k]++
	}
	a.StateDB.SetState(addr, k, v)
}

func TestReturnNativeGas(t *testing.T) {
	for _, amount := range []uint64{500, 1000} {
		for _, extra := range []uint64{0, 1} {
			s := newEscrowSetup(t)
			evm := s.env.evm(escrowBlock, nil).EVM
			trace := &returnAccess{t: t, StateDB: evm.StateDB, reads: make(map[common.Hash]int), writes: make(map[common.Hash]int)}
			evm.StateDB = trace
			caller := NewContract(AccountRef(policySender), AccountRef(s.a), new(uint256.Int), policyTestGas)
			caller.frozen = true
			input := recommitIn(s.markerA, common.Hash{3}, [ghostpriv.SaltSize]byte{}, amount, escrowNote(7, ghostpriv.NoteSize))
			before := s.env.fingerprint()
			_, left, err := evm.Call(caller, ghost.EscrowNativeAddress, input, EscrowRecommitGas-1, new(uint256.Int))
			if !errors.Is(err, ErrOutOfGas) || left != 0 || s.env.fingerprint() != before || len(trace.reads)+len(trace.writes) != 0 {
				t.Fatal("return started before its full charge")
			}
			logs := len(s.env.state.Logs())
			result, left, err := evm.Call(caller, ghost.EscrowNativeAddress, input, EscrowRecommitGas+extra, new(uint256.Int))
			if err != nil || left != extra || len(result) != 32 || common.BytesToHash(result) != ghosttree.Slot(1000-amount) {
				t.Fatalf("return with %d extra gas left %d, error %v", extra, left, err)
			}
			count, topics, bytes := 2, 3, 500
			changes := 3
			if amount == 1000 {
				changes = 8
				count = 3
				topics = 5
				bytes = 532
			}
			all := s.env.state.Logs()[logs:]
			if len(all) != count || len(trace.reads) != 9 || len(trace.writes) != changes {
				t.Fatal("wrong log or storage count")
			}
			for _, l := range all {
				topics -= len(l.Topics)
				bytes -= len(l.Data)
			}
			total := ghosttree.Slot(ghostpriv.SlotTotalEscrow)
			if topics != 0 || bytes != 0 || trace.reads[total] != 1 || trace.writes[total] != 1 {
				t.Fatal("unexpected log size or totals access")
			}
			for i := byte(0); i < ghostpriv.EscrowSlotWords; i++ {
				k := ghostpriv.EscrowSlotKey(s.markerA, i)
				changed := i == 1 || i == 2 || (amount == 1000 && i != 3)
				reads := 1
				if i == 1 {
					reads++
				}
				if trace.reads[k] != reads || trace.writes[k] > 1 || (trace.writes[k] == 1) != changed {
					t.Fatalf("unexpected access to word %d", i)
				}
			}
		}
	}
	// Conservative comparison for an ordinary closing return. Price a
	// changed word once, the remaining read, the warm reread of the balance
	// word, the call, F, salt and note, and only the two extra logs.
	const reserve = ghost.CommitExecutionGas + 8*vars.SstoreResetGasEIP2200 +
		vars.ColdSloadCostEIP2929 + 2*vars.WarmStorageReadCostEIP2929 +
		(32+ghostpriv.SaltSize+ghostpriv.NoteSize)*vars.TxDataNonZeroGasEIP2028 +
		2*vars.LogGas + 4*vars.LogTopicGas + 64*vars.LogDataGas
	if reserve != 251_910 {
		t.Fatalf("revisit return budget %d", reserve)
	}
	t.Logf("ordinary append %d, closing return comparison %d", ghost.CommitExecutionGas, reserve)
}
