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

package ghostpriv_test

import (
	"errors"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params/ghost"
	"github.com/holiman/uint256"
)

// Track actual provisional tree writes even when the node undoes them.
type appendTrace struct {
	*state.StateDB
	tree   common.Address
	writes int
}

func (s *appendTrace) SetState(a common.Address, key, v common.Hash) {
	if a == s.tree {
		s.writes++
	}
	s.StateDB.SetState(a, key, v)
}

// TestCommitJournal checks the rollback path common to a version two coin
// and data deposit. The saturated supply counter is a synthetic boundary
// for this unit test. Normal deposits use the unmodified genesis state.
func TestCommitJournal(t *testing.T) {
	f := newFixture(t, 5*ghostpriv.GasPriv, nil)
	chain := f.newChain()
	salt := &[ghostpriv.SaltSize]byte{0x31}
	tag := ghosttree.LookupTag{0x49}
	fp := common.Hash{0x37}
	for _, k := range []ghosttree.Kind{ghosttree.Coin, ghosttree.Data} {
		st, err := chain.State()
		if err != nil {
			t.Fatal(err)
		}
		start := st.Copy().IntermediateRoot(true)
		funds := new(uint256.Int).Set(st.GetBalance(addrA))
		cost := new(uint256.Int).Set(ghostpriv.DataReserve)
		if k == ghosttree.Coin {
			cost.SetUint64(1)
		}
		apply := func(st ghostpriv.StateDB) error {
			if k == ghosttree.Coin {
				return ghostpriv.ApplyCommit(st, 1, addrA, &ghostpriv.Commit{F: fp, Value: cost, Salt: salt, Tag: tag})
			}
			return ghostpriv.ApplyDataCommit(st, 1, addrA, &ghostpriv.DataCommit{F: fp, Salt: salt, Tag: tag})
		}
		// Discarding the failed commit preserves older changes and logs.
		base := st.Snapshot()
		var max common.Hash
		for i := range max {
			max[i] = 0xff
		}
		st.SetState(ghost.PrivTotalsAccount, ghosttree.Slot(ghostpriv.SlotTotalIn), max)
		st.AddLog(&types.Log{Data: []byte{8}})
		full := st.Copy().IntermediateRoot(true)
		trace := &appendTrace{StateDB: st, tree: ghosttree.TreeAccount(k)}
		if err := apply(trace); !errors.Is(err, ghostpriv.ErrTotals) || trace.writes == 0 {
			t.Fatalf("kind %v did not reach the total check after appending (%v)", k, err)
		}
		if st.Copy().IntermediateRoot(true) != full || !st.GetBalance(addrA).Eq(funds) || len(st.Logs()) != 1 {
			t.Fatalf("kind %v left effects or erased earlier work", k)
		}
		st.RevertToSnapshot(base)

		// The same input works on a fresh counter. All three effects
		// disappear together on rollback, including its lookup entry.
		base = st.Snapshot()
		if err := apply(st); err != nil {
			t.Fatal(err)
		}
		in, out := ghostpriv.Totals(st)
		recorded, ok, err := ghosttree.LookupEntry(st, k, 0)
		if !ok || err != nil || recorded != tag || !in.Eq(cost) || !out.IsZero() ||
			!new(uint256.Int).Add(st.GetBalance(addrA), cost).Eq(funds) ||
			len(st.Logs()) != 1 || st.Logs()[0].Index != 0 {
			t.Fatalf("kind %v did not retain the correct deposit and lookup (%v)", k, err)
		}
		st.RevertToSnapshot(base)
		_, ok, err = ghosttree.LookupEntry(st, k, 0)
		if ok || err != nil || st.Copy().IntermediateRoot(true) != start || len(st.Logs()) != 0 {
			t.Fatalf("kind %v did not return to its starting state (%v)", k, err)
		}
	}
}
