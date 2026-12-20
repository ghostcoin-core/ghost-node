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
	"errors"
	"reflect"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params/ghost"
)

// lateFailure exercises the error return after the real marker and index writes.
// A consistent supply would already exclude this overflow in the backstop.
// The injected read exists only to reach the rollback path in a local test.
type lateFailure struct {
	*state.StateDB
	kind    ghosttree.Kind
	marker  common.Hash
	tripped bool
}

func (s *lateFailure) GetState(a common.Address, slot common.Hash) common.Hash {
	if a == ghost.PrivTotalsAccount && slot == ghosttree.Slot(ghostpriv.SlotTotalOut) &&
		ghosttree.IsSpent(s.StateDB, s.kind, s.marker) {
		s.tripped = true
		var max common.Hash
		for i := range max {
			max[i] = 0xff
		}
		return max
	}
	return s.StateDB.GetState(a, slot)
}

// CheckRevealRollback tests both the reveal's internal error recovery and an
// enclosing snapshot discarded after a success. All passes use the caller's
// original proof, active verifier and an uncommitted in-memory state.
func CheckRevealRollback(t interface {
	Helper()
	Fatal(...any)
	Fatalf(string, ...any)
}, st *state.StateDB, kind ghosttree.Kind, marker common.Hash,
	apply func(ghostpriv.StateDB) error) {
	t.Helper()
	if ghosttree.IsSpent(st, kind, marker) || len(st.Logs()) != 0 {
		t.Fatal("expected a clean parent and an available input")
	}
	parent := st.Copy().IntermediateRoot(true)
	// An older log in the same transaction must survive both nested reverts.
	outer := st.Snapshot()
	st.AddLog(&types.Log{Data: []byte{17}})
	prior := *st.Logs()[0]
	intact := func(stage string) {
		t.Helper()
		logs := st.Logs()
		if st.Copy().IntermediateRoot(true) != parent || ghosttree.IsSpent(st, kind, marker) ||
			len(logs) != 1 || !reflect.DeepEqual(prior, *logs[0]) {
			t.Fatalf("%s changed the parent state, spent the input or damaged earlier logs", stage)
		}
	}
	fail := &lateFailure{StateDB: st, kind: kind, marker: marker}
	if err := apply(fail); !fail.tripped || !errors.Is(err, ghostpriv.ErrTotals) {
		t.Fatalf("did not encounter the controlled failure after marking (%v)", err)
	}
	intact("failed reveal")
	checkpoint := st.Snapshot()
	run := func() (common.Hash, *types.Log) {
		t.Helper()
		if err := apply(st); err != nil {
			t.Fatalf("retry failed (%v)", err)
		}
		logs := st.Logs()
		if !ghosttree.IsSpent(st, kind, marker) || len(logs) != 2 ||
			logs[1].Index != prior.Index+1 || len(logs[1].Topics) != 2 || logs[1].Topics[1] != marker {
			t.Fatal("the retry must retain one mark and one corresponding log")
		}
		return st.Copy().IntermediateRoot(true), logs[1]
	}
	first, log := run()
	st.RevertToSnapshot(checkpoint)
	intact("discarded reveal")
	again, retry := run()
	if first == parent || again != first || !reflect.DeepEqual(log, retry) {
		t.Fatal("replaying a reverted reveal changed the state or log")
	}
	st.RevertToSnapshot(outer)
	if len(st.Logs()) != 0 || st.Copy().IntermediateRoot(true) != parent || ghosttree.IsSpent(st, kind, marker) {
		t.Fatal("outer rollback lost the starting state")
	}
}
