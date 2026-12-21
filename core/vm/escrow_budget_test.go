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
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params/ghost"
	"github.com/ethereum/go-ethereum/params/vars"
	"github.com/holiman/uint256"
)

// Estimate for a future schedule. Reuse the existing escrow allowance,
// include the ordinary coin append, and budget the three logs emitted by
// a closing recommit. This does not change the network charge.
const (
	closingBytes  = 8 + 32 + 32 + ghostpriv.NoteSize + ghostpriv.SaltSize + 2*32
	closingLogGas = 3*vars.LogGas + 5*vars.LogTopicGas + closingBytes*vars.LogDataGas
	closingBudget = 31_000 + ghost.CommitExecutionGas + closingLogGas
)

type escrowWork struct {
	*state.StateDB
	reads, writes, logBytes, topics, logs int
}

func (w *escrowWork) GetState(a common.Address, k common.Hash) common.Hash {
	w.reads++
	return w.StateDB.GetState(a, k)
}
func (w *escrowWork) SetState(a common.Address, k, v common.Hash) {
	w.writes++
	w.StateDB.SetState(a, k, v)
}
func (w *escrowWork) AddLog(l *types.Log) {
	w.logs++
	w.logBytes += len(l.Data)
	w.topics += len(l.Topics)
	w.StateDB.AddLog(l)
}

// TestGuardCancelBudget records what the compiled Guard forwards to the
// native after loading the slot and checking the action. A higher charge
// must leave enough gas to finish this path under the fixed call limit.
func TestGuardCancelBudget(t *testing.T) {
	s := newGuardCancelSetup(t)
	action := s.settle(s.marker, 150)
	tracer := new(nativeTracer)
	s.tx = &TxContext{Origin: ghost.ActionCallerAddress, GasPrice: new(big.Int)}
	evm := s.at(guardOpenHeight+1, guardOpenTime+30, action, tracer)
	_, left, err := evm.Call(AccountRef(ghost.ActionCallerAddress), s.guard, s.input(850), ghostpriv.ActionCallGas, new(uint256.Int))
	if err != nil {
		t.Fatal(err)
	}
	var forwarded uint64
	for _, f := range tracer.native {
		if f.used == EscrowRecommitGas && f.err == nil {
			forwarded = f.gas
		}
	}
	slot := s.escrowSlot(s.marker)
	if forwarded == 0 || slot.Open || !slot.Balanced() || !slot.Recommitted.Eq(uint256.NewInt(850)) || coinLeaves(s.policyEnv) != 1 {
		t.Fatal("wrong Guard result")
	}
	if closingBudget != 238_256 || forwarded < closingBudget || left+EscrowRecommitGas <= closingBudget {
		t.Fatal("compiled Guard has insufficient gas for the proposed budget")
	}
	t.Logf("action=%d forwarded=%d charge=%d left=%d", ghostpriv.ActionCallGas, forwarded, EscrowRecommitGas, left)
}

// TestEscrowAppendWork measures independent complete cancellations in one
// state, with distinct slots and notes. This exercises the real append,
// backing totals, escrow storage, receipts and trie finalization. It is a
// component measurement, excluding other transaction and block work.
func TestEscrowAppendWork(t *testing.T) {
	env := newPolicyEnv(t)
	owner := env.mustCreatePolicy(1, saltOf(1), nativeCallerCode(CALL, false))
	n := int(ghost.MaxBlockGasLimit / ghost.CommitExecutionGas)
	markers := make([]common.Hash, n)
	for i := range markers {
		markers[i] = ghosttree.K("ghost/cancellation-case", word(uint64(i)))
		env.openSlot(markers[i], owner, 1000)
	}
	root, err := env.state.Commit(1, true)
	if err != nil {
		t.Fatal(err)
	}
	db, err := state.New(root, env.state.Database(), nil)
	if err != nil {
		t.Fatal(err)
	}
	env.state = db
	w := &escrowWork{StateDB: db}
	start := time.Now()
	for i, marker := range markers {
		var note [ghostpriv.NoteSize]byte
		copy(note[:], escrowNote(byte(i), len(note)))
		err := ghostpriv.RecommitEscrowSlot(w, 2, owner, marker, ghosttree.K("ghost/cancellation-coin", marker[:]), [ghostpriv.SaltSize]byte{byte(i)}, uint256.NewInt(1000), note)
		if err != nil {
			t.Fatal(err)
		}
	}
	elapsed := time.Since(start)
	if coinLeaves(env) != uint64(n) || w.logs != 3*n || w.topics != 5*n || w.logBytes != closingBytes*n {
		t.Fatalf("unexpected result %d leaves, %d logs", coinLeaves(env), w.logs)
	}
	if w.reads > 30*n || w.writes > 12*n {
		t.Fatalf("work for %d cancellations grew to %d reads, %d writes", n, w.reads, w.writes)
	}
	start = time.Now()
	after, err := db.Commit(2, true)
	if err != nil || after == root {
		t.Fatalf("commit failed or root unchanged: %v", err)
	}
	if ghosttree.Release.Depth == 32 && n == 150 && after != common.HexToHash("0xff5bdb44e5e9e46e0df9bc5154a24a4828f6803e4d914449fbc6c1d612756d69") {
		t.Fatalf("root differs from the full frontier reader: %s", after)
	}
	t.Logf("complete=%d state reads=%d writes=%d logs=%d topics=%d data=%d appends=%s trie commit=%s root=%s", n, w.reads, w.writes, w.logs, w.topics, w.logBytes, elapsed, time.Since(start), after)
	db, err = state.New(after, db.Database(), nil)
	if err != nil {
		t.Fatal(err)
	}
	env.state = db
	for _, m := range markers {
		slot := env.escrowSlot(m)
		if slot.Open || !slot.Balanced() || !slot.Recommitted.Eq(uint256.NewInt(1000)) {
			t.Fatal("state did not survive commit")
		}
	}
}
