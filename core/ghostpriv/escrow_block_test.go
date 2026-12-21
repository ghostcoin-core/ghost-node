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
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params/ghost"
	"github.com/ethereum/go-ethereum/params/types/genesisT"
	"github.com/holiman/uint256"
)

// Each return consumes a distinct already funded slot. The setup is outside
// the measured block. Use the same parent for every mix and fee schedule.
const returnSlots = 270

func returnMarker(i int) common.Hash {
	return testMarker(fmt.Sprintf("protected return %d", i))
}

func returnSlot(i int) *ghostpriv.EscrowSlot {
	m := returnMarker(i)
	policy := actionPolicyA
	if i == 0 {
		policy = ghost.GuardAddress
	}
	return &ghostpriv.EscrowSlot{
		Policy: policy, Out: actionOut(), Timestamp: ghost.InternalNetTimestamp,
		ParamsHash: ghosttree.K("ghost/test-params", m[:]),
		ActionTag:  testActionTag(m), ActionSalt: testActionSalt(m),
		Instr: common.BytesToHash(addrC[:]),
	}
}

func returnFixture(t *testing.T) *fixture {
	t.Helper()
	alloc := actionAlloc()
	alloc[ghost.GuardAddress] = genesisT.GenesisAccount{Code: ghost.GuardRuntimeCode, Balance: new(big.Int)}
	reg := allocRegistry{alloc}
	ghost.RegisterPolicy(reg, ghost.GuardAddress, 0, crypto.Keccak256Hash(ghost.GuardRuntimeCode))
	st, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Open through the ordinary state implementation. Copy only the slot
	// and accounting words into the allocation, without any opening logs.
	for i := 0; i <= returnSlots; i++ {
		m := returnMarker(i)
		if err := ghostpriv.OpenEscrowSlot(st, m, returnSlot(i)); err != nil {
			t.Fatal(err)
		}
		for j := byte(0); j < ghostpriv.EscrowSlotWords; j++ {
			k := ghostpriv.EscrowSlotKey(m, j)
			reg.SetState(ghost.EscrowAccount, k, st.GetState(ghost.EscrowAccount, k))
		}
	}
	reg.SetNonce(ghost.EscrowAccount, st.GetNonce(ghost.EscrowAccount))
	reg.SetNonce(ghost.PrivTotalsAccount, st.GetNonce(ghost.PrivTotalsAccount))
	backing := common.Hash(ghostpriv.TotalEscrow(st).Bytes32())
	for _, i := range []uint64{ghostpriv.SlotTotalIn, ghostpriv.SlotTotalOut, ghostpriv.SlotTotalEscrow} {
		reg.SetState(ghost.PrivTotalsAccount, ghosttree.Slot(i), backing)
	}
	return newFixture(t, ghost.MaxBlockGasLimit, alloc)
}

type returnMix struct {
	closed, partial, deposits, transfers int
	guard                                *ghostpriv.Action
}

func (m returnMix) appends() int {
	count := m.closed + m.partial + m.deposits
	if m.guard != nil {
		count++
	}
	return count
}

// One signed call per slot through its registered frozen policy. Stop when
// the next declared limit no longer fits. A transfer can use the tail.
func fillReturns(f *fixture, b *core.BlockGen, pattern string, guard *ghostpriv.Action) returnMix {
	m := returnMix{guard: guard}
	if guard != nil {
		b.AddTx(actionTx(f.t, guard))
	}
	for n := uint64(0); ; n++ {
		var tx *types.Transaction
		kind := pattern[n%uint64(len(pattern))]
		switch kind {
		case 'c', 'p':
			idx := m.closed + m.partial + 1
			if idx > returnSlots {
				f.t.Fatal("too few funded slots")
			}
			value := actionOut().Uint64()
			if kind == 'p' {
				value /= 2
			}
			marker := returnMarker(idx)
			input := nativeRecommitIn(marker, ghosttree.K("ghost/test-return", marker[:]), value, testNote(byte(idx)))
			tx = f.callTx(keyA, n, actionPolicyA, new(big.Int), input, 36_000+vm.EscrowRecommitGas)
		case 'd':
			c := testCoin(fmt.Sprintf("deposit %d", n), actionOut().ToBig())
			c.note = testNote(byte(n))
			tx = f.commitTx(keyA, n, c)
		case 't':
		default:
			f.t.Fatal("unknown block mix")
		}
		if tx == nil || tx.Gas() > b.Gas() {
			if 21_000+accountExtraGas > b.Gas() {
				break
			}
			tx = f.callTx(keyA, n, addrB, big.NewInt(1), nil, 21_000)
			kind = 't'
		}
		b.AddTx(tx)
		switch kind {
		case 'c':
			m.closed++
		case 'p':
			m.partial++
		case 'd':
			m.deposits++
		case 't':
			m.transfers++
		}
	}
	if b.Gas() >= 21_000+accountExtraGas {
		f.t.Fatal("an ordinary transfer still fits")
	}
	for kind, count := range map[rune]int{'c': m.closed, 'p': m.partial, 'd': m.deposits, 't': m.transfers} {
		if strings.ContainsRune(pattern, kind) && count == 0 {
			f.t.Fatalf("missing %c in %q", kind, pattern)
		}
	}
	return m
}

// Verify the resulting state and the persisted receipt sequence, including
// the inner effect. A successful outer transaction alone does not show that
// the policy returned the coin.
func (m returnMix) check(t *testing.T, st *state.StateDB, receipts types.Receipts) {
	t.Helper()
	expected := m.appends()
	if len(receipts) != expected+m.transfers || coinLeafCount(st) != uint64(expected) {
		t.Fatalf("receipts %d, leaves %d, expected %d appends and %d transfers", len(receipts), coinLeafCount(st), expected, m.transfers)
	}
	out := actionOut().Uint64()
	hidden := new(big.Int)
	spent := new(big.Int)
	account := new(big.Int).Set(startBal)
	add := func(x *big.Int, v uint64) { x.Add(x, new(big.Int).SetUint64(v)) }
	var closed, partial, deposits, transfers int
	for i, r := range receipts {
		if r.Status != types.ReceiptStatusSuccessful {
			t.Fatalf("transaction %d failed", i)
		}
		guard := m.guard != nil && i == 0
		logs := r.Logs
		if guard {
			result := resultOf(t, logs, returnMarker(0))
			if !result.success || result.nonce != m.guard.Nonce || !result.debit.Eq(m.guard.Debit) ||
				result.gasUsed != 3_678+vm.EscrowRecommitGas || r.GasUsed != ghostpriv.GasAction ||
				len(logs) != 4 || len(logs[3].Topics) != 2 || logs[3].Topics[0] != ghosttree.K(ghostpriv.TagActionResult) {
				t.Fatalf("Guard result %+v gas %d", result, r.GasUsed)
			}
			logs = logs[:len(logs)-1]
		} else {
			if r.EffectiveGasPrice == nil || r.EffectiveGasPrice.Sign() <= 0 {
				t.Fatal("missing gas price")
			}
			account.Sub(account, new(big.Int).Mul(new(big.Int).SetUint64(r.GasUsed), r.EffectiveGasPrice))
		}
		if len(logs) == 0 {
			transfers++
			account.Sub(account, big.NewInt(1))
			if r.GasUsed != 21_000+accountExtraGas {
				t.Fatal("unexpected transfer cost")
			}
			continue
		}
		first := logs[0]
		if first.Address != ghosttree.TreeAccount(ghosttree.Coin) || len(first.Topics) != 1 || first.Topics[0] != ghosttree.K(ghostpriv.TagCommitReceipt) || len(first.Data) != 468 {
			t.Fatal("wrong commit receipt")
		}
		if len(logs) == 1 {
			if common.BytesToHash(first.Data[40:72]) != ghosttree.Slot(out) {
				t.Fatal("deposit amount changed")
			}
			deposits++
			account.Sub(account, actionOut().ToBig())
			add(hidden, out)
			continue
		}
		idx := closed + partial + 1
		amount := out
		var debit uint64
		switch {
		case guard:
			idx = 0
			debit = m.guard.Debit.Uint64()
			amount -= debit
		case len(logs) == 2:
			partial++
			amount /= 2
		case len(logs) == 3:
			closed++
		default:
			t.Fatal("unexpected slot log count")
		}
		marker := returnMarker(idx)
		slot, ok := ghostpriv.ReadEscrowSlot(st, marker)
		left := out - debit - amount
		wantNonce := uint64(0)
		if guard {
			wantNonce = 1
		}
		if !ok || !slot.Balanced() || slot.ActionNonce != wantNonce || slot.Open != (left != 0) || !slot.Remaining.Eq(uint256.NewInt(left)) ||
			!slot.Recommitted.Eq(uint256.NewInt(amount)) || !slot.ActionDebits.Eq(uint256.NewInt(debit)) {
			t.Fatalf("slot %d does not balance", idx)
		}
		if (left == 0) != (len(logs) == 3) || common.BytesToHash(first.Data[40:72]) != ghosttree.Slot(amount) {
			t.Fatal("wrong closure or committed value")
		}
		for j, l := range logs[1:] {
			name, value := ghostpriv.TagSlotRecommitted, amount
			if j == 1 {
				name, value = ghostpriv.TagSlotClosed, 0
			}
			if l.Address != ghost.EscrowAccount || len(l.Topics) != 2 || l.Topics[0] != ghosttree.K(name) || l.Topics[1] != marker || len(l.Data) != 32 || common.BytesToHash(l.Data) != ghosttree.Slot(value) {
				t.Fatalf("wrong slot event for slot %d", idx)
			}
		}
		add(hidden, amount)
		add(spent, amount+debit)
	}
	if closed != m.closed || partial != m.partial || deposits != m.deposits || transfers != m.transfers {
		t.Fatalf("wrong transaction mix, found %d full, %d partial, %d deposits, %d transfers", closed, partial, deposits, transfers)
	}
	if st.GetBalance(addrA).ToBig().Cmp(account) != 0 || st.GetNonce(addrA) != uint64(closed+partial+deposits+transfers) ||
		st.GetBalance(addrB).ToBig().Cmp(new(big.Int).Add(startBal, big.NewInt(int64(transfers)))) != 0 {
		t.Fatal("wrong sender balance, nonce or recipient credits")
	}
	initial := new(big.Int).Mul(actionOut().ToBig(), big.NewInt(returnSlots+1))
	in, outTotal := totals(st)
	if outTotal.Cmp(initial) != 0 || new(big.Int).Sub(in, outTotal).Cmp(hidden) != 0 || new(big.Int).Sub(initial, ghostpriv.TotalEscrow(st).ToBig()).Cmp(spent) != 0 {
		t.Fatal("hidden or escrow total changed by the wrong amount")
	}
}

// The balance is packed next to a second 96-bit amount and a height. Check
// every bit of the word against the complete slot decoder, including absence.
func TestEscrowRemaining(t *testing.T) {
	st, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()), nil)
	if err != nil {
		t.Fatal(err)
	}
	marker := returnMarker(2)
	key := ghostpriv.EscrowSlotKey(marker, 1)
	check := func() {
		t.Helper()
		slot, ok := ghostpriv.ReadEscrowSlot(st, marker)
		want := new(uint256.Int)
		if ok {
			want = slot.Remaining
		}
		if got := ghostpriv.ReadEscrowRemaining(st, marker); !got.Eq(want) {
			t.Fatalf("got %s want %s", got, want)
		}
	}
	check()
	for bit := 0; bit < 256; bit++ {
		var w common.Hash
		w[bit/8] = 1 << (bit % 8)
		st.SetState(ghost.EscrowAccount, key, w)
		check()
	}
	var full common.Hash
	for i := range full {
		full[i] = 0xff
	}
	st.SetState(ghost.EscrowAccount, key, full)
	check()
	st.SetState(ghost.EscrowAccount, key, common.Hash{})
	st.SetState(ghost.EscrowAccount, ghostpriv.EscrowSlotKey(marker, 0), full)
	check()
}
