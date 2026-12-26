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

package ghostpriv

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/types"
)

// One of each accepted shape, including the old note lengths.
func recordLogs() []*types.Log {
	coin := ghosttree.TreeAccount(ghosttree.Coin)
	data := ghosttree.TreeAccount(ghosttree.Data)
	logs := []*types.Log{
		{Address: coin, Topics: []common.Hash{topicCommit}, Data: make([]byte, 72+NoteSize+SaltSize)},
		{Address: coin, Topics: []common.Hash{topicCommit}, Data: make([]byte, 72+NoteSize)},
		{Address: coin, Topics: []common.Hash{topicCommit}, Data: make([]byte, oldSaltedCommitLogSize)},
		{Address: coin, Topics: []common.Hash{topicReveal, {1}}, Data: make([]byte, revealLogSize)},
		{Address: coin, Topics: []common.Hash{topicReveal, {2}}, Data: make([]byte, revealLogSizeV1)},
		{Address: coin, Topics: []common.Hash{topicPolicyReveal, {3}}, Data: make([]byte, policyRevealLogSize)},
		{Address: data, Topics: []common.Hash{topicDataCommit}, Data: make([]byte, 40+NoteSize+SaltSize)},
		{Address: data, Topics: []common.Hash{topicDataCommit}, Data: make([]byte, 40+NoteSize)},
		{Address: data, Topics: []common.Hash{topicDataReveal, {4}}, Data: make([]byte, 21)},
	}
	for i, log := range logs {
		for j := range log.Data {
			log.Data[j] = byte(i*23 + j)
		}
	}
	return logs
}

func TestHistoryRecordRun(t *testing.T) {
	logs := recordLogs()
	coin, data := logs[0].Address, logs[6].Address
	unrelated := &types.Log{}
	gapLogs := make([]*types.Log, 11)
	for i := range gapLogs {
		gapLogs[i] = unrelated
	}
	for _, gap := range []*types.Receipt{nil, {}, {Logs: []*types.Log{nil}}, {Logs: gapLogs}} {
		// Skip the first two entries once. Continue at zero in the next
		// receipt, counting each of the three coin reveals twice.
		rs := types.Receipts{{Logs: logs[:4]}, {Logs: logs[4:]}, gap, {Logs: logs}}
		if n := historyRecordRun(rs, 2, coin, data); n != 10 {
			t.Fatalf("got %d records before %v, want 10", n, gap)
		}
	}
}

func TestHistoryRecordRunAcrossGaps(t *testing.T) {
	logs := recordLogs()
	coin, data := logs[0].Address, logs[6].Address
	rs := types.Receipts{{Logs: []*types.Log{logs[0], {}, logs[3], {}, {}, logs[8]}}}
	if got := historyRecordRun(rs, 0, coin, data); got != 4 {
		t.Fatalf("got %d records across isolated gaps, want 4", got)
	}
}

func TestHistoryRecordsGrowth(t *testing.T) {
	logs := recordLogs()
	var rs types.Receipts
	for i := 0; i < 12; i++ {
		rs = append(rs, &types.Receipt{Logs: logs[:i%9]}, &types.Receipt{Logs: logs[i%9:]})
		if i%3 == 0 {
			rs = append(rs, &types.Receipt{Logs: []*types.Log{{}}})
		}
	}
	// Single calls cannot reserve a later run or use another log's salt.
	var want []ghosttree.Record
	for _, r := range rs {
		for _, l := range r.Logs {
			single, err := HistoryRecords(types.Receipts{{Logs: []*types.Log{l}}})
			if err != nil {
				t.Fatal(err)
			}
			want = append(want, single...)
		}
	}
	got, err := HistoryRecords(rs)
	if err != nil || len(got) != 12*12 || !reflect.DeepEqual(got, want) {
		t.Fatalf("combined history differs from individual logs, length %d, error %v", len(got), err)
	}
	for _, rs := range []types.Receipts{nil, {}, {{}, {Logs: []*types.Log{{}}}}} {
		if out, err := HistoryRecords(rs); err != nil || out != nil {
			t.Fatalf("empty result %v, %v", out, err)
		}
	}
}

func TestHistoryRecordSaltOwnership(t *testing.T) {
	logs := recordLogs()
	salted := []*types.Log{logs[0], logs[2], logs[6]}
	var rs types.Receipts
	for i := 0; i < 2*historySaltChunk+5; i++ {
		// Repeat source pointers both within and across calls.
		rs = append(rs, &types.Receipt{Logs: []*types.Log{salted[i%len(salted)]}})
	}
	seen := make(map[*[SaltSize]byte]bool)
	for round := 0; round < 2; round++ {
		items, err := HistoryRecords(rs)
		if err != nil || len(items) != len(rs) {
			t.Fatal(err, len(items))
		}
		for i, r := range items {
			data := rs[i].Logs[0].Data
			wire := data[len(data)-SaltSize:]
			if r.Salt == nil || seen[r.Salt] || !bytes.Equal(r.Salt[:], wire) {
				t.Fatalf("bad salt at record %d, round %d", i, round)
			}
			seen[r.Salt] = true
			before := wire[0]
			r.Salt[0] ^= 0xff
			if wire[0] != before {
				t.Fatalf("output changed input %d", i)
			}
			wire[1] ^= 0xff
			if r.Salt[1] == wire[1] {
				t.Fatalf("input changed output %d", i)
			}
			wire[1] ^= 0xff
		}
	}
}

func TestHistoryRecordFirstError(t *testing.T) {
	logs := recordLogs()
	bad := &types.Log{Address: logs[0].Address, Topics: logs[0].Topics, Data: []byte{1}}
	for _, later := range []types.Receipts{{nil}, {{Logs: []*types.Log{nil}}}, {{Logs: []*types.Log{bad}}}} {
		// Even if sizing reaches the later entry, the original shape
		// error must win, without exposing any partial records.
		input := types.Receipts{{Logs: logs[:1]}, {Logs: []*types.Log{{}, bad}}}
		out, err := HistoryRecords(append(input, later...))
		if out != nil || !errors.Is(err, ErrReceiptLog) || err.Error() != fmt.Sprintf("%v: receipt 1, log 1", ErrReceiptLog) {
			t.Fatalf("got %v, %v", out, err)
		}
	}
}

func TestHistoryRecordsMissingEntries(t *testing.T) {
	logs := recordLogs()
	full := &types.Receipt{Logs: logs}
	bad := &types.Log{Address: logs[0].Address}
	for _, tc := range []struct {
		name string
		rs   types.Receipts
		at   string
	}{
		{"first receipt", types.Receipts{nil, full}, "receipt 0"},
		{"later receipt", types.Receipts{full, {}, nil, {Logs: []*types.Log{bad}}}, "receipt 2"},
		{"first log", types.Receipts{{Logs: []*types.Log{nil, logs[0]}}, full}, "receipt 0, log 0"},
		{"later log", types.Receipts{full, {Logs: []*types.Log{{}, logs[3], nil, bad}}, nil}, "receipt 1, log 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := HistoryRecords(tc.rs)
			if out != nil || !errors.Is(err, ErrReceiptLog) || err.Error() != fmt.Sprintf("%v: %s", ErrReceiptLog, tc.at) {
				t.Fatalf("got %v, %v", out, err)
			}
		})
	}
	if out, err := HistoryRecords(types.Receipts{{}, {Logs: []*types.Log{}}, full}); err != nil || len(out) != 12 {
		t.Fatalf("empty receipt interrupted valid records: got %d, %v", len(out), err)
	}
}

func BenchmarkHistoryRecords(b *testing.B) {
	logs := recordLogs()
	salted := []*types.Log{logs[0], logs[6]}
	for _, n := range []int{1, 8, 32, 128} {
		b.Run(fmt.Sprintf("salted/%d", n), func(b *testing.B) {
			rs := make(types.Receipts, n)
			for i := range rs {
				rs[i] = &types.Receipt{Logs: []*types.Log{salted[i%len(salted)]}}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if out, err := HistoryRecords(rs); err != nil || len(out) != n {
					b.Fatal(len(out), err)
				}
			}
		})
	}
}
