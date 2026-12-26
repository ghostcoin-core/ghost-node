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

package rawdb

import (
	"bytes"
	"fmt"
	"math"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/metrics"
	"github.com/golang/snappy"
)

// A range stops at the first item that would exceed either byte limit.
// The first item is always returned, even when it exceeds the budget.
func expectedFreezerPrefix(src [][]byte, raw bool, count int, limit uint64) [][]byte {
	rows := src[:min(count, len(src))]
	var disk, decoded uint64
	for i, row := range rows {
		size := len(row)
		if !raw {
			size = len(snappy.Encode(nil, row))
		}
		disk += uint64(size)
		decoded += uint64(len(row))
		if i > 0 && limit != 0 && (disk > limit || decoded > limit) {
			return rows[:i]
		}
	}
	return rows
}

func TestFreezerReadPrefixes(t *testing.T) {
	for _, raw := range []bool{true, false} {
		t.Run(fmt.Sprintf("raw=%t", raw), func(t *testing.T) {
			dir := t.TempDir()
			open := func(readonly bool) *freezerTable {
				f, err := newTable(dir, "prefix", metrics.NilMeter{}, metrics.NilMeter{}, metrics.NilGauge{}, 128, raw, readonly)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if f.index != nil {
						f.Close()
					}
				})
				return f
			}
			f := open(false)
			batch := f.newBatch()
			var rows [][]byte
			for i, size := range []int{0, 19, 81, 7, 94, 49, 37, 0, 70, 22} {
				row := make([]byte, size)
				for j := range row {
					row[j] = byte(31*i + 13*j)
				}
				if i == 2 {
					clear(row) // Exercise the limit on decompressed bytes.
				}
				if err := batch.AppendRaw(uint64(i), row); err != nil {
					t.Fatal(err)
				}
				rows = append(rows, row)
			}
			if err := batch.commit(); err != nil {
				t.Fatal(err)
			}
			if f.headId < 2 {
				t.Fatal("expected several files")
			}
			check := func(from int) {
				t.Helper()
				for i := from; i < len(rows); i++ {
					for _, n := range []int{1, 3, len(rows) + 5} {
						for _, budget := range []uint64{0, 1, 18, 19, 20, 99, 100, 101, 128, 211, 1024} {
							want := expectedFreezerPrefix(rows[i:], raw, n, budget)
							got, err := f.RetrieveItems(uint64(i), uint64(n), budget)
							if err != nil || len(got) != len(want) {
								t.Fatalf("start %d count %d limit %d got %d, want %d, err %v", i, n, budget, len(got), len(want), err)
							}
							for j, item := range got {
								if !bytes.Equal(item, want[j]) || raw && item == nil {
									t.Fatalf("item %d differs in range starting at %d", i+j, i)
								}
							}
						}
					}
				}
			}
			check(0)
			// A request can extend past the last item or beyond uint64.
			// Only the stored suffix should determine how much is read.
			for _, start := range []uint64{0, 1, uint64(len(rows) - 1)} {
				got, err := f.RetrieveItems(start, math.MaxUint64, math.MaxUint64)
				if err != nil || len(got) != len(rows)-int(start) {
					t.Fatalf("suffix from %d got %d, err %v", start, len(got), err)
				}
				for i := range got {
					if !bytes.Equal(got[i], rows[int(start)+i]) {
						t.Fatalf("suffix from %d item %d differs", start, i)
					}
				}
			}
			// A loose budget must not dictate the size of a single read.
			data, sizes, err := f.retrieveItems(1, 1, 2*1024*1024)
			if err != nil || len(sizes) != 1 || len(data) != sizes[0] || cap(data) != len(data) {
				t.Fatalf("size %d capacity %d sizes %v err %v", len(data), cap(data), sizes, err)
			}
			held, err := f.RetrieveItems(1, 4, 0)
			if err != nil {
				t.Fatal(err)
			}
			// Appending to a record (even an empty one) must leave its neighbor intact.
			for _, start := range []uint64{0, 1} {
				pair, err := f.RetrieveItems(start, 2, 0)
				if err != nil || len(pair) != 2 {
					t.Fatalf("pair %d: got %d rows, err %v", start, len(pair), err)
				}
				next := rows[start+1]
				extended := append(pair[0], ^next[0])
				if extended[len(pair[0])] != ^next[0] || !bytes.Equal(pair[1], next) {
					t.Errorf("extending row %d changed an adjacent row", start)
				}
			}
			again, err := f.Retrieve(1)
			if err != nil {
				t.Fatal(err)
			}
			clear(again)
			if raw {
				// The first record has no bytes. An exact one-item read
				// still checks its file, but stopping at a budget does not
				// flush a zero-byte prefix.
				first := f.files[0]
				delete(f.files, 0)
				_, exactErr := f.Retrieve(0)
				clipped, clipErr := f.RetrieveItems(0, 2, 1)
				f.files[0] = first
				if exactErr == nil || exactErr.Error() != "missing data file 0" ||
					clipErr != nil || len(clipped) != 1 || len(clipped[0]) != 0 {
					t.Fatalf("empty record error %v, clipped %v, err %v", exactErr, clipped, clipErr)
				}
			}
			// A later file read failure must discard the completed prefix.
			last := f.files[f.headId]
			delete(f.files, f.headId)
			partial, err := f.RetrieveItems(0, uint64(len(rows)), 0)
			f.files[f.headId] = last
			if err == nil || err.Error() != fmt.Sprintf("missing data file %d", f.headId) || partial != nil {
				t.Fatalf("partial range %d, err %v", len(partial), err)
			}
			if err := f.truncateTail(5); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if got, err := f.Retrieve(5); got != nil || err != errClosed {
				t.Fatalf("closed read returned %x, err %v", got, err)
			}
			for i, item := range held {
				if !bytes.Equal(item, rows[i+1]) {
					t.Fatalf("read %d changed after reread or close", i)
				}
			}
			f = open(true)
			check(5)
			for _, req := range [][2]uint64{{4, 1}, {5, 0}, {uint64(len(rows)), 1}, {math.MaxUint64, math.MaxUint64}} {
				if got, err := f.RetrieveItems(req[0], req[1], 0); got != nil || err != errOutOfBounds {
					t.Fatalf("out of bounds %v got %d err %v", req, len(got), err)
				}
			}
		})
	}
}

func BenchmarkFrozenHeaderReads(b *testing.B) {
	db, err := NewDatabaseWithFreezer(NewMemoryDatabase(), b.TempDir(), "", false)
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	blocks := make([]*types.Block, 1024)
	var parent common.Hash
	for i := range blocks {
		blocks[i] = types.NewBlockWithHeader(&types.Header{
			Number: big.NewInt(int64(i)), Difficulty: big.NewInt(1), ParentHash: parent,
			Root: common.Hash{1, byte(i), byte(i >> 8)}, Time: uint64(i + 1),
			TxHash: types.EmptyTxsHash, ReceiptHash: types.EmptyReceiptsHash, UncleHash: types.EmptyUncleHash,
		})
		parent = blocks[i].Hash()
	}
	if _, err := WriteAncientBlocks(db, blocks, make([]types.Receipts, len(blocks)), big.NewInt(1)); err != nil {
		b.Fatal(err)
	}
	for _, count := range []uint64{1, 16, 192, 1024} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				got := ReadHeaderRange(db, uint64(len(blocks)-1), count)
				if uint64(len(got)) != count {
					b.Fatalf("got %d, want %d", len(got), count)
				}
			}
		})
	}
}
