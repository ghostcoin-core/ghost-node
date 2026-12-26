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
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/rlp"
)

// Exercise both sources, including an error fallback after the first read.
// Any second read would see a different batch.
type historyReceiptSource struct {
	ethdb.Database
	hash         common.Hash
	ancient      bool
	wire         []byte
	views, reads int
}

func (db *historyReceiptSource) ReadAncients(fn func(ethdb.AncientReaderOp) error) error {
	db.views++
	return fn(db)
}

func (db *historyReceiptSource) Ancient(kind string, number uint64) ([]byte, error) {
	if kind == ChainFreezerHashTable && db.ancient {
		return db.hash[:], nil
	}
	if kind == ChainFreezerReceiptTable && db.ancient && number == 7 {
		return db.load(), nil
	}
	return nil, nil
}

func (db *historyReceiptSource) Get(key []byte) ([]byte, error) {
	if db.ancient || !bytes.Equal(key, blockReceiptsKey(7, db.hash)) {
		return nil, fmt.Errorf("unexpected key %x", key)
	}
	return db.load(), nil
}

func (db *historyReceiptSource) load() []byte {
	db.reads++
	if db.reads > 1 {
		return []byte{0xc0}
	}
	return db.wire
}

func TestReadHistoryReceipts(t *testing.T) {
	encode := func(x any) []byte {
		data, err := rlp.EncodeToBytes(x)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	good := storedReceiptRLP{PostStateOrStatus: []byte{1}, CumulativeGasUsed: 7, Logs: []*types.Log{{Address: common.Address{42}, Topics: []common.Hash{{5}, {6}}, Data: []byte{8, 9}}}}
	failed := storedReceiptRLP{CumulativeGasUsed: 4}
	root := storedReceiptRLP{PostStateOrStatus: common.Hash{7}.Bytes(), CumulativeGasUsed: 11, Logs: good.Logs}
	invalid := storedReceiptRLP{PostStateOrStatus: []byte{2}, CumulativeGasUsed: 12}
	batch := encode([]storedReceiptRLP{failed, good, root})
	cases := []struct {
		name  string
		wire  []byte
		count int
	}{
		{"missing", nil, 3},
		{"empty", []byte{0xc0}, 1},
		{"exact", batch, 3},
		{"short hint", batch, 1},
		{"long hint", batch, 6},
		{"no hint", batch, 0},
		{"oversize hint", batch, len(batch)/4 + 1},
		{"minimum row", encode([]storedReceiptRLP{failed}), 1},
		{"invalid status", encode([]storedReceiptRLP{good, invalid}), 2},
		{"row shape", encode([]rlp.RawValue{encode(good), {0xc0}}), 2},
		{"trailing value", append(bytes.Clone(batch), 0xc0), 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, ancient := range []bool{false, true} {
				db := &historyReceiptSource{hash: common.Hash{1}, ancient: ancient, wire: bytes.Clone(tc.wire)}
				want := ReadRawReceipts(db, db.hash, 7)
				db.reads, db.views = 0, 0
				got := ReadHistoryReceipts(db, db.hash, 7, tc.count)
				if db.reads != 1 || db.views != 1 || !bytes.Equal(db.wire, tc.wire) {
					t.Fatalf("source changed, reads %d views %d", db.reads, db.views)
				}
				for i, r := range want {
					if r.Bloom != types.CreateBloom(types.Receipts{r}) {
						t.Fatalf("ordinary bloom %d", i)
					}
					if tc.count > 0 && tc.count <= len(tc.wire)/4 {
						r.Bloom = types.Bloom{}
					}
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("ancient %t: batch differs from storage decoder", ancient)
				}
				if len(got) == 3 {
					got[1].Logs[0].Data[0] = 0
					got[2].PostState[0] = 0
					if got[2].Logs[0].Data[0] != 8 || !bytes.Equal(db.wire, tc.wire) {
						t.Fatal("overlapping receipt storage")
					}
				}
			}
		})
	}
}

func BenchmarkHistoryReceiptStorage(b *testing.B) {
	db := NewMemoryDatabase()
	defer db.Close()
	hash := common.Hash{1}
	for _, n := range []int{1, 8, 32, 128} {
		rows := make(types.Receipts, n)
		for i := range rows {
			rows[i] = &types.Receipt{Status: types.ReceiptStatusSuccessful, CumulativeGasUsed: uint64(i+1) * 200000,
				Logs: []*types.Log{{Address: common.Address{42}, Topics: []common.Hash{{5}}, Data: make([]byte, 468)}}}
		}
		WriteReceipts(db, hash, 7, rows)
		for _, history := range []bool{false, true} {
			name := "ordinary"
			if history {
				name = "history"
			}
			b.Run(fmt.Sprintf("%s/%d", name, n), func(b *testing.B) {
				b.ReportAllocs()
				for range b.N {
					var got types.Receipts
					if history {
						got = ReadHistoryReceipts(db, hash, 7, n)
					} else {
						got = ReadRawReceipts(db, hash, 7)
					}
					if len(got) != n {
						b.Fatal(len(got))
					}
				}
			})
		}
	}
}
