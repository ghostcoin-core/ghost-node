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

package core

import (
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params/ghost"
	"github.com/ethereum/go-ethereum/trie"
)

// Set up a header-only sync with an empty freezer. A nonzero missing
// height is deliberately left for the downloader to fetch.
func receiptBatchChain(t testing.TB, size, missing uint64) (*BlockChain, types.Blocks, []types.Receipts) {
	t.Helper()
	db, err := rawdb.NewDatabaseWithFreezer(rawdb.NewMemoryDatabase(), t.TempDir(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	bc, err := NewBlockChain(db, &CacheConfig{TrieDirtyDisabled: true}, ghost.InternalNetGenesis(), nil, ethash.NewFullFaker(), vm.Config{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bc.Stop)
	parent := bc.Genesis()
	td := parent.Difficulty()
	var blocks types.Blocks
	var groups []types.Receipts
	for n := uint64(1); n <= size; n++ {
		h := &types.Header{ParentHash: parent.Hash(), Number: new(big.Int).SetUint64(n),
			Root: parent.Root(), Time: parent.Time() + 1, Difficulty: big.NewInt(1), GasLimit: parent.GasLimit(), BaseFee: big.NewInt(1)}
		ghosttree.GenesisHeaderFields().SetOn(h)
		txs := types.Transactions{types.NewTx(&types.LegacyTx{Nonce: n})}
		receipts := types.Receipts{{Status: 1, CumulativeGasUsed: 100 + n}}
		b := types.NewBlock(h, txs, nil, receipts, trie.NewStackTrie(nil))
		blocks = append(blocks, b)
		groups = append(groups, receipts)
		if missing != n {
			rawdb.WriteHeader(db, b.Header())
		}
		td.Add(td, b.Difficulty())
		rawdb.WriteTd(db, b.Hash(), n, td)
		rawdb.WriteCanonicalHash(db, b.Hash(), n)
		parent = b
	}
	bc.hc.SetCurrentHeader(parent.Header())
	return bc, blocks, groups
}

func TestReceiptBatchPosition(t *testing.T) {
	for _, tc := range []struct{ limit, missing uint64 }{
		{0, 1}, {0, 4}, {1, 2}, {2, 3}, {2, 4}, {2, 5}, {3, 3}, {4, 5}, {5, 5},
	} {
		t.Run(fmt.Sprintf("limit-%d/missing-%d", tc.limit, tc.missing), func(t *testing.T) {
			bc, blocks, groups := receiptBatchChain(t, 5, tc.missing)
			index, err := bc.InsertReceiptChain(blocks, groups, tc.limit)
			if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("containing header #%d ", tc.missing)) {
				t.Fatalf("expected missing header %d, got %v", tc.missing, err)
			}
			if index != int(tc.missing)-1 {
				t.Fatalf("header %d in original batch: got index %d, want %d", tc.missing, index, tc.missing-1)
			}
		})
	}
}

func TestReceiptBatchPairs(t *testing.T) {
	for limit := uint64(0); limit <= 5; limit++ {
		t.Run(fmt.Sprintf("limit-%d", limit), func(t *testing.T) {
			bc, blocks, groups := receiptBatchChain(t, 5, 0)
			want := slices.Clone(blocks)
			// Additional trailing groups have historically been ignored.
			groups = append(groups, types.Receipts{{CumulativeGasUsed: 999}})
			if index, err := bc.InsertReceiptChain(blocks, groups, limit); err != nil || index != 0 {
				t.Fatalf("index %d: %v", index, err)
			}
			if !slices.Equal(want, blocks) || groups[len(blocks)][0].CumulativeGasUsed != 999 {
				t.Fatal("modified caller's input")
			}
			for i, b := range want {
				n := uint64(i) + 1
				body := rawdb.ReadBody(bc.db, b.Hash(), n)
				rs := rawdb.ReadRawReceipts(bc.db, b.Hash(), n)
				if body == nil || len(body.Transactions) != 1 || body.Transactions[0].Nonce() != n ||
					len(rs) != 1 || rs[0].CumulativeGasUsed != 100+n || groups[i][0].CumulativeGasUsed != 100+n {
					t.Fatalf("wrong data at block %d", n)
				}
			}
			frozen, err := bc.db.Ancients()
			if err != nil || limit > 0 && frozen != limit+1 || limit == 0 && frozen != 0 {
				t.Fatalf("freezer contains %d blocks, error %v", frozen, err)
			}
			if bc.CurrentSnapBlock().Hash() != want[len(want)-1].Hash() {
				t.Fatal("wrong snap head")
			}
		})
	}
}

// Use the same linked inputs to separate the cost before the first live
// read, a known prefix, and serialization starting at the first gap.
func BenchmarkReceiptBatch(b *testing.B) {
	for _, size := range []uint64{128, 1024} {
		for _, mode := range []string{"stop", "known", "write"} {
			b.Run(fmt.Sprintf("%d/%s", size, mode), func(b *testing.B) {
				bc, blocks, groups := receiptBatchChain(b, size, 0)
				if _, err := bc.InsertReceiptChain(blocks, groups, 0); err != nil {
					b.Fatal(err)
				}
				if mode == "stop" {
					bc.StopInsert()
				}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if mode == "write" {
						b.StopTimer()
						rawdb.DeleteBody(bc.db, blocks[0].Hash(), 1)
						rawdb.DeleteReceipts(bc.db, blocks[0].Hash(), 1)
						b.StartTimer()
					}
					if _, err := bc.InsertReceiptChain(blocks, groups, 0); err != nil {
						b.Fatal(err)
					}
				}
				b.StopTimer()
				if !rawdb.HasBody(bc.db, blocks[0].Hash(), 1) || !rawdb.HasReceipts(bc.db, blocks[0].Hash(), 1) {
					b.Fatal("missing batch data")
				}
			})
		}
	}
}

func TestReceiptBatchInput(t *testing.T) {
	bc, blocks, groups := receiptBatchChain(t, 5, 0)
	if i, err := bc.InsertReceiptChain(nil, nil, 0); i != 0 || err != nil {
		t.Fatalf("empty batch: %d, %v", i, err)
	}
	max := types.NewBlockWithHeader(&types.Header{Number: new(big.Int).SetUint64(^uint64(0))})
	zero := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(0), ParentHash: max.Hash()})
	sidecar := types.NewTx(&types.BlobTx{Sidecar: &types.BlobTxSidecar{}})
	withTx := func(tx *types.Transaction) *types.Block {
		b := types.NewBlockWithHeader(blocks[2].Header())
		return b.WithBody(types.Transactions{tx}, nil)
	}
	for _, tc := range []struct {
		name    string
		blocks  types.Blocks
		groups  []types.Receipts
		index   int
		message string
	}{
		{"short", blocks, groups[:2], 2, "missing receipts"},
		{"nil block", types.Blocks{blocks[0], nil}, groups, 1, "missing block"},
		{"disconnected", types.Blocks{blocks[0], blocks[1], blocks[3]}, groups, 2, "non contiguous insert"},
		{"wrap", types.Blocks{max, zero}, groups, 1, "non contiguous insert"},
		{"nil transaction", types.Blocks{blocks[0], blocks[1], withTx(nil)}, groups, 2, "missing transaction"},
		{"sidecar", types.Blocks{blocks[0], blocks[1], withTx(sidecar)}, groups, 2, "unexpected blob sidecar"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			index, err := bc.InsertReceiptChain(tc.blocks, tc.groups, 2)
			if index != tc.index || err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("got %d and %v, want %d and %q", index, err, tc.index, tc.message)
			}
			if n, err := bc.db.Ancients(); err != nil || n != 0 {
				t.Fatalf("wrote before completing validation: %d, %v", n, err)
			}
		})
	}
}

func TestReceiptBatchMissingDifficulty(t *testing.T) {
	bc, blocks, groups := receiptBatchChain(t, 5, 0)
	rawdb.DeleteTd(bc.db, blocks[0].Hash(), 1)
	bc.hc.tdCache.Remove(blocks[0].Hash())
	index, err := bc.InsertReceiptChain(blocks, groups, 2)
	if index != 0 || err == nil || !strings.Contains(err.Error(), "missing total difficulty") {
		t.Fatalf("missing difficulty: %d, %v", index, err)
	}
	if n, err := bc.db.Ancients(); err != nil || n != 1 || bc.CurrentSnapBlock().Number.Sign() != 0 {
		t.Fatalf("expected only genesis in the freezer, got %d, %v", n, err)
	}
}
