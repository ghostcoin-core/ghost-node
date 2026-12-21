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
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/ethdb/pebble"
	"github.com/ethereum/go-ethereum/params/ghost"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

// Count logical database work, including batched trie writes. These bytes
// exclude compression, filesystem overhead and later storage compaction.
type returnDB struct {
	ethdb.Database
	puts, deletes, written atomic.Uint64
}

func (db *returnDB) countPut(k, v []byte) {
	db.puts.Add(1)
	db.written.Add(uint64(len(k) + len(v)))
}
func (db *returnDB) countDelete(k []byte) {
	db.deletes.Add(1)
	db.written.Add(uint64(len(k)))
}
func (db *returnDB) Put(k, v []byte) error {
	db.countPut(k, v)
	return db.Database.Put(k, v)
}
func (db *returnDB) Delete(k []byte) error {
	db.countDelete(k)
	return db.Database.Delete(k)
}
func (db *returnDB) NewBatch() ethdb.Batch {
	return &ethdb.HookedBatch{Batch: db.Database.NewBatch(), OnPut: db.countPut, OnDelete: db.countDelete}
}
func (db *returnDB) NewBatchWithSize(n int) ethdb.Batch {
	return &ethdb.HookedBatch{Batch: db.Database.NewBatchWithSize(n), OnPut: db.countPut, OnDelete: db.countDelete}
}

func openReturns(t *testing.T, f *fixture, path string) (*core.BlockChain, *returnDB, func()) {
	t.Helper()
	disk, err := pebble.New(path, 32, 64, "", false, false)
	if err != nil {
		t.Fatal(err)
	}
	db := &returnDB{Database: rawdb.NewDatabase(disk)}
	config := core.DefaultCacheConfigWithScheme(rawdb.HashScheme)
	config.SnapshotLimit = 0
	chain, err := core.NewBlockChain(db, config, f.gspec, nil, f.engine, vm.Config{}, nil, nil)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	stop := func() {
		if chain == nil {
			return
		}
		chain.Stop()
		chain = nil
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(stop)
	return chain, db, stop
}

func measureReturns(t *testing.T, f *fixture, pattern string, guard *ghostpriv.Action) {
	t.Helper()
	var mix returnMix
	blocks, _ := f.generate(1, func(_ int, b *core.BlockGen) { mix = fillReturns(f, b, pattern, guard) })
	block := blocks[0]
	if block.GasLimit() != ghost.MaxBlockGasLimit || block.GasUsed() > block.GasLimit() || block.GasUsed() < block.GasLimit()*99/100 {
		t.Fatal("wrong block limit or underfilled block")
	}
	path := t.TempDir()
	chain, db, stop := openReturns(t, f, path)
	// Re-decode the block to keep sender and transaction caches from the
	// generator out of the timed import.
	blocks = decodeReturns(t, block)
	db.puts.Store(0)
	db.deletes.Store(0)
	db.written.Store(0)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	f.insert(chain, blocks)
	imported := time.Since(start)
	if err := chain.TrieDB().Commit(block.Root(), false); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	puts, del, written := db.puts.Load(), db.deletes.Load(), db.written.Load()
	if puts == 0 || written == 0 {
		t.Fatal("missing database writes")
	}
	stop()
	reopened, store, closeDB := openReturns(t, f, path)
	defer closeDB()
	if reopened.CurrentBlock().Hash() != block.Hash() {
		t.Fatal("head did not survive restart")
	}
	st, err := reopened.State()
	if err != nil {
		t.Fatal(err)
	}
	receipts := reopened.GetReceiptsByHash(block.Hash())
	if types.DeriveSha(receipts, trie.NewStackTrie(nil)) != block.ReceiptHash() {
		t.Fatal("receipt root changed")
	}
	mix.check(t, st, receipts)
	var logs, topics, data int
	for _, r := range receipts {
		for _, l := range r.Logs {
			logs++
			topics += len(l.Topics)
			data += len(l.Data)
		}
	}
	receiptBytes := len(rawdb.ReadReceiptsRLP(store, block.Hash(), block.NumberU64()))
	t.Logf("escrow charge=%d guard=%t close=%d partial=%d deposit=%d transfer=%d gas=%d limit=%d blockBytes=%d receiptBytes=%d logs=%d topics=%d logData=%d puts=%d deletes=%d writeBytes=%d heapAllocated=%d importUs=%d throughCommitUs=%d",
		vm.EscrowRecommitGas, guard != nil, mix.closed, mix.partial, mix.deposits, mix.transfers,
		block.GasUsed(), block.GasLimit(), block.Size(), receiptBytes, logs, topics, data, puts, del, written,
		after.TotalAlloc-before.TotalAlloc, imported.Microseconds(), elapsed.Microseconds())
}

func decodeReturns(t *testing.T, block *types.Block) []*types.Block {
	t.Helper()
	raw, err := rlp.EncodeToBytes(block)
	if err != nil {
		t.Fatal(err)
	}
	var decoded types.Block
	if err := rlp.DecodeBytes(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	return []*types.Block{&decoded}
}

func TestEscrowReturnBlocks(t *testing.T) {
	for _, tc := range []struct{ name, pattern string }{
		{"complete", "c"}, {"partial", "p"}, {"deposits", "d"}, {"payments", "t"}, {"mixed", "cdpt"},
	} {
		t.Run(tc.name, func(t *testing.T) { measureReturns(t, returnFixture(t), tc.pattern, nil) })
	}
}
