// Copyright 2023 The go-ethereum Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

package utils

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/internal/era"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/params/types/genesisT"
	"github.com/ethereum/go-ethereum/trie"
)

var (
	count uint64 = 128
	step  uint64 = 16
)

var errHistorySync = errors.New("test history sync failed")

type historyStore struct {
	ethdb.Database
	syncs  atomic.Uint64
	failAt atomic.Uint64
}

func (db *historyStore) Sync() error {
	if db.syncs.Add(1) == db.failAt.Load() {
		return errHistorySync
	}
	return db.Database.Sync()
}

func TestHistoryImportAndExport(t *testing.T) {
	var (
		key, _, address = testAccount(1)
		genesis         = &genesisT.Genesis{
			Config: params.TestChainConfig,
			Alloc:  genesisT.GenesisAlloc{address: {Balance: big.NewInt(1000000000000000000)}},
		}
	)

	// Generate chain.
	db, blocks, _ := core.GenerateChainWithGenesis(genesis, ethash.NewFaker(), int(count), func(i int, g *core.BlockGen) {
		if i == 0 {
			return
		}
		// The generation starts at the genesis block, whose hash the account
		// transaction's signature is bound to.
		signer := types.NewGhostAccountSigner(types.LatestSigner(genesis.Config), g.PrevBlock(-1).Hash())
		tx, err := types.SignGhostAccountTx(signer, key, &types.GhostAccountTx{
			ChainID:    genesis.Config.GetChainID(),
			Nonce:      uint64(i - 1),
			GasTipCap:  common.Big0,
			GasFeeCap:  g.PrevBlock(0).BaseFee(),
			Gas:        50000 + testAccountGas,
			To:         &common.Address{0xaa},
			Value:      big.NewInt(int64(i)),
			Data:       nil,
			AccessList: nil,
		})
		if err != nil {
			t.Fatalf("error creating tx: %v", err)
		}
		g.AddTx(tx)
	})

	defer db.Close()

	// Initialize BlockChain.
	chain, err := core.NewBlockChain(db, nil, genesis, nil, ethash.NewFaker(), vm.Config{}, nil, nil)
	if err != nil {
		t.Fatalf("unable to initialize chain: %v", err)
	}
	defer chain.Stop()
	if _, err := chain.InsertChain(blocks); err != nil {
		t.Fatalf("error inserting chain: %v", err)
	}

	// Make temp directory for era files.
	dir, err := os.MkdirTemp("", "history-export-test")
	if err != nil {
		t.Fatalf("error creating temp test directory: %v", err)
	}
	defer os.RemoveAll(dir)

	// Export history to temp directory.
	if err := ExportHistory(chain, dir, 0, count, step); err != nil {
		t.Fatalf("error exporting history: %v", err)
	}

	// Read checksums.
	b, err := os.ReadFile(path.Join(dir, "checksums.txt"))
	if err != nil {
		t.Fatalf("failed to read checksums: %v", err)
	}
	checksums := strings.Split(string(b), "\n")

	// Verify each Era.
	entries, err := era.ReadDir(dir, "unknown")
	if err != nil || len(entries) != len(checksums) {
		t.Fatalf("reading exported history: %d entries, %d checksums, error %v", len(entries), len(checksums), err)
	}
	for i, filename := range entries {
		func() {
			f, err := os.Open(path.Join(dir, filename))
			if err != nil {
				t.Fatalf("error opening era file: %v", err)
			}
			var (
				h   = sha256.New()
				buf = bytes.NewBuffer(nil)
			)
			if _, err := io.Copy(h, f); err != nil {
				t.Fatalf("unable to recalculate checksum: %v", err)
			}
			if got, want := common.BytesToHash(h.Sum(buf.Bytes()[:])).Hex(), checksums[i]; got != want {
				t.Fatalf("checksum %d does not match: got %s, want %s", i, got, want)
			}
			e, err := era.From(f)
			if err != nil {
				t.Fatalf("error opening era: %v", err)
			}
			defer e.Close()
			it, err := era.NewIterator(e)
			if err != nil {
				t.Fatalf("error making era reader: %v", err)
			}
			for j := 0; it.Next(); j++ {
				n := i*int(step) + j
				if it.Error() != nil {
					t.Fatalf("error reading block entry %d: %v", n, it.Error())
				}
				block, receipts, err := it.BlockAndReceipts()
				if err != nil {
					t.Fatalf("error reading block entry %d: %v", n, err)
				}
				want := chain.GetBlockByNumber(uint64(n))
				if want, got := uint64(n), block.NumberU64(); want != got {
					t.Fatalf("blocks out of order: want %d, got %d", want, got)
				}
				if want.Hash() != block.Hash() {
					t.Fatalf("block hash mismatch %d: want %s, got %s", n, want.Hash().Hex(), block.Hash().Hex())
				}
				if got := types.DeriveSha(block.Transactions(), trie.NewStackTrie(nil)); got != want.TxHash() {
					t.Fatalf("tx hash %d mismatch: want %s, got %s", n, want.TxHash(), got)
				}
				if got := types.CalcUncleHash(block.Uncles()); got != want.UncleHash() {
					t.Fatalf("uncle hash %d mismatch: want %s, got %s", n, want.UncleHash(), got)
				}
				if got := types.DeriveSha(receipts, trie.NewStackTrie(nil)); got != want.ReceiptHash() {
					t.Fatalf("receipt root %d mismatch: want %s, got %s", n, want.ReceiptHash(), got)
				}
			}
			if err := it.Error(); err != nil {
				t.Fatalf("reading exported archive: %v", err)
			}
		}()
	}

	// A matching header alone does not establish where bodies and receipts
	// were stored. Check the freezer and raw records after a fresh open too.
	opts := rawdb.OpenOptions{Directory: t.TempDir(), AncientsDirectory: t.TempDir(), Cache: 16, Handles: 16}
	check := func(load bool) {
		disk, err := rawdb.Open(opts)
		if err != nil {
			t.Fatal(err)
		}
		db2 := &historyStore{Database: disk}
		defer db2.Close()
		imported, err := core.NewBlockChain(db2, nil, genesis, nil, ethash.NewFaker(), vm.Config{}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer imported.Stop()
		if load {
			before := db2.syncs.Load()
			if err := ImportHistory(imported, db2, dir, "unknown"); err != nil {
				t.Fatalf("failed to import chain: %v", err)
			}
			if got := db2.syncs.Load() - before; got != uint64(len(entries)) {
				t.Errorf("got %d syncs, want one for each of %d small archives", got, len(entries))
			}
		} else {
			// A history-only chain has its snap data but no executed state at
			// the tip. Re-exporting it must reproduce all original records.
			replay := t.TempDir()
			if err := ExportHistory(imported, replay, 0, count, step); err != nil {
				t.Fatal(err)
			}
			for _, name := range append(entries, "checksums.txt") {
				want, err := os.ReadFile(path.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				have, err := os.ReadFile(path.Join(replay, name))
				if err != nil || !bytes.Equal(have, want) {
					t.Fatalf("re-export mismatch for %s: %v", name, err)
				}
			}
		}
		head := chain.CurrentHeader().Hash()
		if imported.CurrentHeader().Hash() != head || imported.CurrentSnapBlock().Hash() != head {
			t.Fatalf("imported head mismatch (load=%t)", load)
		}
		if frozen, err := db2.Ancients(); err != nil || frozen != count+1 {
			t.Errorf("frozen records including genesis: got %d, want %d, error %v (load=%t)", frozen, count+1, err, load)
		}
		for n := uint64(0); n <= count; n++ {
			hash := rawdb.ReadCanonicalHash(db, n)
			if hash == (common.Hash{}) || hash != rawdb.ReadCanonicalHash(db2, n) {
				t.Fatalf("canonical hash mismatch at %d (load=%t)", n, load)
			}
			if number := rawdb.ReadHeaderNumber(db2, hash); number == nil || *number != n {
				t.Fatalf("missing header number at %d (load=%t)", n, load)
			}
			if !bytes.Equal(rawdb.ReadHeaderRLP(db, hash, n), rawdb.ReadHeaderRLP(db2, hash, n)) ||
				!bytes.Equal(rawdb.ReadBodyRLP(db, hash, n), rawdb.ReadBodyRLP(db2, hash, n)) ||
				!bytes.Equal(rawdb.ReadReceiptsRLP(db, hash, n), rawdb.ReadReceiptsRLP(db2, hash, n)) ||
				!bytes.Equal(rawdb.ReadTdRLP(db, hash, n), rawdb.ReadTdRLP(db2, hash, n)) {
				t.Fatalf("stored data mismatch at %d (load=%t)", n, load)
			}
		}
	}
	check(true)
	check(false)
}

func historyChain(t testing.TB) (*core.BlockChain, *historyStore) {
	t.Helper()
	disk, err := rawdb.NewDatabaseWithFreezer(rawdb.NewMemoryDatabase(), t.TempDir(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	db := &historyStore{Database: disk}
	t.Cleanup(func() { db.Close() })
	chain, err := core.NewBlockChain(db, nil, &genesisT.Genesis{Config: params.TestChainConfig}, nil, ethash.NewFaker(), vm.Config{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(chain.Stop)
	return chain, db
}

// These are historical records for an existing header chain. Empty
// transaction and receipt lists keep the batch boundaries deterministic.
func historyBlocks(parent *types.Block, n int) types.Blocks {
	blocks := make(types.Blocks, n)
	for i := range blocks {
		h := parent.Header()
		h.Number = new(big.Int).Add(h.Number, common.Big1)
		h.Time++
		h.ParentHash = parent.Hash()
		h.Difficulty = big.NewInt(1)
		blocks[i] = types.NewBlock(h, nil, nil, nil, trie.NewStackTrie(nil))
		parent = blocks[i]
	}
	return blocks
}

func historyArchive(t testing.TB, dir string, blocks types.Blocks, td *big.Int, groups []types.Receipts) {
	t.Helper()
	var data bytes.Buffer
	writer := era.NewBuilder(&data)
	for i, block := range blocks {
		td = new(big.Int).Add(td, block.Difficulty())
		var receipts types.Receipts
		if groups != nil {
			receipts = groups[i]
		}
		if err := writer.Add(block, receipts, td); err != nil {
			t.Fatal(err)
		}
	}
	root, err := writer.Finalize()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path.Join(dir, era.Filename("unknown", 0, root)), data.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	digest := common.Hash(sha256.Sum256(data.Bytes())).Hex()
	if err := os.WriteFile(path.Join(dir, "checksums.txt"), []byte(digest), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestHistoryBatchLimit(t *testing.T) {
	chain, db := historyChain(t)
	dir := t.TempDir()
	blocks := historyBlocks(chain.Genesis(), 2*historyBatchBlocks+1)
	historyArchive(t, dir, blocks, chain.Genesis().Difficulty(), nil)
	// A trailing line ending is permitted in the checksum list.
	manifest := path.Join(dir, "checksums.txt")
	digest, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, append(digest, '\r', '\n'), 0600); err != nil {
		t.Fatal(err)
	}

	before := db.syncs.Load()
	if err := ImportHistory(chain, db, dir, "unknown"); err != nil {
		t.Fatal(err)
	}
	if got := db.syncs.Load() - before; got != 3 {
		t.Fatalf("wanted two full batches and a tail, got %d syncs", got)
	}
	for i, b := range blocks {
		n := uint64(i + 1)
		if rawdb.ReadCanonicalHash(db, n) != b.Hash() || !rawdb.HasBody(db, b.Hash(), n) || !rawdb.HasReceipts(db, b.Hash(), n) {
			t.Fatalf("record missing at height %d", n)
		}
	}
	if err := ImportHistory(chain, db, dir, "unknown"); err == nil {
		t.Fatal("imported twice")
	}
}

func TestHistoryBatchBytes(t *testing.T) {
	const limit = historyBatchBytes
	// Supply synthetic size estimates, but use the real writers and verify
	// exactly when each pending record reaches the freezer.
	for _, tc := range []struct {
		name              string
		first, second     uint64
		flushed, buffered int
		size, syncs       uint64
	}{
		{"below", limit - 2, 1, 0, 2, limit - 1, 0},
		{"exact", limit - 2, 2, 2, 0, 0, 1},
		{"next", limit - 2, 3, 1, 1, 3, 1},
		{"large", 1, limit + 1, 2, 0, 0, 2},
		{"largest", 1, ^uint64(0), 2, 0, 0, 2},
		{"first alone", limit, 1, 1, 1, 1, 1},
		{"first larger", limit + 1, 1, 1, 1, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, db := historyChain(t)
			blocks := historyBlocks(chain.Genesis(), 2)
			batch := historyBatch{chain: chain, forker: core.NewForkChoice(chain, nil), start: time.Now()}
			before := db.syncs.Load()
			for i, size := range []uint64{tc.first, tc.second} {
				if err := batch.add(blocks[i], nil, size); err != nil {
					t.Fatal(err)
				}
			}
			if len(batch.blocks) != tc.buffered || len(batch.groups) != tc.buffered || batch.size != tc.size {
				t.Fatalf("buffered %d blocks, %d groups, %d bytes", len(batch.blocks), len(batch.groups), batch.size)
			}
			if got := db.syncs.Load() - before; got != tc.syncs || chain.CurrentSnapBlock().Number.Uint64() != uint64(tc.flushed) {
				t.Fatalf("got %d syncs at snap head %d", got, chain.CurrentSnapBlock().Number.Uint64())
			}
			if err := batch.flush(); err != nil {
				t.Fatal(err)
			}
			if chain.CurrentSnapBlock().Hash() != blocks[1].Hash() {
				t.Fatal("lost final record")
			}
		})
	}
}

func TestHistoryStartingState(t *testing.T) {
	chain, db := historyChain(t)
	genesis := chain.Genesis()
	before := db.syncs.Load()
	dir := t.TempDir()
	check := func(reason string) {
		t.Helper()
		err := ImportHistory(chain, db, dir, "unknown")
		if err == nil || !strings.Contains(err.Error(), reason) {
			t.Fatalf("want %q, got %v", reason, err)
		}
		if db.syncs.Load() != before || chain.CurrentSnapBlock().Hash() != genesis.Hash() {
			t.Fatal("published an invalid first record")
		}
	}
	check("no history archives")
	h := genesis.Header()
	h.Time++
	historyArchive(t, dir, types.Blocks{genesis.WithSeal(h)}, new(big.Int), nil)
	check("unexpected history genesis")
	if err := os.WriteFile(path.Join(dir, "checksums.txt"), []byte("wrong digest"), 0600); err != nil {
		t.Fatal(err)
	}
	check("checksum mismatch")
	dir = t.TempDir()
	historyArchive(t, dir, historyBlocks(genesis, 1), genesis.Difficulty(), nil)
	chain.StopInsert()
	check("error inserting header 1: aborted")
}

func TestHistoryRecordChecks(t *testing.T) {
	chain, db := historyChain(t)
	genesis := chain.Genesis()
	td := genesis.Difficulty()
	blocks := historyBlocks(genesis, 2)
	second := blocks[1]
	for _, tc := range []struct {
		name, reason string
		edit         func(*types.Header)
		receipts     types.Receipts
		offset       int64
	}{
		{"number", "wrong block number", func(h *types.Header) { h.Number = big.NewInt(3) }, nil, 0},
		{"link", "disconnected history", func(h *types.Header) { h.ParentHash = common.Hash{} }, nil, 0},
		{"transactions", "body mismatch", func(h *types.Header) { h.TxHash = common.Hash{} }, nil, 0},
		{"uncles", "body mismatch", func(h *types.Header) { h.UncleHash = common.Hash{} }, nil, 0},
		{"receipt root", "receipts mismatch", func(h *types.Header) { h.ReceiptHash = common.Hash{} }, nil, 0},
		{"extra receipts", "receipts mismatch", nil, types.Receipts{{Status: 1}}, 0},
		{"difficulty", "total difficulty mismatch", nil, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := second.Header()
			if tc.edit != nil {
				tc.edit(h)
			}
			dir := t.TempDir()
			historyArchive(t, dir, types.Blocks{blocks[0], second.WithSeal(h)}, new(big.Int).Add(td, big.NewInt(tc.offset)), []types.Receipts{nil, tc.receipts})
			if err := ImportHistory(chain, db, dir, "unknown"); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("want %q, got %v", tc.reason, err)
			}
			if count, err := db.Ancients(); err != nil || count != 0 || chain.CurrentHeader().Hash() != genesis.Hash() {
				t.Fatalf("published an incomplete batch: %d, %v", count, err)
			}
		})
	}
}

func TestHistoryOutputErrors(t *testing.T) {
	chain, _ := historyChain(t)
	dir := t.TempDir()
	for _, step := range []uint64{0, uint64(era.MaxEra1Size) + 1} {
		if err := ExportHistory(chain, dir, 0, 0, step); err == nil {
			t.Fatalf("accepted step %d", step)
		}
	}
	if err := ExportHistory(chain, dir, 1, 0, 1); err == nil {
		t.Fatal("accepted reversed range")
	}
	if err := ExportHistory(chain, dir, 0, 0, 1); err != nil {
		t.Fatal(err)
	}
	names, err := era.ReadDir(dir, "unknown")
	if err != nil || len(names) != 1 {
		t.Fatalf("expected genesis archive: %v, %v", names, err)
	}
	for _, name := range []string{names[0], "checksums.txt"} {
		target := t.TempDir()
		if err := os.Mkdir(path.Join(target, name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := ExportHistory(chain, target, 0, 0, 1); err == nil || !strings.Contains(err.Error(), "could not publish") {
			t.Fatalf("missed publication error for %s: %v", name, err)
		}
		if left, err := os.ReadDir(target); err != nil {
			t.Fatal(err)
		} else {
			for _, entry := range left {
				if strings.HasPrefix(entry.Name(), ".history-") {
					t.Fatalf("left staging directory %s", entry.Name())
				}
			}
		}
	}
}

func TestHistoryFailedSync(t *testing.T) {
	chain, db := historyChain(t)
	dir := t.TempDir()
	genesis := chain.Genesis()
	blocks := historyBlocks(genesis, historyBatchBlocks+1)
	historyArchive(t, dir, blocks, genesis.Difficulty(), nil)
	db.failAt.Store(db.syncs.Load() + 1)
	if err := ImportHistory(chain, db, dir, "unknown"); !errors.Is(err, errHistorySync) {
		t.Fatalf("lost sync error: %v", err)
	}
	if chain.CurrentSnapBlock().Hash() != genesis.Hash() {
		t.Fatal("advanced snap head despite failed sync")
	}
	if chain.CurrentHeader().Number.Uint64() != historyBatchBlocks {
		t.Fatal("did not stop at the failed batch")
	}
}

func BenchmarkHistoryRestore(b *testing.B) {
	for _, n := range []int{16, 128, 512} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			source, _ := historyChain(b)
			dir := b.TempDir()
			blocks := historyBlocks(source.Genesis(), n)
			historyArchive(b, dir, blocks, source.Genesis().Difficulty(), nil)
			var syncs uint64
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				disk, err := rawdb.NewDatabaseWithFreezer(rawdb.NewMemoryDatabase(), b.TempDir(), "", false)
				if err != nil {
					b.Fatal(err)
				}
				db := &historyStore{Database: disk}
				chain, err := core.NewBlockChain(db, nil, &genesisT.Genesis{Config: params.TestChainConfig}, nil, ethash.NewFaker(), vm.Config{}, nil, nil)
				if err != nil {
					b.Fatal(err)
				}
				before := db.syncs.Load()
				b.StartTimer()
				err = ImportHistory(chain, db, dir, "unknown")
				b.StopTimer()
				syncs += db.syncs.Load() - before
				head := chain.CurrentSnapBlock().Hash()
				frozen, readErr := db.Ancients()
				chain.Stop()
				if closeErr := db.Close(); closeErr != nil {
					b.Fatal(closeErr)
				}
				if err != nil || readErr != nil || frozen != uint64(n+1) || head != blocks[n-1].Hash() {
					b.Fatalf("incomplete history: %d, %v, %v", frozen, err, readErr)
				}
			}
			b.ReportMetric(float64(syncs)/float64(b.N), "syncs/op")
		})
	}
}
