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
	"io"
	"math/big"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/internal/era"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/params/types/genesisT"
	"github.com/ethereum/go-ethereum/trie"
)

var (
	count uint64 = 128
	step  uint64 = 16
)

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
		db2, err := rawdb.Open(opts)
		if err != nil {
			t.Fatal(err)
		}
		defer db2.Close()
		imported, err := core.NewBlockChain(db2, nil, genesis, nil, ethash.NewFaker(), vm.Config{}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer imported.Stop()
		if load {
			if err := ImportHistory(imported, db2, dir, "unknown"); err != nil {
				t.Fatalf("failed to import chain: %v", err)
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
