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

package core_test

import (
	"fmt"
	"testing"

	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/ghostpir"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/ethdb"
)

// restartEngine appends a tagged coin leaf in every block and spends a coin
// marker naming it, so every block has its own state and lookup lists. The
// engine writes the trees directly, with no receipt logs, so it also keeps
// the tree history records of each block for the test to feed a history.
type restartEngine struct {
	*lookupEngine
	records map[uint64][]ghosttree.Record
}

func newRestartEngine() *restartEngine {
	e := &restartEngine{records: map[uint64][]ghosttree.Record{}}
	e.lookupEngine = &lookupEngine{write: func(h *types.Header, st *state.StateDB) error {
		n := h.Number.Uint64()
		name := fmt.Sprintf("restart %d", n)
		res, err := ghosttree.AppendTagged(st, ghosttree.Coin, n, lookupLeaf(name), lookupTag(name))
		if err != nil {
			return err
		}
		g, err := ghosttree.GlobalPositionOf(res)
		if err != nil {
			return err
		}
		if err := ghosttree.MarkSpent(st, ghosttree.Coin, n, lookupMarker(name), g); err != nil {
			return err
		}
		rec := ghosttree.Record{Kind: res.Kind, TreeIndex: res.TreeIndex, Position: res.Position, Leaf: res.Leaf}
		copy(rec.Note[:], res.Leaf[:])
		e.records[n] = []ghosttree.Record{rec, {Kind: ghosttree.CoinMarkers, Leaf: lookupMarker(name)}}
		return nil
	}}
	return e
}

// openHistoryChain opens a hash-scheme chain on db that keeps a tree
// history, as a node does.
func openHistoryChain(t *testing.T, db ethdb.Database, engine *restartEngine) *core.BlockChain {
	t.Helper()
	chain, err := core.NewBlockChain(db, core.DefaultCacheConfigWithScheme(rawdb.HashScheme), lookupGenesis(), nil, engine, vm.Config{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	history := ghosttree.NewHistory(db)
	if err := chain.SetTreeHistory(history); err != nil {
		t.Fatal(err)
	}
	return chain
}

// TestRestoreServerServesAfterRestart stops a hash-scheme chain whose head
// is inside a snapshot interval, opens it again on the same database and
// checks that the PIR restore server, reading the reopened chain's states,
// serves the snapshot of the head's interval at once.
func TestRestoreServerServesAfterRestart(t *testing.T) {
	const head = 2*ghostpir.SnapshotInterval + 7
	anchor := ghostpir.SnapshotNumber(head)

	engine := newRestartEngine()
	db := rawdb.NewMemoryDatabase()
	chain := openHistoryChain(t, db, engine)
	_, blocks, _ := core.GenerateChainWithGenesis(lookupGenesis(), engine, head, func(i int, b *core.BlockGen) {})
	if i, err := chain.InsertChain(blocks); err != nil {
		t.Fatalf("block %d not inserted: %v", blocks[i].NumberU64(), err)
	}
	chain.Stop()

	chain = openHistoryChain(t, db, engine)
	defer chain.Stop()
	if got := chain.CurrentBlock().Number.Uint64(); got != head {
		t.Fatalf("reopened at block %d, want %d", got, head)
	}
	for n := anchor; n <= head; n++ {
		if root := chain.GetHeaderByNumber(n).Root; !chain.HasState(root) {
			t.Errorf("state of block %d not kept over the restart", n)
		}
	}
	// The restore server's tree history, fed with the records the engine
	// wrote, over a copy of the reopened chain's headers.
	hdb := rawdb.NewMemoryDatabase()
	for n := uint64(0); n <= head; n++ {
		h := chain.GetHeaderByNumber(n)
		rawdb.WriteHeader(hdb, h)
		rawdb.WriteCanonicalHash(hdb, h.Hash(), n)
	}
	history := ghosttree.NewHistory(hdb)
	if err := history.Sync(chain.CurrentBlock(), func(h *types.Header) ([]ghosttree.Record, error) {
		return engine.records[h.Number.Uint64()], nil
	}); err != nil {
		t.Fatal(err)
	}
	srv, err := ghostpir.NewBulkServer(hdb, history, ghostpir.DefaultBudget, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetState(func(h *types.Header) (ghosttree.StateDB, error) { return chain.StateAt(h.Root) })
	if err := srv.Update(chain.CurrentBlock()); err != nil {
		t.Fatalf("restore server after the restart: %v", err)
	}
	hd, err := srv.Header("wallet")
	if err != nil {
		t.Fatal(err)
	}
	if hd.Number != anchor || hd.Anchor != chain.GetHeaderByNumber(anchor).Hash() {
		t.Fatalf("snapshot at block %d, want %d", hd.Number, anchor)
	}
	indexed := false
	for _, e := range hd.Entries {
		indexed = indexed || (e.Table == ghostpir.IndexTable && e.Records > 0)
	}
	if !indexed {
		t.Fatal("snapshot served without the indexed trees")
	}
	after, err := srv.Blocks("wallet", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != int(head-anchor) {
		t.Fatalf("%d blocks after the anchor, want %d", len(after), head-anchor)
	}
	for _, b := range after {
		if b.Lookup == nil || b.Lookup.Digest() != *chain.GetHeaderByNumber(b.Number).LookupDigest {
			t.Fatalf("block %d served without its lookup lists", b.Number)
		}
	}
}
