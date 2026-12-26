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

package ghosttree

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
)

// Compare the restore frontier to the actual state transitions used in
// block processing. The small depth includes the final carry of a full tree.
func TestRestoreFrontierMatchesTreeState(t *testing.T) {
	for _, depth := range []int{PageLevels, Release.Depth} {
		p := Params{Depth: depth}
		for _, k := range []Kind{Coin, Data} {
			st := newState(t)
			var s treeState
			var leaves []common.Hash
			for i := 0; i < int(min(p.capacity(), PageLeaves+2)); i++ {
				leaf := testLeaf(i)
				leaves = append(leaves, leaf)
				if _, err := appendLeaf(p, st, k, 1, leaf); err != nil {
					t.Fatal(err)
				}
				page := s.restoreAppend(p, k, leaf)
				if len(leaves) == PageLeaves && page != PageRoot(k, leaves) {
					t.Fatal("wrong completed page")
				}
				if i < 64 || i&(i+1) == 0 || i >= PageLeaves-2 {
					if got, want := s.frontierRoot(p, k), mustRoot(t, p, st, k); got != want {
						t.Fatalf("%v depth %d at %d: %x, want %x", k, depth, len(leaves), got, want)
					}
				}
			}
		}
	}
}

type tailReader struct {
	ethdb.Database
	probes int
}

func (d *tailReader) Has(key []byte) (bool, error) {
	if bytes.HasPrefix(key, []byte("ghost-tree-leaf-")) {
		d.probes++
	}
	return d.Database.Has(key)
}

func TestRestoreTailReadsOnlyAppendsAndBoundaries(t *testing.T) {
	c := newSyncChain(t)
	a := c.child(c.genesis, 1, PageLeaves-1, 37, 5, 1)
	b := c.child(a, 2, 2, 1, 0, 2)
	empty := c.child(b, 3, 0, 0, 0, 0)
	c.setHead(empty)
	var ends [4]RestoreEnd
	for _, k := range storedKinds {
		leaves := c.expected(k, a)
		ends[k].Count = uint64(len(leaves))
		if k.valid() {
			last := len(leaves) - 1
			path := naivePath(k, leaves, last)
			ends[k].Leaf, ends[k].Siblings = leaves[last], path[:Release.Depth]
		}
	}
	d := &tailReader{Database: c.db}
	h := NewHistory(d)
	bad := ends
	bad[Coin].Leaf[0] ^= 1
	if _, err := NewRestoreTail(h, a.hash(), bad); !errors.Is(err, ErrRootMismatch) {
		t.Fatalf("wrong last leaf accepted: %v", err)
	}
	bad = ends
	bad[Coin].Siblings = append([]common.Hash(nil), ends[Coin].Siblings...)
	bad[Coin].Siblings[0][0] ^= 1
	if _, err := NewRestoreTail(h, a.hash(), bad); !errors.Is(err, ErrRootMismatch) {
		t.Fatalf("wrong unused sibling accepted: %v", err)
	}
	bad = ends
	bad[CoinMarkers].Count++
	if _, err := NewRestoreTail(h, a.hash(), bad); !errors.Is(err, ErrCorruptHistory) {
		t.Fatalf("wrong marker count accepted: %v", err)
	}
	d.probes = 0
	tail, err := NewRestoreTail(h, a.hash(), ends)
	if err != nil {
		t.Fatal(err)
	}
	if d.probes > 4*(Release.Depth+1) {
		t.Fatalf("initialization probed %d positions", d.probes)
	}
	for _, block := range []*testBlock{b, empty} {
		d.probes = 0
		got, err := tail.Next(block.hash())
		if err != nil {
			t.Fatal(err)
		}
		if want := len(block.records) + len(storedKinds); d.probes != want {
			t.Fatalf("probed %d positions, want %d", d.probes, want)
		}
		for _, r := range block.records {
			k := r.Kind
			if len(got[k]) == 0 {
				t.Fatalf("missing %v record", k)
			}
			e := got[k][0]
			if e.Index != 0 || uint64(e.Position) != ends[k].Count || e.Leaf != r.Leaf || e.Tag != noteTag(&r.Note) {
				t.Fatalf("wrong %v record at %d", k, ends[k].Count)
			}
			ends[k].Count++
			got[k] = got[k][1:]
		}
		for _, records := range got {
			if len(records) != 0 {
				t.Fatal("extra restore records")
			}
		}
	}
}

func TestRestoreTailRejectsIncompleteHistoryAtomically(t *testing.T) {
	c := newSyncChain(t)
	b := c.child(c.genesis, 1, 2, 0, 1, 0)
	child := c.child(b, 2, 0, 0, 0, 0)
	c.setHead(child)
	tail, err := NewRestoreTail(c.h, c.genesis.hash(), [4]RestoreEnd{})
	if err != nil {
		t.Fatal(err)
	}
	before := *tail
	reject := func(hash common.Hash, want error) {
		t.Helper()
		got, err := tail.Next(hash)
		if !errors.Is(err, want) || *tail != before {
			t.Fatalf("update: %v, want %v and unchanged cursor", err, want)
		}
		for _, entries := range got {
			if entries != nil {
				t.Fatal("partial data published after failure")
			}
		}
	}
	reject(child.hash(), ErrNotCanonical)
	enc, err := rawdb.ReadGhostTreeBlock(c.db, b.hash())
	if err != nil {
		t.Fatal(err)
	}
	// The omitted position is a marker, which has no list root in the header.
	if err := rawdb.WriteGhostTreeBlock(c.db, b.hash(), enc[:len(enc)-slotSize]); err != nil {
		t.Fatal(err)
	}
	reject(b.hash(), ErrCorruptHistory)
	if err := rawdb.WriteGhostTreeBlock(c.db, b.hash(), enc); err != nil {
		t.Fatal(err)
	}
	leaf, err := rawdb.ReadGhostTreeLeaf(c.db, uint8(Coin), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := rawdb.DeleteGhostTreeLeaf(c.db, uint8(Coin), 0, 1); err != nil {
		t.Fatal(err)
	}
	reject(b.hash(), ErrCorruptHistory)
	leaf[8] ^= 1
	if err := rawdb.WriteGhostTreeLeaf(c.db, uint8(Coin), 0, 1, leaf); err != nil {
		t.Fatal(err)
	}
	reject(b.hash(), ErrRootMismatch)
	leaf[8] ^= 1
	if err := rawdb.WriteGhostTreeLeaf(c.db, uint8(Coin), 0, 1, leaf); err != nil {
		t.Fatal(err)
	}
	if _, err := tail.Next(b.hash()); err != nil {
		t.Fatalf("retry of repaired history failed: %v", err)
	}
}

// Use a one-page tree to exercise both rollover rules. Marker lists can
// start a new index in the filling block. A commitment tree must wait.
func TestRestoreTailChecksCompletedPagesAndRollovers(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	p := Params{Depth: PageLevels}
	h := &History{p: p, db: db}
	c := testChain{t: t, db: db, h: h}
	var parent common.Hash
	block := func(coin []common.Hash, records []Record) common.Hash {
		cr, dr, mr := naiveRoot(Coin, p.Depth, coin), naiveRoot(Data, p.Depth, nil), EmptyMarkerSetRoot
		hdr := &types.Header{ParentHash: parent, Number: big.NewInt(int64(len(c.blocks))), Difficulty: big.NewInt(1), BaseFee: big.NewInt(1),
			CoinTreeRoot: &cr, DataTreeRoot: &dr, DataMarkerRoot: &mr}
		c.insert(&testBlock{header: hdr, records: records})
		parent = hdr.Hash()
		return parent
	}
	anchor := block(nil, nil)
	leaves := make([]common.Hash, PageLeaves)
	var records []Record
	for i := range leaves {
		leaves[i] = testLeaf(i)
		records = append(records, Record{Kind: Coin, Position: uint32(i), Leaf: leaves[i]}, Record{Kind: CoinMarkers, Leaf: testLeaf(-1 - i)})
	}
	records = append(records, Record{Kind: CoinMarkers, Leaf: testLeaf(-1 - PageLeaves)})
	filled := block(leaves, records)
	empty := block(leaves, nil)
	leaf := testLeaf(PageLeaves)
	next := block([]common.Hash{leaf}, []Record{{Kind: Coin, TreeIndex: 1, Leaf: leaf}})
	tail, err := NewRestoreTail(h, anchor, [4]RestoreEnd{})
	if err != nil {
		t.Fatal(err)
	}
	if err := rawdb.WriteGhostTreePageRoot(db, uint8(Coin), 0, 0, common.Hash{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := tail.Next(filled); !errors.Is(err, ErrPageMismatch) {
		t.Fatalf("wrong completed page accepted: %v", err)
	}
	if err := rawdb.WriteGhostTreePageRoot(db, uint8(Coin), 0, 0, PageRoot(Coin, leaves)); err != nil {
		t.Fatal(err)
	}
	got, err := tail.Next(filled)
	if err != nil || len(got[CoinMarkers]) != PageLeaves+1 || got[CoinMarkers][PageLeaves].Index != 1 || got[CoinMarkers][PageLeaves].Position != 0 {
		t.Fatalf("marker rollover: %v", err)
	}
	if _, err := tail.Next(empty); err != nil {
		t.Fatal(err)
	}
	got, err = tail.Next(next)
	if err != nil || len(got[Coin]) != 1 || got[Coin][0].Index != 1 || got[Coin][0].Position != 0 || got[Coin][0].Leaf != leaf {
		t.Fatalf("tree rollover: %v", err)
	}
}
