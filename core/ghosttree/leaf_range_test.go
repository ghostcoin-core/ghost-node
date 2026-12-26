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
	"fmt"
	"math"
	"math/big"
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
)

// A wrapped database must retain the original point reads and their errors.
type pointLeaves struct{ ethdb.Database }

func (db pointLeaves) NewIterator(prefix, start []byte) ethdb.Iterator {
	panic("unexpected iterator on wrapped database")
}

func openLeafStore(t testing.TB, engine, dir string, readonly bool) ethdb.Database {
	t.Helper()
	var db ethdb.Database
	var err error
	switch engine {
	case "Pebble":
		db, err = rawdb.NewPebbleDBDatabase(dir, 16, 16, "", readonly, false)
	case "LevelDB":
		db, err = rawdb.NewLevelDBDatabase(dir, 16, 16, "", readonly)
	default:
		t.Fatal(engine)
	}
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// Write a synthetic history with a marker for every fourth entry and
// alternating salted and unsalted leaves. Only the read path is timed.
func writeLeafHistory(t testing.TB, h *History, n, seed int) common.Hash {
	t.Helper()
	var s treeState
	records := make([]Record, 0, n+n/4+1)
	for i := 0; i < n; i++ {
		leaf := testLeaf(seed + i)
		rec := Record{Kind: Coin, Position: uint32(i), Leaf: leaf, Note: testNote(leaf)}
		if i%2 != 0 {
			rec.Salt = testSalt(byte(i))
		}
		records = append(records, rec)
		s.restoreAppend(Release, Coin, leaf)
		if i%4 == 0 {
			records = append(records, Record{Kind: CoinMarkers, Leaf: leaf})
		}
	}
	coin, data, marker := s.frontierRoot(Release, Coin), EmptyRoot(Data), EmptyMarkerSetRoot
	header := &types.Header{Number: big.NewInt(1), Difficulty: big.NewInt(1), BaseFee: big.NewInt(1), CoinTreeRoot: &coin, DataTreeRoot: &data, DataMarkerRoot: &marker}
	anchor := header.Hash()
	rawdb.WriteHeader(h.db, header)
	rawdb.WriteCanonicalHash(h.db, anchor, 1)
	if err := h.ApplyBlock(anchor, 1, records); err != nil {
		t.Fatal(err)
	}
	if err := writeHead(h.db, 1, anchor); err != nil {
		t.Fatal(err)
	}
	return anchor
}

func TestHistoryOrderedReads(t *testing.T) {
	for _, engine := range []string{"Pebble", "LevelDB"} {
		t.Run(engine, func(t *testing.T) {
			dir := t.TempDir()
			db := openLeafStore(t, engine, dir, false)
			anchor := writeLeafHistory(t, NewHistory(db), PageLeaves+16, 0)
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db = openLeafStore(t, engine, dir, false)
			defer func() {
				if err := db.Close(); err != nil {
					t.Error(err)
				}
			}()
			h, point := NewHistory(db), NewHistory(pointLeaves{db})
			compare := func() {
				t.Helper()
				indexes := []uint32{0, 1}
				want, err := point.PageSet(Coin, 0, indexes, anchor)
				if err != nil {
					t.Fatal(err)
				}
				got, err := h.PageSet(Coin, 0, indexes, anchor)
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("page set: %v", err)
				}
				got[0].Entries[1].Note[0]++
				got[0].Entries[1].Salt[0]++
				page, err := h.Page(Coin, 0, 0, anchor)
				if err != nil || !reflect.DeepEqual(page, want[0]) {
					t.Fatalf("reader retained returned storage: %v", err)
				}
				wm, err := point.MarkerPage(CoinMarkers, 0, 0, anchor)
				if err != nil {
					t.Fatal(err)
				}
				gm, err := h.MarkerPage(CoinMarkers, 0, 0, anchor)
				if err != nil || !reflect.DeepEqual(gm, wm) {
					t.Fatalf("markers: %v", err)
				}
			}
			compare()
			const pos = 11
			original, err := rawdb.ReadGhostTreeLeaf(db, uint8(Coin), 0, pos)
			if err != nil {
				t.Fatal(err)
			}
			checkError := func(want error) {
				t.Helper()
				_, slow := point.Page(Coin, 0, 0, anchor)
				p, err := h.Page(Coin, 0, 0, anchor)
				if p != nil || !errors.Is(slow, want) || !errors.Is(err, want) || err.Error() != slow.Error() {
					t.Fatalf("got %v, point read %v", err, slow)
				}
			}
			put := func(enc []byte) {
				t.Helper()
				if err := rawdb.WriteGhostTreeLeaf(db, uint8(Coin), 0, pos, enc); err != nil {
					t.Fatal(err)
				}
			}
			if err := rawdb.DeleteGhostTreeLeaf(db, uint8(Coin), 0, pos); err != nil {
				t.Fatal(err)
			}
			checkError(ErrCorruptHistory)
			put(original[:3])
			checkError(ErrCorruptHistory)
			wrong := bytes.Clone(original)
			wrong[8] ^= 1
			put(wrong)
			checkError(ErrPageMismatch)
			put(original)
			if err := h.RevertBlock(anchor); err != nil {
				t.Fatal(err)
			}
			old := anchor
			anchor = writeLeafHistory(t, h, PageLeaves+16, 2*PageLeaves)
			if _, err := h.Page(Coin, 0, 0, old); !errors.Is(err, ErrNotCanonical) {
				t.Fatalf("old anchor: %v", err)
			}
			compare()
		})
	}
}

func TestHistoryOrderedReadBounds(t *testing.T) {
	db := openLeafStore(t, "Pebble", t.TempDir(), false)
	defer db.Close()
	h := NewHistory(db)
	const first = uint64(1<<32 - minLeafScan)
	const index = math.MaxUint64
	batch := db.NewBatch()
	for n := first; n < 1<<32; n++ {
		rec := stored{number: 2, leaf: testLeaf(int(n - first))}
		if err := rawdb.WriteGhostTreeLeaf(batch, uint8(Data), index, uint32(n), rec.encode()); err != nil {
			t.Fatal(err)
		}
	}
	if err := batch.Write(); err != nil {
		t.Fatal(err)
	}
	for _, size := range []uint64{0, 1, minLeafScan - 1, minLeafScan} {
		leaves := make([]common.Hash, size)
		if err := h.readLeaves(Data, index, first, leaves, nil); err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		for i, leaf := range leaves {
			if leaf != testLeaf(i) {
				t.Fatalf("wrong leaf at %d", i)
			}
		}
	}
}

func BenchmarkHistoryPages(b *testing.B) {
	for _, engine := range []string{"Pebble", "LevelDB"} {
		for _, n := range []int{16, PageLeaves - 1, 4*PageLeaves - 1} {
			b.Run(fmt.Sprintf("%s/%d", engine, n), func(b *testing.B) {
				dir := b.TempDir()
				db := openLeafStore(b, engine, dir, false)
				anchor := writeLeafHistory(b, NewHistory(db), n, 0)
				if err := db.Close(); err != nil {
					b.Fatal(err)
				}
				db = openLeafStore(b, engine, dir, true)
				defer db.Close()
				h := NewHistory(db)
				roots, err := h.PageRoots(Coin, 0, anchor)
				if err != nil {
					b.Fatal(err)
				}
				pages := make([]uint32, len(roots))
				for i := range pages {
					pages[i] = uint32(i)
				}
				for _, op := range []string{"Page", "PageSet", "MarkerPage", "FreshPage"} {
					b.Run(op, func(b *testing.B) {
						b.ReportAllocs()
						for b.Loop() {
							var err error
							switch op {
							case "Page":
								_, err = h.Page(Coin, 0, pages[len(pages)-1], anchor)
							case "PageSet":
								_, err = h.PageSet(Coin, 0, pages, anchor)
							case "MarkerPage":
								_, err = h.MarkerPage(CoinMarkers, 0, 0, anchor)
							case "FreshPage":
								_, err = NewHistory(db).Page(Coin, 0, pages[len(pages)-1], anchor)
							}
							if err != nil {
								b.Fatal(err)
							}
						}
					})
				}
			})
		}
	}
}
