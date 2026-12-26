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
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
)

func pageRecords(kind Kind, first, n, seed int) []Record {
	records := make([]Record, n)
	for i := range records {
		pos := first + i
		leaf := testLeaf(seed + pos)
		records[i] = Record{Kind: kind, Position: uint32(pos), Leaf: leaf, Note: testNote(leaf)}
		if pos%2 != 0 {
			records[i].Salt = testSalt(byte(pos))
		}
	}
	return records
}

// Capture the order and exact bytes of the proposed batch before publication.
type pagePuts [][2][]byte

func (w *pagePuts) Put(k, v []byte) error {
	*w = append(*w, [2][]byte{bytes.Clone(k), bytes.Clone(v)})
	return nil
}

func (*pagePuts) Delete([]byte) error { panic("unexpected deletion during page commit") }

func TestHistoryPageCommit(t *testing.T) {
	for _, engine := range []string{"Pebble", "LevelDB"} {
		t.Run(engine, func(t *testing.T) {
			dir := t.TempDir()
			db := openLeafStore(t, engine, dir, false)
			const first = PageLeaves - 32
			records := pageRecords(Coin, 0, first, 0)
			if err := NewHistory(db).ApplyBlock(common.Hash{1}, 1, records); err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db = openLeafStore(t, engine, dir, false)
			defer db.Close()
			h, point := NewHistory(db), NewHistory(pointLeaves{db})
			checkRoot := func(page uint32, want common.Hash) {
				t.Helper()
				got, ok, err := rawdb.ReadGhostTreePageRoot(db, uint8(Coin), 0, page)
				if err != nil || got != want || ok != (want != (common.Hash{})) {
					t.Fatalf("page %d: %x, %v, %v", page, got, ok, err)
				}
			}
			checkRoot(0, common.Hash{})
			for i, n := range []int{31, 32, 45} {
				hash := common.Hash{byte(i + 2)}
				tail := pageRecords(Coin, first, n, (i+1)*PageLeaves)
				writes := func(store *History) pagePuts {
					t.Helper()
					store.lock.Lock()
					defer store.lock.Unlock()
					var w pagePuts
					if err := store.applyBlock(&w, hash, 2, tail, new(markerHints)); err != nil {
						t.Fatal(err)
					}
					return w
				}
				if !reflect.DeepEqual(writes(h), writes(point)) {
					t.Fatalf("different writes with %d incoming records", n)
				}
				if err := h.ApplyBlock(hash, 2, tail); err != nil {
					t.Fatal(err)
				}
				var root common.Hash
				if first+n >= PageLeaves {
					leaves := make([]common.Hash, PageLeaves)
					for j, record := range append(records, tail...)[:PageLeaves] {
						leaves[j] = record.Leaf
					}
					root = PageRoot(Coin, leaves)
				}
				checkRoot(0, root)
				checkRoot(1, common.Hash{})
				if err := h.RevertBlock(hash); err != nil {
					t.Fatal(err)
				}
				checkRoot(0, common.Hash{})
				if enc, err := rawdb.ReadGhostTreeLeaf(db, uint8(Coin), 0, uint32(first+n-1)); err != nil || enc != nil {
					t.Fatalf("reverted record survived: %v", err)
				}
			}
		})
	}
}

func TestHistoryPagePrefixErrors(t *testing.T) {
	for _, engine := range []string{"Pebble", "LevelDB"} {
		t.Run(engine, func(t *testing.T) {
			db := openLeafStore(t, engine, t.TempDir(), false)
			defer db.Close()
			h, point := NewHistory(db), NewHistory(pointLeaves{db})
			records := pageRecords(Data, 0, PageLeaves, 0)
			if err := h.ApplyBlock(common.Hash{1}, 1, records[:PageLeaves-1]); err != nil {
				t.Fatal(err)
			}
			hash := common.Hash{2}
			tail := records[PageLeaves-1:]
			check := func() {
				t.Helper()
				want := point.ApplyBlock(hash, 2, tail)
				got := h.ApplyBlock(hash, 2, tail)
				if !errors.Is(got, ErrCorruptHistory) || !errors.Is(want, ErrCorruptHistory) || got.Error() != want.Error() {
					t.Fatalf("ordered %v, point %v", got, want)
				}
				if enc, err := rawdb.ReadGhostTreeBlock(db, hash); err != nil || enc != nil {
					t.Fatalf("block written on error: %v", err)
				}
				if enc, err := rawdb.ReadGhostTreeLeaf(db, uint8(Data), 0, PageLeaves-1); err != nil || enc != nil {
					t.Fatalf("leaf written on error: %v", err)
				}
				if _, ok, err := rawdb.ReadGhostTreePageRoot(db, uint8(Data), 0, 0); err != nil || ok {
					t.Fatalf("root written on error: %v", err)
				}
			}
			original, err := rawdb.ReadGhostTreeLeaf(db, uint8(Data), 0, 11)
			if err != nil {
				t.Fatal(err)
			}
			if err := rawdb.DeleteGhostTreeLeaf(db, uint8(Data), 0, 11); err != nil {
				t.Fatal(err)
			}
			if err := rawdb.WriteGhostTreeLeaf(db, uint8(Data), 0, 12, []byte{1}); err != nil {
				t.Fatal(err)
			}
			check()
			if err := rawdb.WriteGhostTreeLeaf(db, uint8(Data), 0, 11, original); err != nil {
				t.Fatal(err)
			}
			check()
			// Repair the hole in the incoming block. Later persisted slots must
			// still be read after the first pending entry.
			if err := rawdb.DeleteGhostTreeLeaf(db, uint8(Data), 0, 12); err != nil {
				t.Fatal(err)
			}
			if err := h.ApplyBlock(hash, 2, []Record{records[12], tail[0]}); err != nil {
				t.Fatal(err)
			}
			leaves := make([]common.Hash, PageLeaves)
			for i, record := range records {
				leaves[i] = record.Leaf
			}
			if got, ok, err := rawdb.ReadGhostTreePageRoot(db, uint8(Data), 0, 0); err != nil || !ok || got != PageRoot(Data, leaves) {
				t.Fatalf("mixed pending and persisted records: %v, %v", ok, err)
			}
		})
	}
}

func TestHistoryPagePrefixBounds(t *testing.T) {
	const width = 2 * minLeafScan
	const first = 1<<32 - width
	const index = math.MaxUint64
	for _, engine := range []string{"Pebble", "LevelDB"} {
		t.Run(engine, func(t *testing.T) {
			db := openLeafStore(t, engine, t.TempDir(), false)
			h := NewHistory(db)
			batch := db.NewBatch()
			for i := range width {
				rec := stored{number: 1, leaf: testLeaf(i)}
				if err := rawdb.WriteGhostTreeLeaf(batch, uint8(Data), index, first+uint32(i), rec.encode()); err != nil {
					t.Fatal(err)
				}
			}
			if err := batch.Write(); err != nil {
				t.Fatal(err)
			}
			h.lock.Lock()
			defer h.lock.Unlock()
			for _, cut := range []int{0, minLeafScan - 1, minLeafScan, width - 1, width} {
				pending := map[slot]*stored{{Coin, index, first}: {}, {Data, index - 1, first}: {}}
				if cut < width {
					pending[slot{Data, index, first + uint32(cut)}] = &stored{leaf: testLeaf(width)}
				}
				leaves := make([]common.Hash, width)
				n, err := h.readPagePrefix(Data, index, first, pending, leaves)
				want := cut
				if want < minLeafScan {
					want = 0
				}
				if n != want || err != nil {
					t.Fatalf("pending at %d, read %d: %v", cut, n, err)
				}
				for i, leaf := range leaves {
					var expected common.Hash
					if i < want {
						expected = testLeaf(i)
					}
					if leaf != expected {
						t.Fatalf("pending at %d, unexpected leaf %d", cut, i)
					}
				}
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			if n, err := h.readPagePrefix(Data, index, first, nil, make([]common.Hash, width)); n != 0 || err == nil {
				t.Fatalf("after close: %d, %v", n, err)
			}
		})
	}
}

// Time the public import, excluding rollback between iterations.
func BenchmarkHistoryPageCommit(b *testing.B) {
	for _, engine := range []string{"Pebble", "LevelDB"} {
		for _, end := range []int{PageLeaves - 1, PageLeaves} {
			b.Run(fmt.Sprintf("%s/%d", engine, end), func(b *testing.B) {
				const width = 32
				db := openLeafStore(b, engine, b.TempDir(), false)
				defer db.Close()
				h := NewHistory(db)
				records := pageRecords(Coin, 0, end, 0)
				if err := h.ApplyBlock(common.Hash{1}, 1, records[:end-width]); err != nil {
					b.Fatal(err)
				}
				b.ReportAllocs()
				for b.Loop() {
					if err := h.ApplyBlock(common.Hash{2}, 2, records[end-width:]); err != nil {
						b.Fatal(err)
					}
					b.StopTimer()
					if err := h.RevertBlock(common.Hash{2}); err != nil {
						b.Fatal(err)
					}
					b.StartTimer()
				}
			})
		}
	}
}
