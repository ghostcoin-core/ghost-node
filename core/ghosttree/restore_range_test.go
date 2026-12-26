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
)

func TestRestoreRunLength(t *testing.T) {
	for _, tc := range []struct {
		slots []slot
		size  int
	}{
		{[]slot{{Coin, 0, 7}}, 1},
		{[]slot{{Coin, 0, 7}, {Coin, 0, 8}, {Data, 0, 9}}, 2},
		{[]slot{{Data, 3, 8}, {Data, 4, 9}}, 1},
		{[]slot{{Data, 3, 8}, {Data, 3, 10}}, 1},
		{[]slot{{Data, 3, 8}, {Data, 3, 8}}, 1},
		{[]slot{{Coin, 0, PageLeaves - 1}, {Coin, 0, PageLeaves}}, 1},
		{[]slot{{DataMarkers, 1, math.MaxUint32 - 1}, {DataMarkers, 1, math.MaxUint32}, {DataMarkers, 1, 0}}, 2},
	} {
		if got := restoreRunLength(tc.slots); got != tc.size {
			t.Fatalf("run of %v: got %d, want %d", tc.slots, got, tc.size)
		}
	}
}

// Add the empty genesis or one child. The input records and independently
// built roots give the expected output for both ordered and point reads.
func writeRestoreBlock(t testing.TB, h *History, parent common.Hash, seed int, kinds ...Kind) (common.Hash, [4][]RestoreEntry) {
	t.Helper()
	var expected [4][]RestoreEntry
	var leaves [4][]common.Hash
	records := make([]Record, len(kinds))
	for i, k := range kinds {
		pos := uint32(len(leaves[k]))
		leaf := testLeaf(seed + i)
		leaves[k] = append(leaves[k], leaf)
		r := Record{Kind: k, Position: pos, Leaf: leaf}
		if k.valid() {
			r.Note = testNote(leaf)
			if i%2 != 0 {
				r.Salt = testSalt(byte(i))
			}
		}
		records[i] = r
		expected[k] = append(expected[k], RestoreEntry{Position: pos, Leaf: leaf, Tag: noteTag(&r.Note)})
	}
	n := uint64(0)
	if parent != (common.Hash{}) {
		n = 1
	}
	cr, dr, mr := naiveRoot(Coin, Release.Depth, leaves[Coin]), naiveRoot(Data, Release.Depth, leaves[Data]), EmptyMarkerSetRoot
	header := &types.Header{
		ParentHash: parent, Number: new(big.Int).SetUint64(n), Difficulty: big.NewInt(1), BaseFee: big.NewInt(1),
		CoinTreeRoot: &cr, DataTreeRoot: &dr, DataMarkerRoot: &mr,
	}
	hash := header.Hash()
	rawdb.WriteHeader(h.db, header)
	rawdb.WriteCanonicalHash(h.db, hash, n)
	if err := h.ApplyBlock(hash, n, records); err != nil {
		t.Fatal(err)
	}
	if err := writeHead(h.db, n, hash); err != nil {
		t.Fatal(err)
	}
	return hash, expected
}

func TestRestoreTailOrderedRuns(t *testing.T) {
	for _, engine := range []string{"Pebble", "LevelDB"} {
		t.Run(engine, func(t *testing.T) {
			dir := t.TempDir()
			db := openLeafStore(t, engine, dir, false)
			h := NewHistory(db)
			genesis, _ := writeRestoreBlock(t, h, common.Hash{}, 0)
			var kinds []Kind
			for _, run := range []struct {
				k Kind
				n int
			}{{Coin, 13}, {Data, 9}, {CoinMarkers, 8}, {Coin, PageLeaves + 3}, {DataMarkers, 25}, {Coin, 1}} {
				for range run.n {
					kinds = append(kinds, run.k)
				}
			}
			hash, want := writeRestoreBlock(t, h, genesis, 0, kinds...)
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db = openLeafStore(t, engine, dir, false)
			defer func() {
				if err := db.Close(); err != nil {
					t.Error(err)
				}
			}()
			h = NewHistory(db)
			start := func(h *History) *RestoreTail {
				t.Helper()
				tail, err := NewRestoreTail(h, genesis, [4]RestoreEnd{})
				if err != nil {
					t.Fatal(err)
				}
				return tail
			}
			ordered, point := start(h), start(NewHistory(pointLeaves{db}))
			check := func(rejection error) {
				t.Helper()
				a, b := *ordered, *point
				got, err := a.Next(hash)
				ref, pointErr := b.Next(hash)
				if rejection != nil {
					empty := [4][]RestoreEntry{}
					if !errors.Is(err, rejection) || !errors.Is(pointErr, rejection) || err.Error() != pointErr.Error() ||
						!reflect.DeepEqual(got, empty) || !reflect.DeepEqual(ref, empty) || a != *ordered || b != *point {
						t.Fatalf("wanted atomic %v, ordered %v, point %v", rejection, err, pointErr)
					}
					return
				}
				if err != nil || pointErr != nil || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(ref, want) ||
					a.ends != b.ends || a.parent != hash || a.number != 1 {
					t.Fatalf("different entries or cursor, ordered %v, point %v", err, pointErr)
				}
			}
			check(nil)
			coin := uint8(Coin)
			get := func(pos uint32) []byte {
				t.Helper()
				v, err := rawdb.ReadGhostTreeLeaf(db, coin, 0, pos)
				if err != nil || v == nil {
					t.Fatalf("read %d: %v", pos, err)
				}
				return v
			}
			put := func(pos uint32, v []byte) {
				t.Helper()
				if err := rawdb.WriteGhostTreeLeaf(db, coin, 0, pos, v); err != nil {
					t.Fatal(err)
				}
			}
			saved := get(11)
			if err := rawdb.DeleteGhostTreeLeaf(db, coin, 0, 11); err != nil {
				t.Fatal(err)
			}
			check(ErrCorruptHistory)
			put(11, saved[:3])
			check(ErrCorruptHistory)
			other := bytes.Clone(saved)
			other[7]++
			put(11, other)
			check(ErrCorruptHistory)
			put(11, saved)
			// A page mismatch must win over the following record's error.
			root, ok, err := rawdb.ReadGhostTreePageRoot(db, coin, 0, 0)
			if err != nil || !ok {
				t.Fatalf("missing page root: %v", err)
			}
			saved = get(PageLeaves)
			put(PageLeaves, saved[:2])
			bad := root
			bad[0] ^= 1
			if err := rawdb.WriteGhostTreePageRoot(db, coin, 0, 0, bad); err != nil {
				t.Fatal(err)
			}
			check(ErrPageMismatch)
			if err := rawdb.WriteGhostTreePageRoot(db, coin, 0, 0, root); err != nil {
				t.Fatal(err)
			}
			check(ErrCorruptHistory)
			put(PageLeaves, saved)
			check(nil)
			if err := h.RevertBlock(hash); err != nil {
				t.Fatal(err)
			}
			next, replaced := writeRestoreBlock(t, h, genesis, len(kinds), kinds[:45]...)
			check(ErrNotCanonical)
			hash, want = next, replaced
			check(nil)
		})
	}
}

func BenchmarkRestoreTailRuns(b *testing.B) {
	for _, engine := range []string{"Pebble", "LevelDB"} {
		for _, n := range []int{1, 8, 32, 256, PageLeaves} {
			b.Run(fmt.Sprintf("%s/%d", engine, n), func(b *testing.B) {
				dir := b.TempDir()
				db := openLeafStore(b, engine, dir, false)
				h := NewHistory(db)
				genesis, _ := writeRestoreBlock(b, h, common.Hash{}, 0)
				kinds := make([]Kind, n)
				for i := range kinds {
					kinds[i] = Coin
				}
				hash, _ := writeRestoreBlock(b, h, genesis, 0, kinds...)
				if err := db.Close(); err != nil {
					b.Fatal(err)
				}
				db = openLeafStore(b, engine, dir, true)
				defer db.Close()
				start, err := NewRestoreTail(NewHistory(db), genesis, [4]RestoreEnd{})
				if err != nil {
					b.Fatal(err)
				}
				b.ReportAllocs()
				for b.Loop() {
					tail := *start
					rows, err := tail.Next(hash)
					if err != nil || len(rows[Coin]) != n {
						b.Fatalf("next: %v", err)
					}
				}
			})
		}
	}
}
