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
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/ethdb"
)

// A wrapper keeps the tag index scan and uses point lookups for leaves.
type bucketPoints struct{ ethdb.Database }

func TestBucketScanBounds(t *testing.T) {
	const last = math.MaxUint32
	exact := make([]uint32, MinBucketNotes)
	for i := range exact {
		exact[i] = uint32(i*4 + 1)
	}
	exact[0] = 0
	exact[len(exact)-1] = 2*MaxBucketEntries - 1
	wide := append([]uint32{}, exact...)
	wide = append(wide, 2*MaxBucketEntries)
	for _, tt := range []struct {
		positions []uint32
		want      bool
	}{
		{nil, false}, {[]uint32{0, 1, 2, 3, 4, 5, 6}, false},
		{[]uint32{0, 1, 2, 3, 4, 5, 6, 7}, true},
		{[]uint32{1, 2, 3, 4, 5, 6, 7, 32}, true},
		{[]uint32{1, 2, 3, 4, 5, 6, 7, 33}, false},
		{[]uint32{last - 7, last - 6, last - 5, last - 4, last - 3, last - 2, last - 1, last}, true},
		{exact, true}, {wide, false},
	} {
		if got := denseBucket(tt.positions); got != tt.want {
			t.Fatalf("length %d: got %v, want %v", len(tt.positions), got, tt.want)
		}
	}
}

func TestBucketOrderedReads(t *testing.T) {
	for _, engine := range []string{"Pebble", "LevelDB"} {
		t.Run(engine, func(t *testing.T) {
			dir := t.TempDir()
			db := openLeafStore(t, engine, dir, false)
			const count = 2*PageLeaves + 64
			anchor := writeLeafHistory(t, NewHistory(db), count, 0)
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db = openLeafStore(t, engine, dir, false)
			defer func() {
				if err := db.Close(); err != nil {
					t.Error(err)
				}
			}()
			h, point := NewHistory(db), NewHistory(bucketPoints{db})
			compare := func(prefix, start uint32, limit int, fail string) *NoteBucket {
				t.Helper()
				want, werr := ReadNoteBucketPage(point, Coin, 0, 1, prefix, anchor, start, limit)
				got, gerr := ReadNoteBucketPage(h, Coin, 0, 1, prefix, anchor, start, limit)
				if fail != "" {
					if got != nil || want != nil || !errors.Is(werr, ErrCorruptHistory) || !errors.Is(gerr, ErrCorruptHistory) || werr.Error() != gerr.Error() || !strings.Contains(gerr.Error(), fail) {
						t.Fatalf("ordered error %v, point error %v, want %q", gerr, werr, fail)
					}
					return nil
				}
				if werr != nil || gerr != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("prefix %d, start %d, limit %d: ordered error %v, point error %v", prefix, start, limit, gerr, werr)
				}
				return got
			}
			for _, limit := range []int{1, 7, 8, 128, 0} {
				got := compare(0, 0, limit, "")
				if got.More {
					compare(0, got.Next, limit, "")
				}
			}
			compare(1, count/2, 128, "")
			compare(0, count, 128, "")
			rows := compare(0, 0, 128, "").Entries
			positions := make([]uint32, len(rows))
			for i := range rows {
				positions[i] = rows[i].Position
			}
			if len(rows) != 128 || !denseBucket(positions) {
				t.Fatal("expected a dense run")
			}
			rows[0].Note[0]++
			for _, entry := range rows {
				if entry.Salt != nil {
					entry.Salt[0]++
					break
				}
			}
			compare(0, 0, 128, "")
			read := func(pos uint32) []byte {
				t.Helper()
				b, err := rawdb.ReadGhostTreeLeaf(db, uint8(Coin), 0, pos)
				if err != nil || b == nil {
					t.Fatalf("read %d: %v", pos, err)
				}
				return b
			}
			put := func(pos uint32, data []byte) {
				t.Helper()
				if err := rawdb.WriteGhostTreeLeaf(db, uint8(Coin), 0, pos, data); err != nil {
					t.Fatal(err)
				}
			}
			drop := func(pos uint32) {
				t.Helper()
				if err := rawdb.DeleteGhostTreeLeaf(db, uint8(Coin), 0, pos); err != nil {
					t.Fatal(err)
				}
			}
			// An unrequested slot may be absent or have a different width.
			var skipped uint32
			for i := 1; i < len(rows); i++ {
				if rows[i-1].Position+1 < rows[i].Position {
					skipped = rows[i-1].Position + 1
					break
				}
			}
			if skipped == 0 {
				t.Fatal("expected an intervening slot")
			}
			data := read(skipped)
			drop(skipped)
			compare(0, 0, 128, "")
			put(skipped, data[:2])
			compare(0, 0, 128, "")
			put(skipped, data)
			// A repeated index entry is still returned twice.
			pos := rows[12].Position
			tag := noteTag(&rows[12].Note)
			tag[2] ^= 1
			if err := rawdb.WriteGhostTreeTag(db, uint8(Coin), tagLevel(pos), 0, tag, pos); err != nil {
				t.Fatal(err)
			}
			repeated := compare(0, 0, 128, "").Entries
			if repeated[12].Position != pos || repeated[13].Position != pos {
				t.Fatal("lost duplicate position")
			}
			if err := rawdb.DeleteGhostTreeTag(db, uint8(Coin), tagLevel(pos), 0, tag, pos); err != nil {
				t.Fatal(err)
			}
			// Validate each requested tag before fetching the next record.
			later := rows[13].Position
			first, second := read(pos), read(later)
			wrong := bytes.Clone(first)
			wrong[8+len(rows[12].Leaf)] ^= 0x80
			drop(later)
			put(pos, wrong)
			compare(0, 0, 128, "indexed under another tag")
			put(pos, first[:2])
			compare(0, 0, 128, "2 bytes")
			put(pos, first)
			compare(0, 0, 128, "missing")
			put(later, second)
			compare(0, 0, 128, "")
			if err := h.RevertBlock(anchor); err != nil {
				t.Fatal(err)
			}
			anchor = writeLeafHistory(t, h, count, 2*count)
			compare(1, 0, 128, "")
		})
	}
}

func BenchmarkHistoryBuckets(b *testing.B) {
	for _, engine := range []string{"Pebble", "LevelDB"} {
		for _, n := range []int{4, PageLeaves - 1, 2 * PageLeaves, 8 * PageLeaves} {
			b.Run(fmt.Sprintf("%s/%d", engine, n), func(b *testing.B) {
				dir := b.TempDir()
				db := openLeafStore(b, engine, dir, false)
				anchor := writeLeafHistory(b, NewHistory(db), n, 0)
				if err := db.Close(); err != nil {
					b.Fatal(err)
				}
				db = openLeafStore(b, engine, dir, true)
				defer db.Close()
				h, bits := NewHistory(db), BucketBits(uint64(n))
				for _, limit := range []int{32, MaxBucketEntries} {
					b.Run(fmt.Sprint(limit), func(b *testing.B) {
						b.ReportAllocs()
						for b.Loop() {
							if _, err := ReadNoteBucketPage(h, Coin, 0, bits, 0, anchor, 0, limit); err != nil {
								b.Fatal(err)
							}
						}
					})
				}
			})
		}
	}
}
