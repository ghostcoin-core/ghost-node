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
	"github.com/ethereum/go-ethereum/ethdb"
)

func TestHistoryBlockFrame(t *testing.T) {
	// The format accepts any kind byte. Kind checks belong to the consumer.
	rows := []slot{{Coin, 0, 0}, {DataMarkers, 1, 2}, {Kind(255), math.MaxUint64, math.MaxUint32}}
	for _, number := range []uint64{0, 1, math.MaxUint64} {
		for _, want := range [][]slot{nil, rows[:1], rows} {
			enc := encodeBlock(number, want)
			n, b, err := blockFrame(enc)
			if err != nil || n != number || !bytes.Equal(b, enc[8:]) {
				t.Fatalf("frame %d/%d: %v", number, len(want), err)
			}
			got, slots, err := decodeBlock(enc)
			clear(enc)
			if err != nil || got != number || !reflect.DeepEqual(slots, want) || cap(slots) != len(slots) {
				t.Fatalf("block %d/%d: got %d %v, cap %d, %v", number, len(want), got, slots, cap(slots), err)
			}
		}
	}
	for size := 0; size < 8+3*slotSize; size++ {
		if size >= 8 && (size-8)%slotSize == 0 {
			continue
		}
		n, slots, err := decodeBlock(make([]byte, size))
		if n != 0 || slots != nil || !errors.Is(err, ErrCorruptHistory) || err.Error() != fmt.Sprintf("%v: block entry of %d bytes", ErrCorruptHistory, size) {
			t.Fatalf("entry length %d: %d, %v, %v", size, n, slots, err)
		}
	}
}

type coverageStore struct {
	ethdb.Database
	reads, fail int
	failure     error
}

func (d *coverageStore) Has(key []byte) (bool, error) {
	d.reads++
	if d.reads == d.fail {
		return false, d.failure
	}
	return d.Database.Has(key)
}

// Both consumers must stop at the same failed read or check. The caller
// needing only a coverage decision must still reject a partial final slot.
func TestHistoryCoverageChecks(t *testing.T) {
	anchor, head := common.Hash{1}, common.Hash{2}
	stop := errors.New("history read failed")
	slots := []slot{{Data, 3, 0}, {Coin, 7, 1}, {CoinMarkers, 0, 2}}
	for _, tc := range []struct {
		name                string
		haveHead, canonical bool
		height              uint64
		entry               []byte
		fail, reads         int
		want                error
		detail              string
		out                 []slot
	}{
		{"read head", false, false, 0, nil, 1, 1, stop, "", nil},
		{"no head", false, false, 0, nil, 0, 1, ErrHistoryNotReady, "no history head", nil},
		{"behind", true, false, 1, nil, 2, 1, ErrHistoryNotReady, "history at block 1, anchor at 2", nil},
		{"noncanonical", true, false, 3, nil, 2, 1, ErrHistoryNotReady, fmt.Sprintf("history head 3 %x not canonical", head), nil},
		{"read anchor", true, true, 3, nil, 2, 2, stop, "", nil},
		{"not applied", true, true, 3, nil, 0, 2, ErrHistoryNotReady, fmt.Sprintf("anchor %x not applied", anchor), nil},
		{"short", true, true, 3, []byte{1, 2}, 0, 2, ErrCorruptHistory, "block entry of 2 bytes", nil},
		{"length before number", true, true, 3, append(encodeBlock(1, slots), 0), 0, 2, ErrCorruptHistory, "block entry of 48 bytes", nil},
		{"height", true, true, 3, encodeBlock(1, slots), 0, 2, ErrCorruptHistory, fmt.Sprintf("anchor %x applied at 1", anchor), nil},
		{"empty", true, true, 3, encodeBlock(2, nil), 0, 2, nil, "", nil},
		{"applied", true, true, 3, encodeBlock(2, slots), 0, 2, nil, "", slots},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := &coverageStore{Database: rawdb.NewMemoryDatabase(), fail: tc.fail, failure: stop}
			defer db.Close()
			if tc.haveHead {
				if err := writeHead(db, tc.height, head); err != nil {
					t.Fatal(err)
				}
			}
			if tc.canonical {
				rawdb.WriteCanonicalHash(db, head, tc.height)
			}
			if tc.entry != nil {
				if err := rawdb.WriteGhostTreeBlock(db, anchor, tc.entry); err != nil {
					t.Fatal(err)
				}
			}
			check := func(err error) {
				t.Helper()
				if db.reads != tc.reads || !errors.Is(err, tc.want) {
					t.Fatalf("%d reads, error %v", db.reads, err)
				}
				if tc.detail != "" && err.Error() != fmt.Sprintf("%v: %s", tc.want, tc.detail) {
					t.Fatalf("wrong error: %v", err)
				}
				db.reads = 0
			}
			h := NewHistory(db)
			h.lock.RLock()
			defer h.lock.RUnlock()
			check(h.covers(anchor, 2))
			got, err := h.coveredSlots(anchor, 2)
			check(err)
			if !reflect.DeepEqual(got, tc.out) {
				t.Fatalf("slots %v, want %v", got, tc.out)
			}
		})
	}
}

func BenchmarkHistoryCoverage(b *testing.B) {
	for _, engine := range []string{"Pebble", "LevelDB"} {
		for _, n := range []int{0, 32, 256, PageLeaves} {
			b.Run(fmt.Sprintf("%s/%d", engine, n), func(b *testing.B) {
				db := openLeafStore(b, engine, b.TempDir(), false)
				defer db.Close()
				h := NewHistory(db)
				anchor := common.Hash{1}
				rawdb.WriteCanonicalHash(db, anchor, 1)
				if err := h.ApplyBlock(anchor, 1, pageRecords(Coin, 0, n, 0)); err != nil {
					b.Fatal(err)
				}
				if err := writeHead(db, 1, anchor); err != nil {
					b.Fatal(err)
				}
				for _, name := range []string{"decision", "slots"} {
					b.Run(name, func(b *testing.B) {
						b.ReportAllocs()
						for b.Loop() {
							var err error
							h.lock.RLock()
							if name == "decision" {
								err = h.covers(anchor, 1)
							} else {
								_, err = h.coveredSlots(anchor, 1)
							}
							h.lock.RUnlock()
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
