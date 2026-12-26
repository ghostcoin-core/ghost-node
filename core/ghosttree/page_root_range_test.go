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
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/ethdb"
)

type shortRootWriter struct{ ethdb.KeyValueWriter }

func (w shortRootWriter) Put(key, value []byte) error {
	return w.KeyValueWriter.Put(key, value[:common.HashLength-1])
}

func TestHistoryPageRootPrefix(t *testing.T) {
	const gap = 4096
	const tree = math.MaxUint64
	const k = uint8(Data)
	for _, engine := range []string{"Pebble", "LevelDB"} {
		t.Run(engine, func(t *testing.T) {
			dir := t.TempDir()
			db := openLeafStore(t, engine, dir, false)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			want := make([]common.Hash, gap+2)
			b := db.NewBatch()
			for i := range want {
				want[i] = testLeaf(i)
				must(rawdb.WriteGhostTreePageRoot(b, k, tree, uint32(i), want[i]))
			}
			must(b.Write())
			must(db.Close())
			db = openLeafStore(t, engine, dir, false)
			h, point := NewHistory(db), NewHistory(pointLeaves{db})
			compare := func(n uint64, expected []common.Hash, failure string) {
				t.Helper()
				got, err := h.pageRoots(Data, tree, n)
				ref, old := point.pageRoots(Data, tree, n)
				if failure != "" {
					if got != nil || ref != nil || err == nil || old == nil || err.Error() != old.Error() || !strings.Contains(err.Error(), failure) {
						t.Fatalf("got %v, point read %v, expected %q", err, old, failure)
					}
				} else if err != nil || old != nil || !slices.Equal(got, ref) || !slices.Equal(got, expected) {
					t.Fatalf("count %d, got %d roots, errors %v / %v", n, len(got), err, old)
				}
			}
			prefix := func(db ethdb.Database, size int) {
				t.Helper()
				dst := make([]common.Hash, len(want))
				got, err := rawdb.ReadGhostTreePageRootPrefix(db, k, tree, dst)
				if err != nil || got != size || !slices.Equal(dst[:got], want[:size]) || !slices.Equal(dst[got:], make([]common.Hash, len(dst)-size)) {
					t.Fatalf("copied %d of %d, expected %d: %v", got, len(dst), size, err)
				}
			}
			prefix(pointLeaves{db}, 0)
			prefix(db, len(want))
			for _, n := range []int{0, 1, minLeafScan - 1, minLeafScan, len(want)} {
				compare(uint64(n)*PageLeaves, want[:n], "")
			}

			// The first gap starts a new iterator batch. Rebuild it before
			// consulting a malformed root beyond it.
			must(rawdb.DeleteGhostTreePageRoot(db, k, tree, gap))
			must(rawdb.WriteGhostTreePageRoot(shortRootWriter{db}, k, tree, gap+1, want[gap+1]))
			prefix(db, gap)
			compare((gap+2)*PageLeaves, nil, ErrCorruptHistory.Error())
			b = db.NewBatch()
			leaves := make([]common.Hash, PageLeaves+17)
			for i := range leaves {
				leaves[i] = testLeaf(i + 1)
				s := stored{number: 1, leaf: leaves[i]}
				must(rawdb.WriteGhostTreeLeaf(b, k, tree, uint32(gap*PageLeaves+i), s.encode()))
			}
			must(b.Write())
			want[gap] = PageRoot(Data, leaves[:PageLeaves])
			want[gap+1] = PageRoot(Data, leaves[PageLeaves:])
			compare((gap+2)*PageLeaves, nil, "page root of 31 bytes")
			// A partial final page never consults its stored full root.
			compare((gap+1)*PageLeaves+17, want, "")
			must(rawdb.WriteGhostTreePageRoot(db, k, tree, gap, want[gap]))
			prefix(db, gap+1)
			compare((gap+1)*PageLeaves+17, want, "")
			compare((gap+2)*PageLeaves, nil, "page root of 31 bytes")

			must(db.Close())
			if got, err := h.pageRoots(Data, tree, minLeafScan*PageLeaves); got != nil || err == nil {
				t.Fatal("closed store returned roots")
			}
		})
	}
}
