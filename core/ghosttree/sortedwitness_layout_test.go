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
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
)

// The count includes the sentinel. Finish each insertion group before
// measuring so the reader sees a populated, committed in-memory index.
func sortedFixture(t testing.TB, set IndexedSet, n int, stride uint64) (*state.StateDB, *iset) {
	t.Helper()
	db := rawdb.NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	st, err := state.New(types.EmptyRootHash, state.NewDatabase(db), nil)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := set.spec()
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < n; i++ {
		at := uint64(i) * stride
		var key common.Hash
		var extra uint64
		if sp.sequential {
			key = testLeaf(i)
			if sp.layout == layoutCoinMarker {
				extra = uint64(i)
			}
		} else {
			key = lookupKey(sortedTag(i%41), at-1)
		}
		s := newISet(sp, st)
		if err := s.plan(key, extra, at); err != nil {
			t.Fatal(err)
		}
		s.commit()
		if i%16 == 0 || i == n-1 {
			st.Finalise(true)
		}
	}
	return st, newISet(sp, st)
}

// Compare every byte with the point reader over independently stored
// paths. Exercise both sides of full pairs and sparse lookup positions.
func TestSortedWitnessLayout(t *testing.T) {
	for _, set := range IndexedSets {
		sp, err := set.spec()
		if err != nil {
			t.Fatal(err)
		}
		check := func(n int, stride uint64) {
			t.Helper()
			st, s := sortedFixture(t, set, n, stride)
			ws, keys, root, err := SortedWitnessesLimited(st, set, uint64(n))
			if err != nil || len(ws) != n || len(keys) != n || root != s.root() {
				t.Fatalf("%s size %d stride %d: count or root differs (%v)", set, n, stride, err)
			}
			positions := make([]uint64, n)
			expected := make(map[uint64]common.Hash, n)
			for i := range positions {
				positions[i] = uint64(i) * stride
				leaf, err := s.leaf(positions[i])
				if err != nil {
					t.Fatal(err)
				}
				expected[positions[i]] = leaf.key
			}
			slices.SortFunc(positions, func(i, j uint64) int { return expected[i].Cmp(expected[j]) })
			for rank, pos := range positions {
				want, err := s.witness(pos)
				if err != nil || keys[rank] != expected[pos] || !bytes.Equal(ws[rank], want) {
					t.Fatalf("%s size %d stride %d: rank %d pos %d differs (%v)", set, n, stride, rank, pos, err)
				}
				if key, ok := VerifySetWitness(set, root, ws[rank]); !ok || key != keys[rank] {
					t.Fatalf("%s rank %d failed verification", set, rank)
				}
			}
		}
		for _, n := range []int{1, 2, 3, 7, 8, 9, 64, 65, 127} {
			check(n, 1)
		}
		if !sp.sequential {
			check(65, 2)
			check(3, 1<<38)
		}
	}
}

// Root comparison must still precede publishing the first record.
func TestSortedWitnessLimitAndRoot(t *testing.T) {
	for _, set := range IndexedSets {
		st, s := sortedFixture(t, set, 17, 1)
		st.SetState(s.sp.account(), s.nodeKey(MarkerSetDepth, 0), testLeaf(99))
		for _, limit := range []uint64{0, 1, 16, 17} {
			ws, keys, root, err := SortedWitnessesLimited(st, set, limit)
			if ws != nil || keys != nil || root != (common.Hash{}) || err == nil {
				t.Fatalf("%s limit %d returned partial results", set, limit)
			}
			if limit < 17 {
				if want := fmt.Sprintf("restore index exceeds the limit of %d leaves", limit); err.Error() != want {
					t.Fatalf("%s got %v want %s", set, err, want)
				}
			} else if !errors.Is(err, ErrCorruptTreeState) {
				t.Fatalf("%s unexpected root error %v", set, err)
			}
		}
	}
}

func BenchmarkSortedWitnesses(b *testing.B) {
	for _, c := range []struct {
		name   string
		set    IndexedSet
		n      int
		stride uint64
	}{
		{"empty", CoinMarkerSet, 1, 1},
		{"small", CoinMarkerSet, 17, 1},
		{"dense", CoinMarkerSet, 4096, 1},
		{"ragged", DataMarkerSet, 4097, 1},
		{"lookup", CoinLookupSet, 4096, 1},
		{"sparse", CoinLookupSet, 4096, 2},
	} {
		b.Run(c.name, func(b *testing.B) {
			st, s := sortedFixture(b, c.set, c.n, c.stride)
			want := s.root()
			b.ReportAllocs()
			for b.Loop() {
				ws, keys, root, err := SortedWitnessesLimited(st, c.set, uint64(c.n))
				if err != nil || len(ws) != c.n || len(keys) != c.n || root != want {
					b.Fatalf("unexpected result %v", err)
				}
			}
		})
	}
}
