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
	"testing"
)

// Block records reserve zero for absence and store height+1 otherwise.
// Even direct helper calls must never publish unreportable changes.
func TestLookupHeightLimit(t *testing.T) {
	for _, kind := range []Kind{Coin, Data} {
		for _, tag := range []LookupTag{{}, {1}} {
			st := newState(t)
			if _, err := AppendTagged(st, kind, math.MaxUint64, testLeaf(0), tag); err != ErrBlockHeight {
				t.Errorf("%v tag %x: append at maximum height: %v", kind, tag, err)
			}
			if st.Exist(TreeAccount(kind)) {
				t.Errorf("%v tag %x: published leaf", kind, tag)
			}
		}
		st := newState(t)
		marker := testLeaf(5)
		if err := MarkSpent(st, kind, math.MaxUint64, marker, NoGlobalPosition); err != ErrBlockHeight {
			t.Errorf("%v: marker at maximum height: %v", kind, err)
		}
		if st.Exist(MarkerAccount(kind)) || IsSpent(st, kind, marker) {
			t.Errorf("%v: published marker", kind)
		}
	}
}

func TestLookupHeightRoundTrip(t *testing.T) {
	st := newState(t)
	for i, h := range []uint64{0, 1, 1<<63 - 1, math.MaxUint64 - 1} {
		tag := LookupTag{byte(i + 1)}
		marker := testLeaf(2*i + 1)
		for _, kind := range []Kind{Coin, Data} {
			if _, err := AppendTagged(st, kind, h, testLeaf(2*i), tag); err != nil {
				t.Fatal(h, kind, err)
			}
			if err := MarkSpent(st, kind, h, marker, NoGlobalPosition); err != nil {
				t.Fatal(h, kind, err)
			}
		}
		b, err := ReadBlockLookup(st, h)
		if err != nil {
			t.Fatal(h, err)
		}
		if b.CoinStart != uint64(i) || b.DataStart != uint64(i) ||
			len(b.CoinTags) != 1 || b.CoinTags[0] != tag || len(b.DataTags) != 1 || b.DataTags[0] != tag ||
			len(b.CoinMarkers) != 1 || b.CoinMarkers[0] != marker || len(b.DataMarkers) != 1 || b.DataMarkers[0] != marker {
			t.Fatalf("height %d: got %+v", h, b)
		}
	}
}
