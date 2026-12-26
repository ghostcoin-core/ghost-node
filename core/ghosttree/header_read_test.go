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
	"errors"
	"math"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func TestAllRecordKeys(t *testing.T) {
	for _, list := range []byte{listCoinLeaves, listDataLeaves, listCoinMarkers, listDataMarkers} {
		for _, field := range []byte{recordHeight, recordStart} {
			want := K(TagBlockLookupSlot, []byte{list, field})
			if got := recordKey(list, field); got != want {
				t.Fatalf("list %d field %d: %x, want %x", list, field, got, want)
			}
		}
	}
}

// Reference reader uses each independent public operation in field order.
func separateHeaderReads(st StateDB, height uint64) (*HeaderFields, error) {
	var f HeaderFields
	var err error
	if f.CoinTreeRoot, err = Root(st, Coin); err != nil {
		return nil, err
	}
	if f.DataTreeRoot, err = Root(st, Data); err != nil {
		return nil, err
	}
	if f.DataMarkerRoot, err = DataMarkerRoot(st); err != nil {
		return nil, err
	}
	if f.CoinLookupRoot, err = LookupRoot(st, Coin); err != nil {
		return nil, err
	}
	if f.DataLookupRoot, err = LookupRoot(st, Data); err != nil {
		return nil, err
	}
	if f.CoinMarkerRoot, err = CoinMarkerRoot(st); err != nil {
		return nil, err
	}
	if f.LookupDigest, err = LookupDigest(st, height); err != nil {
		return nil, err
	}
	return &f, nil
}

func TestHeaderReadOnce(t *testing.T) {
	st := newState(t)
	check := func(height uint64) {
		t.Helper()
		a, b := &countingState{StateDB: st}, &countingState{StateDB: st}
		want, err := separateHeaderReads(a, height)
		if err != nil {
			t.Fatal(height, err)
		}
		got, err := ReadHeaderFields(b, height)
		if err != nil || got == nil || *got != *want {
			t.Fatalf("height %d: got %+v (%v), want %+v", height, got, err, want)
		}
		one := &countingState{StateDB: st}
		for _, k := range []Kind{Coin, Data} {
			if _, err := load(Release, one, k); err != nil {
				t.Fatal(err)
			}
		}
		if b.writes != 0 || a.reads-b.reads != one.reads {
			t.Fatalf("height %d: %d reads vs %d, want %d saved, %d writes", height, b.reads, a.reads, one.reads, b.writes)
		}
	}
	check(0)
	for h := uint64(1); h <= 15; h++ {
		snap := st.Snapshot()
		for _, k := range []Kind{Coin, Data} {
			for j := 0; j < int(h>>k)&3; j++ {
				n := int(h)*4 + j
				tag := LookupTag{byte(n)}
				if j == 1 {
					tag = LookupTag{}
				}
				if _, err := AppendTagged(st, k, h, testLeaf(n), tag); err != nil {
					t.Fatal(err)
				}
			}
			if h&(4<<k) != 0 {
				if err := MarkSpent(st, k, h, testLeaf(int(h)+256), NoGlobalPosition); err != nil {
					t.Fatal(err)
				}
			}
		}
		check(h)
		check(h + 1)
		if h%5 == 0 {
			st.RevertToSnapshot(snap)
			check(h)
		}
	}
	st = newState(t)
	for _, k := range []Kind{Coin, Data} {
		prefill(st, Release, k, 0, Release.capacity(), 20)
		check(20)
	}
}

func TestHeaderReadErrors(t *testing.T) {
	st := newState(t)
	check := func(want error) {
		t.Helper()
		got, err := ReadHeaderFields(st, 7)
		ref, expected := separateHeaderReads(st, 7)
		if got != nil || ref != nil || !errors.Is(err, want) || !errors.Is(expected, want) || err.Error() != expected.Error() {
			t.Fatalf("got %+v (%v), reference %+v (%v), want %v", got, err, ref, expected, want)
		}
	}
	for _, k := range []Kind{Coin, Data} {
		st = newState(t)
		prefill(st, Release, k, 0, Release.capacity()+1, 7)
		check(ErrCorruptTreeState)
		st = newState(t)
		prefill(st, Release, k, math.MaxUint64, Release.capacity(), 7)
		check(ErrGlobalPosition)
		for _, list := range []byte{leafList(k), markerList(k)} {
			for _, field := range []byte{recordHeight, recordStart} {
				st = newState(t)
				noteBlockStart(st, list, 7, 0)
				st.SetState(listAccount(list), recordKey(list, field), common.Hash{1})
				check(ErrCorruptTreeState)
			}
		}
	}
}
