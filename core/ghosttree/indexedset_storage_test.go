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
	"encoding/binary"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// Reconstruct the storage layout independently from its byte fields.
// Exercise all fixed addresses, transitions to computed addresses and
// both ends of the 40-bit position space.
func TestIndexedSlotBytes(t *testing.T) {
	indices := []uint64{0xff, 0x100, 0x123456789a, 1 << 32, markerSetCapacity - 1}
	for i := uint64(0); i <= 17; i++ {
		indices = append(indices, i)
	}
	for _, set := range IndexedSets {
		sp, err := set.spec()
		if err != nil {
			t.Fatal(err)
		}
		s := newISet(sp, nil)
		check := func(got common.Hash, parts ...byte) {
			t.Helper()
			if want := K(sp.slotTag, parts); got != want {
				t.Fatalf("%s slot %x: got %x, want %x", set, parts, got, want)
			}
		}
		check(s.countKey(), 0)
		check(s.indexRootKey(), 3)
		for _, i := range indices {
			var k [8]byte
			binary.BigEndian.PutUint64(k[:], i)
			for level := 0; level <= MarkerSetDepth; level++ {
				check(s.nodeKey(level, i), append([]byte{2, byte(level)}, k[3:]...)...)
			}
			for field := byte(0); field <= 3; field++ {
				check(s.leafKey(i, field), append(append([]byte{1}, k[3:]...), field)...)
			}
			for field := byte(0); field < 3; field++ {
				check(s.indexNodeKey(i, field), append(append([]byte{4}, k[3:]...), field)...)
			}
		}
	}
}

func TestIndexedSlotValuesFollowState(t *testing.T) {
	for _, set := range IndexedSets {
		sp, err := set.spec()
		if err != nil {
			t.Fatal(err)
		}
		st := newState(t)
		s := newISet(sp, st)
		key := s.nodeKey(MarkerSetDepth, 0)
		next := s.nodeKey(0, 2)
		before := s.root()
		edit := newISet(sp, st)
		snap := st.Snapshot()
		edit.set(key, testLeaf(1))
		edit.set(next, testLeaf(2))
		edit.set(key, testLeaf(3))
		if !slices.Equal(edit.order, []common.Hash{key, next}) || edit.root() != testLeaf(3) || s.root() != before {
			t.Fatalf("%s order or uncommitted state", set)
		}
		edit.commit()
		if s.root() != testLeaf(3) || s.node(0, 2) != testLeaf(2) {
			t.Fatalf("%s old slot value after write", set)
		}
		st.RevertToSnapshot(snap)
		if s.root() != before || s.node(0, 2) != sp.defaultNode(0, 2) {
			t.Fatalf("%s old slot value after rollback", set)
		}
	}
}

// Build a search path longer than the local buffer for insertion and
// for the second walk used to find the predecessor of an existing key.
func TestIndexedLongLookupPath(t *testing.T) {
	for _, kind := range []Kind{Coin, Data} {
		st := newState(t)
		first := LookupTag{6: 0x80}
		if _, err := AppendTagged(st, kind, 1, testLeaf(0), first); err != nil {
			t.Fatal(err)
		}
		for bit := 0; bit < 48; bit++ {
			var tag LookupTag
			tag[bit/8] = 0x80 >> (bit % 8)
			if _, err := AppendTagged(st, kind, 1, testLeaf(bit+1), tag); err != nil {
				t.Fatal(err)
			}
		}
		root, err := LookupRoot(st, kind)
		if err != nil {
			t.Fatal(err)
		}
		w, err := LookupLowWitness(st, kind, first)
		if err != nil || !VerifyLookupFirst(kind, root, first, 0, w) {
			t.Fatalf("%v first entry after a long search: %v", kind, err)
		}
	}
}
