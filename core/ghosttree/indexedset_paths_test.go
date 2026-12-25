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
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// sequentialPath is the original one-leaf reference. It plans every
// ancestor, even the ones overwritten by the second update.
func (s *iset) sequentialPath(pos uint64, l setLeaf) {
	cur := s.sp.hashLeaf(l)
	s.set(s.nodeKey(0, pos), cur)
	for level := 0; level < MarkerSetDepth; level++ {
		sib := s.node(level, pos^1)
		if pos&1 == 1 {
			cur = s.sp.hashNode(level, sib, cur)
		} else {
			cur = s.sp.hashNode(level, cur, sib)
		}
		pos >>= 1
		s.set(s.nodeKey(level+1, pos), cur)
	}
}

// pathState supplies both occupied and default sibling slots. Count only
// reads that reach the state, after consulting the planned writes.
type pathState struct {
	StateDB
	reads int
}

func (s *pathState) GetState(_ common.Address, key common.Hash) common.Hash {
	s.reads++
	if key[0]&1 != 0 {
		return key
	}
	return common.Hash{}
}

func TestIndexedPathOrder(t *testing.T) {
	for _, set := range IndexedSets {
		sp, err := set.spec()
		if err != nil {
			t.Fatal(err)
		}
		// Every possible fork, either direction, and the coincident case.
		for join := 0; join <= MarkerSetDepth; join++ {
			mask := (uint64(1) << join) - 1
			for _, pos := range []uint64{0, markerSetCapacity - 1, 0x123456789a, 0xfedcba9876} {
				at := pos ^ mask
				low := setLeaf{key: testLeaf(10), nextKey: testLeaf(11), nextIndex: at, extra: 15}
				added := setLeaf{key: low.nextKey, nextKey: testLeaf(12), nextIndex: 17, extra: 16}
				before, after := new(pathState), new(pathState)
				want, got := newISet(sp, before), newISet(sp, after)
				for _, s := range []*iset{want, got} {
					s.setLeaf(at, added)
					s.set(s.leafKey(pos, leafNextValue), low.nextKey)
				}
				want.sequentialPath(pos, low)
				want.sequentialPath(at, added)
				got.updatePaths(pos, low, at, added)
				if !slices.Equal(got.order, want.order) || !maps.Equal(got.writes, want.writes) {
					t.Fatalf("%s join %d, positions %x/%x: planned slots, values or order differ", set, join, pos, at)
				}
				// Except at the fork, every path sibling must be read once.
				reads := MarkerSetDepth
				if join > 0 {
					reads += join - 2 // one shared planned sibling, one unused old sibling
				}
				if after.reads != reads {
					t.Fatalf("%s join %d: %d state reads", set, join, after.reads)
				}
			}
		}
	}
}

func TestIndexedPathPositionBound(t *testing.T) {
	s := newISet(coinLookupSpec, newState(t))
	if err := s.plan(testLeaf(4), 0, markerSetCapacity); !errors.Is(err, ErrCorruptTreeState) || len(s.order) != 0 {
		t.Fatalf("outside the tree: err %v, writes %d", err, len(s.order))
	}
}

func BenchmarkIndexedPaths(b *testing.B) {
	for _, join := range []int{1, 16, MarkerSetDepth} {
		for _, paired := range []bool{false, true} {
			name := "sequential"
			if paired {
				name = "paired"
			}
			b.Run(fmt.Sprintf("join-%d/%s", join, name), func(b *testing.B) {
				st := new(pathState)
				pos, at := uint64(0), (uint64(1)<<join)-1
				low := setLeaf{key: testLeaf(10), nextKey: testLeaf(11), nextIndex: at}
				added := setLeaf{key: low.nextKey}
				b.ReportAllocs()
				for b.Loop() {
					s := newISet(coinLookupSpec, st)
					if paired {
						s.updatePaths(pos, low, at, added)
					} else {
						s.sequentialPath(pos, low)
						s.sequentialPath(at, added)
					}
				}
				b.ReportMetric(float64(st.reads)/float64(b.N), "reads/op")
			})
		}
	}
}
