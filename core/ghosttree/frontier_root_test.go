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

import "testing"

// Compare the shared shortcut with a full fold, including inactive (stale)
// frontier words. Every possible initial run of empty levels is exercised
// without constructing billions of leaves for the deep cases.
func TestFrontierRootClearLevels(t *testing.T) {
	for _, k := range []Kind{Coin, Data} {
		for depth := 1; depth <= MaxDepth; depth++ {
			p := Params{Depth: depth}
			z := p.zeros(k)
			s := treeState{finalRoot: testLeaf(depth)}
			for l := range s.frontier {
				s.frontier[l] = testLeaf(l + MaxDepth)
			}
			check := func(n uint64) {
				t.Helper()
				s.count = n
				want := z[0]
				for l := 0; l < depth; l++ {
					if n>>l&1 != 0 {
						want = node(k, l, s.frontier[l], want)
					} else {
						want = node(k, l, want, z[l])
					}
				}
				if n == p.capacity() {
					want = s.finalRoot
				}
				before := s
				if got := s.frontierRoot(p, k); got != want || s != before {
					t.Fatalf("%v depth %d count %d: got %x want %x, mutated %v", k, depth, n, got, want, s != before)
				}
			}
			check(0)
			check(p.capacity())
			for l := 0; l < depth; l++ {
				check(1 << l)
				check(p.capacity() - (1 << l))
			}
		}
	}
}
