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
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
)

// countedRoots counts calls across both interfaces used by EligibleRoot.
type countedRoots struct {
	*stubChain
	headers, hashes, heads, heights int
	onLookup                        func()
}

func (c *countedRoots) GetHeader(hash common.Hash, n uint64) *types.Header {
	c.headers++
	return c.stubChain.GetHeader(hash, n)
}

func (c *countedRoots) GetCanonicalHash(n uint64) common.Hash {
	c.hashes++
	return c.stubChain.GetCanonicalHash(n)
}

func (c *countedRoots) RootIndexHead() (uint64, common.Hash, error) {
	c.heads++
	return c.stubChain.RootIndexHead()
}

func (c *countedRoots) RootFirstHeight(kind Kind, root common.Hash) (uint64, bool, error) {
	c.heights++
	n, ok, err := c.stubChain.RootFirstHeight(kind, root)
	if c.onLookup != nil {
		c.onLookup()
	}
	return n, ok, err
}

// TestRootLookupReadBounds checks the lookup on an already indexed chain.
// Store only the referenced headers at large synthetic heights. Looking up
// intermediate canonical ancestors would fail as well as exceeding the bound.
func TestRootLookupReadBounds(t *testing.T) {
	for _, height := range []uint64{2, 1_000, 20_000_000, 2_000_000_000} {
		c := newStubChain()
		early := c.add(nil, testRoot(Coin, 0), testRoot(Data, 0))
		head := c.add(early, testRoot(Coin, 1), testRoot(Data, 1))
		delete(c.headers, head.Hash())
		head.Number.SetUint64(height)
		c.headers[head.Hash()] = head
		c.canon[0], c.canon[height] = early.Hash(), head.Hash()
		if err := rawdb.WriteGhostRootIndexHead(c.db, height, head.Hash()); err != nil {
			t.Fatal(err)
		}
		side := c.extend(head, 2, 4)
		for _, kind := range []Kind{Coin, Data} {
			for _, h := range []*types.Header{early, head} {
				if err := rawdb.WriteGhostRootHeight(c.db, uint8(kind), *HeaderRoot(h, kind), h.Number.Uint64()); err != nil {
					t.Fatal(err)
				}
			}
			for _, depth := range []int{0, 1, 4} {
				parent := head
				if depth > 0 {
					parent = side[depth-1]
				}
				for _, root := range []int{0, 1, 2, 5, 9} {
					want := root <= depth+1
					index := &countedRoots{stubChain: c}
					got, err := EligibleRoot(index, parent, kind, testRoot(kind, root))
					if err != nil || got != want {
						t.Fatalf("height %d side %d kind %v root %d got %v (%v), want %v", height, depth, kind, root, got, err, want)
					}
					if index.headers > depth+1 || index.hashes > depth+5 || index.heads > 2 || index.heights > 1 {
						t.Fatalf("height %d side %d exceeded bound with %d header, %d canonical hash, %d index head, %d first height reads", height, depth, index.headers, index.hashes, index.heads, index.heights)
					}
					if root == 0 && kind == Coin {
						t.Logf("earliest root at synthetic tip %d, side depth %d, reads %d header, %d canonical hash, %d index head, %d first height", height, depth, index.headers, index.hashes, index.heads, index.heights)
					}
				}
			}
		}
		c.db.Close()
	}
}

// TestRootIndexMoves checks every pair of heads on a small fork tree.
// Use repeated roots, including the same bytes in the coin and data trees.
// The reference follows parents directly. It does not use the index or
// either of its production move or rebuild routines.
func TestRootIndexMoves(t *testing.T) {
	c := newStubChain()
	defer c.db.Close()
	value := func(i int) common.Hash { return common.Hash{0x41, byte(i)} }
	blocks := []*types.Header{c.add(nil, value(0), value(1))}
	for i := 1; i < 15; i++ {
		blocks = append(blocks, c.add(blocks[(i-1)/2], value(i%5), value((i+1)%5)))
	}
	first := func(head *types.Header, kind Kind, root common.Hash) (uint64, bool) {
		var first uint64
		var seen bool
		for h := head; h != nil; h = c.headers[h.ParentHash] {
			r := h.CoinTreeRoot
			if kind == Data {
				r = h.DataTreeRoot
			}
			if r != nil && *r == root {
				first, seen = h.Number.Uint64(), true
			}
		}
		return first, seen
	}
	for from, source := range blocks {
		for to, target := range blocks {
			c.setHead(t, source)
			c.setHead(t, target)
			height, hash, err := c.RootIndexHead()
			if err != nil || height != target.Number.Uint64() || hash != target.Hash() {
				t.Fatalf("move %d to %d has the wrong index head (%v)", from, to, err)
			}
			for _, kind := range []Kind{Coin, Data} {
				for i := 0; i <= 5; i++ {
					root := value(i)
					want, found := first(target, kind, root)
					got, exists, err := c.RootFirstHeight(kind, root)
					if err != nil || exists != found || (found && got != want) {
						t.Fatalf("move %d to %d kind %v root %d got (%d,%t,%v), want (%d,%t)", from, to, kind, i, got, exists, err, want, found)
					}
					for j, parent := range blocks {
						_, allowed := first(parent, kind, root)
						ok, err := EligibleRoot(c, parent, kind, root)
						if err != nil || ok != allowed {
							t.Fatalf("move %d to %d, parent %d, kind %v root %d got %t (%v), want %t", from, to, j, kind, i, ok, err, allowed)
						}
					}
				}
			}
		}
	}
}

// A previously eligible answer must not survive an observed change
// of index head, canonical index pointer or fork pointer during a read.
func TestRootLookupMovingView(t *testing.T) {
	for _, change := range []string{"index", "head", "fork"} {
		t.Run(change, func(t *testing.T) {
			c := newStubChain()
			defer c.db.Close()
			base := c.add(nil, EmptyRoot(Coin), EmptyRoot(Data))
			branch := c.extend(base, 1, 5)
			head, fork := branch[4], branch[1]
			c.setHead(t, head)
			side := c.extend(fork, 32, 1)[0]
			index := &countedRoots{stubChain: c, onLookup: func() {
				switch change {
				case "index":
					if err := rawdb.WriteGhostRootIndexHead(c.db, fork.Number.Uint64(), fork.Hash()); err != nil {
						t.Fatal(err)
					}
				case "head":
					c.canon[head.Number.Uint64()] = common.Hash{}
				case "fork":
					c.canon[fork.Number.Uint64()] = common.Hash{}
				}
			}}
			root := testRoot(Coin, 32)
			wantEligible(t, c, side, Coin, root, true, "before change")
			wantNotReady(t, index, side, Coin, root, ErrIndexNotReady, "changed view")
		})
	}
}
