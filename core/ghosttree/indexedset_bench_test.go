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

package ghosttree_test

import (
	"encoding/binary"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/holiman/uint256"
)

// BenchmarkIndexedOperation uses the actual transaction handlers for coin
// and data commits. The marker cases isolate the spent-set update of a
// reveal. Revert each trial to the same already populated in-memory state.
func BenchmarkIndexedOperation(b *testing.B) {
	const prior = 1024
	const variants = 64
	var (
		sender   = common.Address{0xd1}
		value    = ghostpriv.DataReserve.ToBig()
		markers  [prior + variants]common.Hash
		payloads [prior + variants][]byte
	)
	for i := range markers {
		var salt [ghostpriv.SaltSize]byte
		var note [ghostpriv.NoteSize]byte
		binary.BigEndian.PutUint64(salt[:], uint64(i+1))
		copy(note[:], salt[:])
		markers[i] = ghosttree.K("ghost/test-index-marker", salt[:])
		f := ghosttree.K("ghost/test-index-f", salt[:])
		var err error
		payloads[i], err = ghostpriv.SaltedCommitData(f, salt[:], note[:])
		if err != nil {
			b.Fatal(err)
		}
	}
	for _, set := range ghosttree.IndexedSets {
		b.Run(set.String(), func(b *testing.B) {
			db := rawdb.NewMemoryDatabase()
			defer db.Close()
			st, err := state.New(types.EmptyRootHash, state.NewDatabase(db), nil)
			if err != nil {
				b.Fatal(err)
			}
			st.SetBalance(sender, new(uint256.Int).Mul(ghostpriv.DataReserve, uint256.NewInt(prior+1)))
			apply := func(i int, height uint64) error {
				switch set {
				case ghosttree.CoinLookupSet:
					c, err := ghostpriv.ParseCommit(payloads[i], value)
					if err != nil {
						return err
					}
					return ghostpriv.ApplyCommit(st, height, sender, c)
				case ghosttree.DataLookupSet:
					c, err := ghostpriv.ParseDataCommit(payloads[i], value)
					if err != nil {
						return err
					}
					return ghostpriv.ApplyDataCommit(st, height, sender, c)
				case ghosttree.CoinMarkerSet:
					return ghosttree.MarkSpent(st, ghosttree.Coin, height, markers[i], ghosttree.NoGlobalPosition)
				case ghosttree.DataMarkerSet:
					return ghosttree.MarkSpent(st, ghosttree.Data, height, markers[i], ghosttree.NoGlobalPosition)
				default:
					return ghosttree.ErrUnknownSet
				}
			}
			// Start each group of 16 changes at a new block height.
			for i := 0; i < prior; i++ {
				if err := apply(i, uint64(i/16+1)); err != nil {
					b.Fatal(err)
				}
				st.Finalise(true)
			}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				rev := st.Snapshot()
				if err := apply(prior+i%variants, prior/16+1); err != nil {
					b.Fatal(err)
				}
				st.RevertToSnapshot(rev)
				i++
			}
		})
	}
}

// BenchmarkIndexRoots reads the same four root slots carried by the
// header. Warm the state with both lookup indices and both marker sets.
func BenchmarkIndexRoots(b *testing.B) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	st, err := state.New(types.EmptyRootHash, state.NewDatabase(db), nil)
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		for _, kind := range []ghosttree.Kind{ghosttree.Coin, ghosttree.Data} {
			leaf := common.Hash{byte(kind), byte(i + 1)}
			if _, err := ghosttree.AppendTagged(st, kind, 1, leaf, ghosttree.DeriveLookupTag(leaf, 0)); err != nil {
				b.Fatal(err)
			}
			if err := ghosttree.MarkSpent(st, kind, 2, leaf, ghosttree.NoGlobalPosition); err != nil {
				b.Fatal(err)
			}
		}
	}
	st.Finalise(true)
	b.ReportAllocs()
	for b.Loop() {
		for _, set := range ghosttree.IndexedSets {
			if root, err := set.SetRoot(st); err != nil || root == (common.Hash{}) {
				b.Fatalf("%s root %x: %v", set, root, err)
			}
		}
	}
}
