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

	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
)

// BenchmarkLookupInsert measures a complete tagged insertion in an
// existing index. Revert each trial so the position and starting state
// stay fixed. The measured work includes the journal and its rollback.
func BenchmarkLookupInsert(b *testing.B) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	st, err := state.New(types.EmptyRootHash, state.NewDatabase(db), nil)
	if err != nil {
		b.Fatal(err)
	}
	const count = 1024
	for i := 0; i < count; i++ {
		plan, err := planLookup(st, Coin, uint64(i), DeriveLookupTag(testLeaf(i), 0))
		if err != nil {
			b.Fatal(err)
		}
		plan.commit()
	}
	var tags [64]LookupTag
	for i := range tags {
		tags[i] = DeriveLookupTag(testLeaf(i+count), 0)
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		rev := st.Snapshot()
		plan, err := planLookup(st, Coin, count, tags[i%len(tags)])
		if err != nil {
			b.Fatal(err)
		}
		plan.commit()
		st.RevertToSnapshot(rev)
		i++
	}
}
