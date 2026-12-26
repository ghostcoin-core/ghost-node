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
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
)

// Use point reads for short runs where the iterator setup dominates.
const minLeafScan = 8

// readLeaves fetches a single page or part of it in position order. The
// caller holds the history lock and supplies one leaf slot per position,
// plus a matching entries slice for a full page response. Release before hashing
// or falling back to point reads, including on the first missing position.
func (h *History) readLeaves(kind Kind, index, first uint64, leaves []common.Hash, entries []PageEntry) error {
	var reader *rawdb.GhostTreeLeafRange
	if len(leaves) >= minLeafScan {
		var err error
		reader, err = rawdb.OpenGhostTreeLeafRange(h.db, uint8(kind), index, uint32(first))
		if err != nil {
			return err
		}
		if reader != nil {
			defer reader.Release()
		}
	}
	for i := range leaves {
		position := uint32(first + uint64(i))
		var rec stored
		var err error
		if reader != nil {
			var enc []byte
			enc, err = reader.Next(position)
			if err != nil {
				return err
			}
			if enc == nil {
				reader.Release()
				reader = nil
			} else {
				rec, err = storedValue(enc)
			}
		}
		if reader == nil {
			rec, err = h.mustRead(slot{kind, index, position})
		}
		if err != nil {
			return err
		}
		leaves[i] = rec.leaf
		if entries != nil {
			entries[i] = PageEntry{Leaf: rec.leaf, Note: rec.note, Salt: rec.salt}
		}
	}
	return nil
}
