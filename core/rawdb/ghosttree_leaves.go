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

package rawdb

import (
	"bytes"
	"encoding/binary"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/ethdb/leveldb"
	"github.com/ethereum/go-ethereum/ethdb/pebble"
)

// GhostTreeLeafRange reads consecutive tree records. Release before
// starting any other database operation.
type GhostTreeLeafRange struct {
	it     ethdb.Iterator
	prefix []byte
}

// OpenGhostTreeLeafRange opens an ordered read on the chain's disk stores.
// Other stores use point reads. In particular, the in-memory iterator copies
// and sorts all matching keys and would make a page depend on tree size.
func OpenGhostTreeLeafRange(db ethdb.Database, kind uint8, treeIndex uint64, first uint32) (*GhostTreeLeafRange, error) {
	return openGhostTreeRange(db, ghostTreeLeafPrefix, kind, treeIndex, first)
}

// ReadGhostTreePageRootPrefix copies consecutive full page roots from
// page zero. Resume point reads at the first root not copied, including a
// missing or malformed value or an unsupported store. The caller keeps
// the history stable. No iterator survives a return or a batch boundary.
func ReadGhostTreePageRootPrefix(db ethdb.Database, kind uint8, treeIndex uint64, dst []common.Hash) (int, error) {
	if uint64(len(dst)) > 1<<32 {
		return 0, nil // Page numbers must fit the key suffix.
	}
	for first := 0; first < len(dst); {
		end := first + min(4096, len(dst)-first)
		reader, err := openGhostTreeRange(db, ghostTreePageRootPrefix, kind, treeIndex, uint32(first))
		if err != nil || reader == nil {
			return first, err
		}
		next, err := reader.copyPageRoots(dst, first, end)
		if err != nil || next != end {
			return next, err
		}
		first = end
	}
	return len(dst), nil
}

func (r *GhostTreeLeafRange) copyPageRoots(dst []common.Hash, first, end int) (int, error) {
	defer r.Release()
	for i := first; i < end; i++ {
		data, err := r.Next(uint32(i))
		if err != nil || len(data) != common.HashLength {
			return i, err
		}
		copy(dst[i][:], data)
	}
	return end, nil
}

func openGhostTreeRange(db ethdb.Database, family []byte, kind uint8, treeIndex uint64, first uint32) (*GhostTreeLeafRange, error) {
	var kv ethdb.KeyValueStore
	switch d := db.(type) {
	case *freezerdb:
		kv = d.KeyValueStore
	case *nofreezedb:
		kv = d.KeyValueStore
	default:
		return nil, nil
	}
	switch kv.(type) {
	case *pebble.Database, *leveldb.Database:
	default:
		return nil, nil
	}
	key := ghostTreeKey(family, kind, treeIndex, first)
	offset := len(key) - 4
	prefix, start := key[:offset:offset], key[offset:]
	var it ethdb.Iterator
	if d, ok := kv.(*pebble.Database); ok {
		var err error
		it, err = d.AcquireReadIterator(prefix, start)
		if err != nil {
			return nil, err
		}
	} else {
		it = kv.NewIterator(prefix, start)
	}
	return &GhostTreeLeafRange{it, prefix}, nil
}

// Next borrows a single value until the next call or Release. A nil value
// without an error requests point reads from the expected position onward.
func (r *GhostTreeLeafRange) Next(position uint32) ([]byte, error) {
	if !r.it.Next() {
		return nil, r.it.Error()
	}
	if err := r.it.Error(); err != nil {
		return nil, err
	}
	k := r.it.Key()
	n := len(r.prefix)
	if len(k) != n+4 || !bytes.Equal(k[:n], r.prefix) || binary.BigEndian.Uint32(k[n:]) != position {
		return nil, r.it.Error()
	}
	// Extracting a value can itself encounter an I/O error.
	value := r.it.Value()
	return value, r.it.Error()
}

// Release closes the iterator and permits the database to close.
func (r *GhostTreeLeafRange) Release() {
	if r.it != nil {
		r.it.Release()
		r.it = nil
	}
}
