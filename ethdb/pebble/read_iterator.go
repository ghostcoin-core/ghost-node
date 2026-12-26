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

package pebble

import (
	"github.com/cockroachdb/pebble"
	"github.com/ethereum/go-ethereum/ethdb"
)

// AcquireReadIterator keeps the database open until Release. Use only for
// bounded scans. Release before calling back into the database so a pending
// Close cannot block a nested read.
func (d *Database) AcquireReadIterator(prefix, start []byte) (ethdb.Iterator, error) {
	d.quitLock.RLock()
	if d.closed {
		d.quitLock.RUnlock()
		return nil, pebble.ErrClosed
	}
	return &readIterator{d.NewIterator(prefix, start), d}, nil
}

type readIterator struct {
	ethdb.Iterator
	db *Database
}

func (it *readIterator) Release() {
	if it.db != nil {
		it.Iterator.Release()
		it.db.quitLock.RUnlock()
		it.db = nil
	}
}
