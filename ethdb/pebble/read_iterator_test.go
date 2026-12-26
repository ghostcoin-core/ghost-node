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
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/cockroachdb/pebble"
	"github.com/cockroachdb/pebble/vfs"
)

func TestAcquireReadIterator(t *testing.T) {
	newDatabase := func(t *testing.T) *Database {
		t.Helper()
		d, err := pebble.Open("", &pebble.Options{FS: vfs.NewMem()})
		if err != nil {
			t.Fatal(err)
		}
		return &Database{db: d}
	}
	t.Run("already closed", func(t *testing.T) {
		db := newDatabase(t)
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		if it, err := db.AcquireReadIterator(nil, nil); it != nil || !errors.Is(err, pebble.ErrClosed) {
			t.Fatalf("after close: %v, %v", it, err)
		}
		if !db.quitLock.TryLock() {
			t.Fatal("failed acquisition held the database lock")
		}
		db.quitLock.Unlock()
	})
	t.Run("close waits for release", func(t *testing.T) {
		db := newDatabase(t)
		if err := db.Put([]byte("a1"), []byte("one")); err != nil {
			t.Fatal(err)
		}
		it, err := db.AcquireReadIterator([]byte("a"), []byte("1"))
		if err != nil {
			t.Fatal(err)
		}
		defer it.Release()
		if db.quitLock.TryLock() {
			db.quitLock.Unlock()
			t.Fatal("iterator did not retain the read lock")
		}
		done := make(chan error, 1)
		go func() { done <- db.Close() }()
		// Wait for the writer to be queued. Subsequent attempts to acquire
		// a new read lock must then fail while this iterator stays usable.
		deadline := time.Now().Add(5 * time.Second)
		for db.quitLock.TryRLock() {
			db.quitLock.RUnlock()
			if time.Now().After(deadline) {
				t.Fatal("close did not start")
			}
			runtime.Gosched()
		}
		if !it.Next() || string(it.Key()) != "a1" || string(it.Value()) != "one" || it.Error() != nil {
			t.Fatal("iterator closed during read")
		}
		select {
		case err := <-done:
			t.Fatalf("early close: %v", err)
		default:
		}
		it.Release()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("close blocked after release")
		}
	})
}
