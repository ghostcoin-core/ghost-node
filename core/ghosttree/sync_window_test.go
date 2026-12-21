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
	"math"
	"math/big"
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
)

// A Write is the only point where the next head and its rollback records
// can become visible together. Fail one such boundary without committing it.
type historySink struct {
	ethdb.Database
	attempts int
	failAt   int
	heads    []uint64
}

type historySinkBatch struct {
	ethdb.Batch
	store *historySink
}

var errStoppedWrite = errors.New("stopped history write")

func (d *historySink) NewBatch() ethdb.Batch {
	return &historySinkBatch{d.Database.NewBatch(), d}
}

func (b *historySinkBatch) Write() error {
	d := b.store
	d.attempts++
	if d.failAt == d.attempts {
		return errStoppedWrite
	}
	if err := b.Batch.Write(); err != nil {
		return err
	}
	number, _, ok, err := NewHistory(d).readHead()
	if err == nil && ok {
		d.heads = append(d.heads, number)
	}
	return err
}

func checkHistoryPrefix(t *testing.T, h *History, chain []*testBlock, length int) {
	t.Helper()
	n, hash, ok, err := h.readHead()
	if err != nil || !ok || n != uint64(length) || hash != chain[length-1].hash() {
		t.Fatalf("head %d %x, present %t, error %v, want block %d", n, hash, ok, err, length)
	}
	for i, b := range chain {
		data, err := rawdb.ReadGhostTreeBlock(h.db, b.hash())
		if err != nil {
			t.Fatal(err)
		}
		if i >= length {
			if data != nil {
				t.Fatalf("entry ahead of head at %d", i+1)
			}
			continue
		}
		n, slots, err := decodeBlock(data)
		if err != nil || n != uint64(i+1) || len(slots) != len(b.records) {
			t.Fatalf("entry %d has number %d, %d slots and error %v", i+1, n, len(slots), err)
		}
	}
}

func TestSyncEmptyRunRecovery(t *testing.T) {
	c := newSyncChain(t)
	c.setHead(c.genesis)
	chain := c.branch(c.genesis, 1, 531, 0, 0, 0, 0)
	tip := chain[len(chain)-1]
	c.setCanonical(tip)
	db := &historySink{Database: c.db, failAt: 2}
	h := NewHistory(db)
	next := uint64(1)
	visit := func(header *types.Header) ([]Record, error) {
		if next > uint64(len(chain)) || header.Number.Uint64() != next || chain[next-1].hash() != header.Hash() {
			t.Fatalf("wrong branch or order at %d", next)
		}
		next++
		return c.records(header)
	}
	if err := h.Sync(tip.header, visit); !errors.Is(err, errStoppedWrite) {
		t.Fatalf("second write: %v", err)
	}
	if db.attempts != 2 || !reflect.DeepEqual(db.heads, []uint64{256}) || next != 513 {
		t.Fatalf("writes %d, heads %v, next %d", db.attempts, db.heads, next)
	}
	checkHistoryPrefix(t, h, chain, 256)
	if err := h.covers(tip.hash(), 531); !errors.Is(err, ErrHistoryNotReady) {
		t.Fatalf("served beyond last successful batch: %v", err)
	}
	// The interrupted batch is read again on restart. The first one is not.
	next = 257
	h = NewHistory(db)
	if err := h.Sync(tip.header, visit); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(db.heads, []uint64{256, 512, 531}) || next != 532 {
		t.Fatalf("resumed heads %v, next %d", db.heads, next)
	}
	checkHistoryPrefix(t, h, chain, 531)
	if err := h.Sync(tip.header, visit); err != nil || db.attempts != 4 {
		t.Fatalf("unchanged tip wrote history: %v", err)
	}
	for i := len(chain) - 1; i >= 254; i-- {
		if err := h.Unwind(chain[i].hash()); err != nil {
			t.Fatal(err)
		}
	}
	checkHistoryPrefix(t, h, chain, 254)
}

func TestSyncEmptyRunRecordError(t *testing.T) {
	c := newSyncChain(t)
	c.setHead(c.genesis)
	chain := c.branch(c.genesis, 1, 269, 0, 0, 0, 0)
	tip := c.child(chain[268], 1, 2, 1, 1, 2)
	chain = append(chain, tip)
	c.setCanonical(tip)
	db := &historySink{Database: c.db}
	h := NewHistory(db)
	c.failing[chain[262].hash()] = true
	db.failAt = 2
	if err := h.Sync(tip.header, c.records); !errors.Is(err, errStoppedWrite) {
		t.Fatalf("expected the failed prefix write, got %v", err)
	}
	checkHistoryPrefix(t, h, chain, 256)
	if err := h.Sync(tip.header, c.records); err == nil {
		t.Fatal("missing records accepted")
	}
	checkHistoryPrefix(t, h, chain, 262)
	if !reflect.DeepEqual(db.heads, []uint64{256, 262}) {
		t.Fatalf("unexpected head count %d before record error", len(db.heads))
	}
	delete(c.failing, chain[262].hash())
	db.failAt = db.attempts + 2
	if err := h.Sync(tip.header, c.records); !errors.Is(err, errStoppedWrite) {
		t.Fatalf("populated write: %v", err)
	}
	checkHistoryPrefix(t, h, chain, 269)
	if err := h.Sync(tip.header, c.records); err != nil {
		t.Fatal(err)
	}
	checkHistoryPrefix(t, h, chain, 270)
	if !reflect.DeepEqual(db.heads, []uint64{256, 262, 269, 270}) {
		t.Fatalf("unexpected heads %v", db.heads)
	}
}

func TestSyncForkAcrossEmptyRuns(t *testing.T) {
	c := newSyncChain(t)
	base := c.child(c.genesis, 1, 2, 2, 1, 1)
	branch := func(tag byte, count int) *testBlock {
		first := c.branch(base, tag, count, 0, 0, 0, 0)
		mid := c.child(first[len(first)-1], tag, 1, 2, 3, 4)
		last := c.branch(mid, tag, 260, 0, 0, 0, 0)
		return last[len(last)-1]
	}
	old, other := branch(2, 257), branch(3, 272)
	c.setHead(old)
	saved := historyContents(t, c.db)
	c.setHead(other)
	// Independent reference advances one block at a time, without grouping.
	ref := newSyncChain(t)
	for _, b := range c.ancestry(other) {
		ref.add(b)
		if err := ref.h.Sync(b.header, ref.records); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(historyContents(t, c.db), historyContents(t, ref.db)) {
		t.Fatal("new branch differs from incremental history")
	}
	c.setHead(old)
	if !reflect.DeepEqual(historyContents(t, c.db), saved) {
		t.Fatal("original branch was not restored")
	}
}

func TestSyncMissingNewHeaderKeepsPriorHistory(t *testing.T) {
	c := newSyncChain(t)
	base := c.child(c.genesis, 1, 1, 2, 3, 4)
	c.setHead(base)
	saved := historyContents(t, c.db)
	chain := c.branch(base, 2, 290, 0, 0, 0, 0)
	tip := chain[len(chain)-1]
	c.setCanonical(tip)
	bad := chain[129]
	rawdb.DeleteHeader(c.db, bad.hash(), bad.header.Number.Uint64())
	if err := c.h.Sync(tip.header, c.records); err == nil {
		t.Fatal("missing header accepted")
	}
	if !reflect.DeepEqual(historyContents(t, c.db), saved) {
		t.Fatal("lost the preceding good prefix")
	}
	c.add(bad)
	c.setHead(tip)
	if err := c.h.covers(tip.hash(), tip.header.Number.Uint64()); err != nil {
		t.Fatal(err)
	}
}

// Start with a recorded parent near the height limit. A short first range,
// a full group and the final tail must visit the maximum exactly once.
func TestSyncLastHeight(t *testing.T) {
	const start uint64 = math.MaxUint64 - 517
	db := &historySink{Database: rawdb.NewMemoryDatabase()}
	h := NewHistory(db)
	header := &types.Header{Number: new(big.Int).SetUint64(start), Difficulty: big.NewInt(1), BaseFee: big.NewInt(1)}
	rawdb.WriteHeader(db, header)
	if err := rawdb.WriteGhostTreeBlock(db, header.Hash(), encodeBlock(start, nil)); err != nil {
		t.Fatal(err)
	}
	if err := writeHead(db, start, header.Hash()); err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i <= 517; i++ {
		header.ParentHash = header.Hash()
		header.Number.SetUint64(start + i)
		rawdb.WriteHeader(db, header)
	}
	var count uint64
	if err := h.Sync(header, func(b *types.Header) ([]Record, error) {
		count++
		if n := b.Number.Uint64(); count > 517 || n != start+count {
			t.Fatalf("height %d at step %d", n, count)
		}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if count != 517 || !reflect.DeepEqual(db.heads, []uint64{start + 256, start + 512, math.MaxUint64}) {
		t.Fatalf("count %d, heads %v", count, db.heads)
	}
}
