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
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/big"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
)

// An ordinary point reader over a synthetic marker list. Keep the exact
// probe trace so tests can check which reads are reused across a write.
type markerProbes struct {
	ethdb.Database
	exists func(uint32) bool
	value  []byte
	probes []uint32
	fail   func(uint32) error
}

func (p *markerProbes) Has(key []byte) (bool, error) {
	i := binary.BigEndian.Uint32(key[len(key)-4:])
	p.probes = append(p.probes, i)
	if p.fail != nil {
		if err := p.fail(i); err != nil {
			return false, err
		}
	}
	return p.exists(i), nil
}
func (p *markerProbes) Get(key []byte) ([]byte, error) { return p.value, nil }

func checkMarkerSearch(t *testing.T, depth int, occupied func(uint32) bool, maxAdded uint64) {
	t.Helper()
	const index = math.MaxUint64 - 1
	db := &markerProbes{exists: occupied, value: (&stored{number: math.MaxUint64}).encode()}
	h := &History{db: db, p: Params{Depth: depth}}
	first, err := h.countAt(CoinMarkers, index, math.MaxUint64)
	if err != nil {
		t.Fatal(err)
	}
	seen := slices.Clone(db.probes)
	for end := first + 1; end <= min(first+maxAdded, h.p.capacity()); end++ {
		if occupied(uint32(end - 1)) {
			break
		}
		written := func(i uint32) bool { return first <= uint64(i) && uint64(i) < end }
		db.exists = func(i uint32) bool { return occupied(i) || written(i) }
		db.probes = nil
		want, err := h.countAt(CoinMarkers, index, math.MaxUint64)
		if err != nil {
			t.Fatal(err)
		}
		var fresh []uint32
		for _, pos := range db.probes {
			if !slices.Contains(seen, pos) && !written(pos) {
				fresh = append(fresh, pos)
			}
		}
		db.probes = nil
		got, err := h.markerCount(CoinMarkers, index, markerHint{index, first, end})
		if err != nil || got != want || !slices.Equal(db.probes, fresh) {
			t.Fatalf("depth %d [%d,%d): got %d via %v, want %d via %v: %v", depth, first, end, got, db.probes, want, fresh, err)
		}
	}
}

func TestMarkerCountMatchesPointSearch(t *testing.T) {
	// Every shape of an eight-slot list, including holes, with each
	// possible nonempty contiguous append at the search result.
	for mask := 0; mask < 256; mask++ {
		checkMarkerSearch(t, 3, func(i uint32) bool { return mask&(1<<i) != 0 }, 8)
	}
	for _, depth := range []int{PageLevels, 14, 32} {
		cap := uint64(1) << depth
		for _, count := range []uint64{0, 1, 7, 256, cap / 2, cap - 16, cap - 1} {
			checkMarkerSearch(t, depth, func(i uint32) bool { return uint64(i) < count }, 16)
		}
	}
}

func TestMarkerCountLastIndex(t *testing.T) {
	db := &markerProbes{exists: func(i uint32) bool { return i == 0 || i >= 4 }, value: (&stored{number: 9}).encode()}
	h := &History{db: db, p: Params{Depth: 3}}
	const index = math.MaxUint64
	want, err := h.countAt(CoinMarkers, index, math.MaxUint64)
	if err != nil {
		t.Fatal(err)
	}
	path := slices.Clone(db.probes)
	db.probes = nil
	got, err := h.markerCount(CoinMarkers, index, markerHint{index, 7, 1})
	if err != nil || got != want || !slices.Equal(db.probes, path) {
		t.Fatalf("last index got %d via %v, want %d via %v: %v", got, db.probes, want, path, err)
	}
}

func TestMarkerSearchNewProbeError(t *testing.T) {
	db := &markerProbes{exists: func(i uint32) bool { return i < 3 }, value: (&stored{number: 3}).encode()}
	h := NewHistory(db)
	hint := markerHint{first: 0, end: 3}
	// The path to zero never observed position 3. Both searches must
	// propagate an error there, including malformed record lengths.
	stopped := errors.New("point lookup failed")
	db.fail = func(i uint32) error {
		if i == 3 {
			return stopped
		}
		return nil
	}
	if _, err := h.markerCount(CoinMarkers, 0, hint); !errors.Is(err, stopped) || !slices.Equal(db.probes, []uint32{3}) {
		t.Fatalf("got %v at %v", err, db.probes)
	}
	db.fail = nil
	db.exists = func(i uint32) bool { return i <= 3 }
	db.value = []byte{1, 2, 3}
	db.probes = nil
	if _, err := h.markerCount(CoinMarkers, 0, hint); !errors.Is(err, ErrCorruptHistory) || !slices.Equal(db.probes, []uint32{3}) {
		t.Fatalf("decode: %v via %v", err, db.probes)
	}
	// Changing the index discards a previous search.
	db.probes = nil
	if _, err := h.markerCount(CoinMarkers, 1, hint); !errors.Is(err, ErrCorruptHistory) || len(db.probes) < 2 {
		t.Fatalf("wrong-index hint reused: %v via %v", err, db.probes)
	}
}

func markerSnapshot(t *testing.T, db ethdb.Database) map[string]string {
	t.Helper()
	out := make(map[string]string)
	it := db.NewIterator([]byte("ghost-tree-"), nil)
	defer it.Release()
	for it.Next() {
		out[string(it.Key())] = string(it.Value())
	}
	if err := it.Error(); err != nil {
		t.Fatal(err)
	}
	return out
}

// Compare every stored history key and value with separate ApplyBlock calls,
// each of which starts with a fresh search and its own committed prefix.
func compareMarkerReplay(t *testing.T, c *syncChain, tip *testBlock) {
	t.Helper()
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	h := NewHistory(db)
	h.p = c.h.p
	for _, b := range c.ancestry(tip) {
		n := b.header.Number.Uint64()
		if err := h.ApplyBlock(b.hash(), n, b.records); err != nil {
			t.Fatal(err)
		}
		if err := writeHead(db, n, b.hash()); err != nil {
			t.Fatal(err)
		}
	}
	if !maps.Equal(markerSnapshot(t, db), markerSnapshot(t, c.db)) {
		t.Fatalf("history differs from a fresh replay at height %d", tip.header.Number.Uint64())
	}
}

func TestSyncMarkerCommitRetryAndReorg(t *testing.T) {
	c := newSyncChain(t)
	defer c.db.Close()
	c.h.p = Params{Depth: PageLevels}
	c.setHead(c.genesis)
	a := c.child(c.genesis, 1, 1, 0, PageLeaves-1, 3)
	b := c.child(a, 1, 0, 0, 0, 0)
	d := c.child(b, 1, 1, 0, 3, 5)
	e := c.child(d, 1, 0, 1, 4, 0)
	f := c.child(e, 1, 0, 1, 1, 8)
	c.setCanonical(f)
	sink := &historySink{Database: c.db, failAt: 3}
	h := NewHistory(sink)
	h.p = c.h.p
	if err := h.Sync(f.header, c.records); !errors.Is(err, errStoppedWrite) {
		t.Fatal(err)
	}
	compareMarkerReplay(t, c, b)
	c.failing[e.hash()] = true
	if err := h.Sync(f.header, c.records); err == nil {
		t.Fatal("missing record error")
	}
	compareMarkerReplay(t, c, d)
	delete(c.failing, e.hash())
	if err := h.Sync(f.header, c.records); err != nil {
		t.Fatal(err)
	}
	compareMarkerReplay(t, c, f)
	replacement := c.branch(a, 2, 6, 1, 1, 2, 1)
	last := replacement[len(replacement)-1]
	c.setHead(last)
	compareMarkerReplay(t, c, last)
}

type markerReadStop struct {
	ethdb.Database
	failures int
}

func (d *markerReadStop) Has(key []byte) (bool, error) {
	if d.failures > 0 && bytes.HasPrefix(key, []byte("ghost-tree-leaf-")) && key[len(key)-13] == byte(CoinMarkers) && binary.BigEndian.Uint32(key[len(key)-4:]) == 3 {
		d.failures--
		return false, errMarkerProbe
	}
	return d.Database.Has(key)
}

var errMarkerProbe = errors.New("interrupted marker probe")

func TestSyncMarkerReadRetry(t *testing.T) {
	c := newSyncChain(t)
	defer c.db.Close()
	c.setHead(c.genesis)
	a := c.child(c.genesis, 1, 1, 0, 3, 0)
	b := c.child(a, 1, 0, 1, 1, 0)
	c.setCanonical(b)
	// The same new probe fails on both the original attempt and rebuild.
	d := &markerReadStop{Database: c.db, failures: 2}
	h := NewHistory(d)
	if err := h.Sync(b.header, c.records); !errors.Is(err, errMarkerProbe) || d.failures != 0 {
		t.Fatalf("wrong stop: %v, failures left %d", err, d.failures)
	}
	compareMarkerReplay(t, c, a)
	if err := h.Sync(b.header, c.records); err != nil {
		t.Fatal(err)
	}
	compareMarkerReplay(t, c, b)
}

func BenchmarkSyncMarkerCatchUp(b *testing.B) {
	for _, n := range []int{1, 32, 256, 1024} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			db := rawdb.NewMemoryDatabase()
			defer db.Close()
			var hash common.Hash
			var genesis, tip *types.Header
			entries := make([][]Record, n+1)
			for i := 0; i <= n; i++ {
				tip = &types.Header{Number: big.NewInt(int64(i)), ParentHash: hash, Difficulty: big.NewInt(1), BaseFee: big.NewInt(1)}
				hash = tip.Hash()
				rawdb.WriteHeader(db, tip)
				if i == 0 {
					genesis = tip
				} else {
					entries[i] = []Record{{Kind: CoinMarkers, Leaf: testLeaf(i)}, {Kind: DataMarkers, Leaf: testLeaf(-i)}}
				}
			}
			f := func(header *types.Header) ([]Record, error) { return entries[header.Number.Uint64()], nil }
			h := NewHistory(db)
			b.ReportAllocs()
			for b.Loop() {
				b.StopTimer()
				if err := h.reset(); err != nil {
					b.Fatal(err)
				}
				if err := h.Sync(genesis, f); err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
				if err := h.Sync(tip, f); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
