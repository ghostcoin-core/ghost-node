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

package randomx

import (
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

// Keep scheduling checks deterministic. Use a controllable stand-in for the
// expensive allocation only. No hash, network or block production is needed.
func TestRecentCapacityAndProgress(t *testing.T) {
	set := newCacheSet(3, 0)
	hot, older := common.Hash{0xa1}, common.Hash{0xa0}
	set.protect(recentKeys{count: 2, keys: [2]common.Hash{hot, older}})
	entered, proceed := make(chan struct{}), make(chan struct{})
	var inFlight, peak atomic.Int32
	set.build = func(_ rxFlags, key []byte) (*rxCache, error) {
		if key[0] != hot[0] && key[0] != older[0] {
			now := inFlight.Add(1)
			defer inFlight.Add(-1)
			for old := peak.Load(); now > old && !peak.CompareAndSwap(old, now); old = peak.Load() {
			}
			if key[0] == 1 {
				close(entered)
				<-proceed
			}
		}
		return nil, nil
	}
	acquire := func(key common.Hash, done chan<- *cacheEntry) {
		e, err := set.acquire(key)
		if err != nil {
			t.Error(err)
		}
		done <- e
	}
	history := make(chan *cacheEntry, 12)
	go acquire(common.Hash{1}, history)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("did not start historical build")
	}
	for i := 2; i <= 12; i++ {
		go acquire(common.Hash{byte(i)}, history)
	}
	active := make(chan *cacheEntry, 2)
	go acquire(hot, active)
	go acquire(older, active)
	hits := make(map[common.Hash]*cacheEntry)
	for range 2 {
		select {
		case e := <-active:
			hits[e.key] = e
			set.release(e)
		case <-time.After(5 * time.Second):
			close(proceed)
			t.Fatal("historical work blocked a reserved slot")
		}
	}
	close(proceed)
	for range 12 {
		select {
		case e := <-history:
			set.release(e)
		case <-time.After(5 * time.Second):
			t.Fatal("historical request could not finish")
		}
	}
	if peak.Load() != 1 || len(set.resident()) != 3 || set.builds != 14 {
		t.Fatalf("unexpected scheduling: peak %d, builds %d", peak.Load(), set.builds)
	}
	for key, expected := range hits {
		e, err := set.acquire(key)
		if err != nil || e != expected {
			t.Fatal("recent cache was rebuilt")
		}
		set.release(e)
	}
}

type canonicalHintReader struct {
	*testReader
	tip       *types.Header
	canonical map[uint64]*types.Header
	reads     []uint64
}

func (r *canonicalHintReader) CurrentHeader() *types.Header { return r.tip }
func (r *canonicalHintReader) GetHeaderByNumber(number uint64) *types.Header {
	r.reads = append(r.reads, number)
	return r.canonical[number]
}

func TestRecentHintsFollowTipWithoutChoosingBranch(t *testing.T) {
	genesis := &types.Header{Number: big.NewInt(0), Time: testGenesisAt, Difficulty: big.NewInt(16)}
	main, other := branch(genesis, 23, "main"), branch(genesis, 23, "side")
	reader := &canonicalHintReader{testReader: newTestReader(testConfig(), genesis, main...), tip: main[19], canonical: map[uint64]*types.Header{0: genesis, 8: main[7], 16: main[15]}}
	reader.add(other...)
	engine := newTestEngine(t, testParams())
	defer engine.Close()
	engine.caches = newCacheSet(3, 0)
	engine.protectRecent(reader)
	wanted := recentKeys{count: 2, keys: [2]common.Hash{main[15].Hash(), main[7].Hash()}}
	if engine.caches.recent != wanted || len(reader.reads) != 2 {
		t.Fatal("did not select the next and preceding canonical epochs at switchover")
	}
	side, err := engine.keyOf(chainLookup(reader), other[20])
	if err != nil || side != other[15].Hash() || side == wanted.keys[0] {
		t.Fatalf("key %x, error %v", side, err)
	}
	reader.canonical[8] = other[7]
	reader.tip, reader.canonical[16] = other[20], other[15]
	engine.protectRecent(reader)
	if !engine.caches.recent.contains(side) || engine.caches.recent.contains(wanted.keys[0]) {
		t.Fatal("stale preference after branch change")
	}
}

func TestTentativeKeysAreNeverPublished(t *testing.T) {
	genesis := &types.Header{Number: big.NewInt(0), Time: testGenesisAt, Difficulty: big.NewInt(16)}
	parents := branch(genesis, 21, "parent")
	reader := newTestReader(testConfig(), genesis, parents...)
	engine := newTestEngine(t, testParams())
	defer engine.Close()
	engine.caches = newCacheSet(3, 0)
	batch := branch(parents[20], 15, "candidate")
	// The first cheap header rule fails before any seal is calculated.
	for _, h := range batch {
		h.Extra = make([]byte, 128)
	}
	for i := 1; i < len(batch); i++ {
		batch[i].ParentHash = batch[i-1].Hash()
	}
	if err := engine.VerifyHeader(reader, batch[0], true); err == nil {
		t.Fatal("invalid header accepted")
	}
	checks := make([]bool, len(batch))
	for i := range checks {
		checks[i] = true
	}
	_, results := engine.VerifyHeaders(reader, batch, checks)
	for range batch {
		if err := <-results; err == nil {
			t.Fatal("invalid batch header accepted")
		}
	}
	if engine.keys.Len() != 0 || engine.caches.builds != 0 {
		t.Fatal("failed checks polluted shared state")
	}

	ok := parents[20]
	engine.keys.Add(ok.Hash(), parents[15].Hash())
	// Verified parent can be reused with no history read.
	child := branch(ok, 1, "checked")[0]
	unexpected := func(common.Hash, uint64) *types.Header { t.Fatal("walked behind checked parent"); return nil }
	key, err := engine.keyOf(unexpected, child)
	if err != nil || key != parents[15].Hash() || engine.keys.Len() != 1 {
		t.Fatalf("key: %x, err: %v", key, err)
	}
}

// This test uses sparse readers at two distant heights. A preference is
// advisory, so it only needs indexed access to the two relevant headers.
func TestRecentLookupBoundIndependentOfHeight(t *testing.T) {
	engine := newTestEngine(t, testParams())
	defer engine.Close()
	engine.caches = newCacheSet(3, 0)
	header := func(n uint64) *types.Header { return &types.Header{Number: new(big.Int).SetUint64(n)} }
	for _, height := range []uint64{200, 1_000_000_000, 1 << 60} {
		seed := engine.seedHeight(height + 1)
		prev := seed - engine.epochLength
		reader := &canonicalHintReader{tip: header(height), canonical: map[uint64]*types.Header{seed: header(seed), prev: header(prev)}}
		engine.protectRecent(reader)
		if len(reader.reads) != 2 || reader.reads[0] != seed || reader.reads[1] != prev {
			t.Fatalf("head %d, reads %v", height, reader.reads)
		}
	}
}

// The active chain can change while a long-lived user is still working
// against a previous tip. Simulate the hold without starting any sealer.
func TestRecentLeaseCannotStrandOtherBranches(t *testing.T) {
	for _, spare := range []bool{false, true} {
		set := newCacheSet(3, 0)
		set.build = func(rxFlags, []byte) (*rxCache, error) { return nil, nil }
		hot, older, held := common.Hash{1}, common.Hash{2}, common.Hash{3}
		lease, err := set.acquireLease(held)
		if err != nil {
			t.Fatal(err)
		}
		set.protect(recentKeys{count: 2, keys: [2]common.Hash{hot, older}})
		for _, key := range []common.Hash{hot, older} {
			if key == older && spare {
				continue
			}
			e, err := set.acquire(key)
			if err != nil {
				t.Fatal(err)
			}
			set.release(e)
		}
		result := make(chan *cacheEntry, 1)
		go func() {
			e, err := set.acquire(common.Hash{4})
			if err != nil {
				t.Error(err)
			}
			result <- e
		}()
		select {
		case e := <-result:
			if e == nil || e == lease {
				t.Fatal("borrowed an in-use cache")
			}
			set.release(e)
		case <-time.After(5 * time.Second):
			set.releaseLease(lease)
			t.Fatal("verification waited on a long lease")
		}
		before := set.resident()
		if len(before) != 3 || !before[hot] || !before[held] || before[older] {
			t.Fatal("incorrect choice of cache to lend")
		}
		set.releaseLease(lease)
		if lease.leases != 0 || lease.refs != 0 {
			t.Fatal("leaked reference")
		}
	}
}
