package ghostpir

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"sync"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghosttree"
)

type restoreCounts map[ghosttree.Kind]uint64

func (c restoreCounts) RestoreCount(k ghosttree.Kind, _ common.Hash) (uint64, error) {
	return c[k], nil
}

func restoreFixtureCounts(years float64) restoreCounts {
	c := countsAt(years)
	return restoreCounts{
		ghosttree.Coin: c.coinLeaves, ghosttree.Data: c.dataLeaves,
		ghosttree.CoinMarkers: c.coinMarkers, ghosttree.DataMarkers: c.dataMarkers,
	}
}

func TestRestoreAdmissionBounds(t *testing.T) {
	for _, mib := range []uint64{0, fixedMiB, maxMiB + 1, math.MaxUint64} {
		if _, err := NewBoundedBulkServer(nil, nil, DefaultBudget, mib, nil); err == nil {
			t.Fatalf("accepted invalid budget %d", mib)
		}
	}
	maxRecords, err := recordBudget(maxMiB)
	if err != nil || maxRecords >= uint64(1)<<ghosttree.Release.Depth {
		t.Fatalf("a full tree could escape the first-tree check: %d, %v", maxRecords, err)
	}
	const mib = 65
	n, _ := recordBudget(mib)
	c := restoreCounts{ghosttree.Coin: n - 3, ghosttree.Data: 1, ghosttree.CoinMarkers: 1, ghosttree.DataMarkers: 1}
	if _, err := admitSnapshot(c, common.Hash{}, mib); err != nil {
		t.Fatalf("refused exact budget: %v", err)
	}
	for kind := range c {
		for _, value := range []uint64{c[kind] + 1, 1 << ghosttree.Release.Depth, math.MaxUint64} {
			save := c[kind]
			c[kind] = value
			if _, err := admitSnapshot(c, common.Hash{}, mib); !errors.Is(err, ErrRestoreCapacity) {
				t.Fatalf("accepted %v count %d: %v", kind, value, err)
			}
			c[kind] = save
		}
	}
}

func TestRestoreRefusesBeforeStateOrBuild(t *testing.T) {
	c := newStateChain(t, 20)
	s, err := NewBoundedBulkServer(c.db, c.h, DefaultBudget, 65, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := &node{c: c, has: func(uint64) bool { return true }}
	s.SetState(n.stateAt)
	if err := s.Update(c.headers[0]); err != nil || s.Snapshot() == nil {
		t.Fatalf("empty anchor: %v", err)
	}
	reads := n.reads
	if err := s.Update(c.headers[20]); !errors.Is(err, ErrRestoreCapacity) {
		t.Fatalf("oversized anchor: %v", err)
	}
	if n.reads != reads || s.snaps.Rebuilds() != 1 || s.Snapshot() != nil || s.snaps.Current() != nil {
		t.Fatal("read state, built a database or retained a previous snapshot after refusal")
	}
	if _, err := s.Header("reader"); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("stale snapshot offered: %v", err)
	}
	if _, _, _, err := ghosttree.SortedWitnessesLimited(c.st, ghosttree.CoinLookupSet, 2); err == nil {
		t.Fatal("indexed state exceeded the admitted count")
	}
}

func TestRestoreCountsMatchHistory(t *testing.T) {
	c, _ := bulkTestChain(t)
	for _, height := range []uint64{0, 1, 19, 20, 23} {
		got, err := admitSnapshot(c.h, c.headers[height].Hash(), 1024)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 4 {
			t.Fatal("missing history")
		}
		for k, n := range got {
			want := countLeaves(c, k, height)
			if n != uint64(want) {
				t.Errorf("height %d, %v: %d, want %d", height, k, n, want)
			}
		}
	}
	if _, err := admitSnapshot(c.h, common.Hash{}, 1024); err == nil {
		t.Fatal("unknown anchor accepted")
	}
}

func TestRestoreSharedComputeBudget(t *testing.T) {
	before := runtime.GOMAXPROCS(0)
	defer runtime.GOMAXPROCS(before)
	for _, n := range []int{1, 2, 3, 4, 8, 19, 32} {
		runtime.GOMAXPROCS(n)
		if got := restoreWorkers(); got != min(8, max(1, n/2)) {
			t.Fatalf("%d CPUs got %d workers", n, got)
		}
	}
	runtime.GOMAXPROCS(before)
	c, _ := bulkTestChain(t)
	s, err := NewBulkServer(c.db, c.h, DefaultBudget, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(c.headers[20]); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	// Hold the same work slot as a build or another query.
	s.mu.Lock()
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.QueryContext(context.Background(), fmt.Sprint(i), 0, nil); !errors.Is(err, ErrRestoreBusy) {
				t.Errorf("parallel request got %v", err)
			}
		}()
	}
	wg.Wait()
	s.mu.Unlock()
	if _, err := pirRead(t, s, "next", &s.Snapshot().Header, 0, 0); err != nil {
		t.Fatal(err)
	}
}

// Measure the refusal itself at the fixture sizes, without allocating a
// multi-year snapshot or extrapolating measurements of a small database.
func BenchmarkRestoreAdmission(b *testing.B) {
	for _, size := range restoreSizes {
		b.Run(size.name, func(b *testing.B) {
			c := restoreFixtureCounts(size.years)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := admitSnapshot(c, common.Hash{}, 1024); !errors.Is(err, ErrRestoreCapacity) {
					b.Fatalf("oversize snapshot was not refused: %v", err)
				}
			}
		})
	}
}
