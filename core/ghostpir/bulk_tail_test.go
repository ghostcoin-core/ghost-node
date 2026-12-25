package ghostpir

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
)

// The restore feed must be identical to the actual records on each branch,
// including when both branches have the same anchor and overlapping heights.
func TestRestoreUpdateFollowsCanonicalBlocks(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	h := ghosttree.NewHistory(db)
	s, err := NewBulkServer(db, h, DefaultBudget, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := branchSpecs(1, 23, 0)
	for _, fork := range []uint32{0, 1, 0} {
		c := replay(t, db, h, append(base, branchSpecs(23, 29, fork)...))
		c.sync()
		for _, head := range []uint64{28, 22, 26, 25, 28} {
			if err := s.Update(c.headers[head]); err != nil {
				t.Fatal(err)
			}
			got, err := s.Blocks("wallet", 0)
			if err != nil {
				t.Fatal(err)
			}
			checkBlocks(t, c, got, 21, head)
			for _, b := range got {
				want := wantBlock(c, b.Number)
				if !bytes.Equal(b.Encode(), want.Encode()) {
					t.Fatalf("block %d encoding differs", b.Number)
				}
			}
		}
	}
}

// Reopening older states is mandatory even when their lists were loaded
// earlier. A caller cannot change the published lists or a later update.
func TestRestoreUpdatePreservesLookupOwnershipAndStateWait(t *testing.T) {
	c := newStateChain(t, 25)
	n := &node{c: c, has: func(number uint64) bool { return true }}
	s, _ := newRestartServer(t, c, n)
	if err := s.Update(c.headers[22]); err != nil {
		t.Fatal(err)
	}
	got, err := s.Blocks("wallet", 20)
	if err != nil {
		t.Fatal(err)
	}
	want := got[0].Encode()
	got[0].Lookup.CoinTags[0][0] ^= 1
	got[0].Lookup.CoinMarkers[0][0] ^= 1
	got[0].Tags[0].Tag[0] ^= 1
	got[0].Markers[0].Marker[0] ^= 1
	for _, head := range []uint64{22, 23} {
		if head > 22 {
			if err := s.Update(c.headers[head]); err != nil {
				t.Fatal(err)
			}
		}
		got, err = s.Blocks("wallet", 20)
		if err != nil || len(got) == 0 || !bytes.Equal(got[0].Encode(), want) {
			t.Fatalf("head %d changed a published block: %v", head, err)
		}
	}
	n.has = func(number uint64) bool { return number != 21 }
	if err := s.Update(c.headers[24]); !errors.Is(err, ErrStateUnavailable) {
		t.Fatalf("update after state pruning: %v", err)
	}
	if _, err := s.Blocks("wallet", 20); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("served an incomplete update: %v", err)
	}
}

func TestRestoreUpdateNeedsAppliedPrefix(t *testing.T) {
	c, _ := bulkTestChain(t)
	s, _ := newTestBulkServer(t, c, DefaultBudget)
	if err := s.Update(c.headers[22]); err != nil {
		t.Fatal(err)
	}
	hash := c.headers[21].Hash()
	enc, err := rawdb.ReadGhostTreeBlock(c.db, hash)
	if err != nil {
		t.Fatal(err)
	}
	if err := rawdb.DeleteGhostTreeBlock(c.db, hash); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(c.headers[23]); !errors.Is(err, ghosttree.ErrHistoryNotReady) {
		t.Fatalf("update with unapplied prefix: %v", err)
	}
	if _, err := s.Blocks("wallet", 20); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("served unapplied prefix: %v", err)
	}
	if err := rawdb.WriteGhostTreeBlock(c.db, hash, enc); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(c.headers[23]); err != nil {
		t.Fatal(err)
	}
	blocks, err := s.Blocks("wallet", 20)
	if err != nil {
		t.Fatal(err)
	}
	checkBlocks(t, c, blocks, 21, 23)
}

func TestRestoreUpdateWaitClearsOnOtherErrors(t *testing.T) {
	c := newStateChain(t, 22)
	n := &node{c: c, has: func(uint64) bool { return false }}
	s, _ := newRestartServer(t, c, n)
	broken := *c.headers[22]
	broken.ParentHash = common.Hash{1}
	for _, bad := range []*types.Header{nil, {}, &broken} {
		if err := s.Update(c.headers[22]); !errors.Is(err, ErrStateUnavailable) || s.waiting != c.headers[20].Hash() {
			t.Fatalf("expected a pruned-state wait: %v", err)
		}
		if err := s.Update(bad); !errors.Is(err, ErrSnapshotChain) || s.waiting != (common.Hash{}) || s.Snapshot() != nil {
			t.Fatalf("invalid head retained a wait or a snapshot: %v", err)
		}
	}
}

// Published block slices are shared across updates, but each caller owns
// its response, including the nested lookup lists.
func TestRestoreUpdateConcurrentReaders(t *testing.T) {
	c := newStateChain(t, 29)
	n := &node{c: c, has: func(uint64) bool { return true }}
	s, _ := newRestartServer(t, c, n)
	if err := s.Update(c.headers[21]); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 40 {
				blocks, err := s.Blocks("reader", 20)
				if err != nil || len(blocks) < 1 || len(blocks) > 9 {
					t.Errorf("incomplete update: %d blocks (%v)", len(blocks), err)
					return
				}
				for i, b := range blocks {
					header := c.headers[21+i]
					if b.Hash != header.Hash() || b.Lookup == nil || b.Lookup.Digest() != *header.LookupDigest {
						t.Errorf("wrong lookup for block %d", 21+i)
						return
					}
					b.Lookup.CoinTags[0][0] ^= 1
					b.Lookup.CoinMarkers[0][0] ^= 1
				}
			}
		}()
	}
	for _, header := range c.headers[22:] {
		if err := s.Update(header); err != nil {
			t.Fatal(err)
		}
	}
}
