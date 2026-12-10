package ghostpir

import (
	"errors"
	"fmt"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
)

// stateChain is a chain whose headers carry all seven Ghost fields, read
// from real tree state after each block, and which keeps that state per
// block, so a restore server can be given exactly the states a node has.
// Every block appends two tagged coin leaves and spends a coin marker
// naming the first, so each block after an anchor has lookup lists.
type stateChain struct {
	t       *testing.T
	db      ethdb.Database
	h       *ghosttree.History
	st      *state.StateDB
	headers []*types.Header
	records map[common.Hash][]ghosttree.Record
	states  map[common.Hash]*state.StateDB
}

func newStateChain(t *testing.T, head int) *stateChain {
	t.Helper()
	st, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()), nil)
	if err != nil {
		t.Fatal(err)
	}
	db := rawdb.NewMemoryDatabase()
	c := &stateChain{t: t, db: db, h: ghosttree.NewHistory(db), st: st,
		records: map[common.Hash][]ghosttree.Record{}, states: map[common.Hash]*state.StateDB{}}
	c.extend(head)
	return c
}

// extend adds blocks up to head and brings the history to it.
func (c *stateChain) extend(head int) {
	c.t.Helper()
	for number := uint64(len(c.headers)); number <= uint64(head); number++ {
		var recs []ghosttree.Record
		fields := ghosttree.GenesisHeaderFields()
		if number > 0 {
			for k := uint64(0); k < 2; k++ {
				seq := number*2 + k
				leaf := ghosttree.K("ghost/pir-restart-leaf", seqBytes(seq))
				tag := ghosttree.DeriveLookupTag(ghosttree.K("ghost/pir-restart-key", seqBytes(seq)), 0)
				res, err := ghosttree.AppendTagged(c.st, ghosttree.Coin, number, leaf, tag)
				if err != nil {
					c.t.Fatal(err)
				}
				rec := ghosttree.Record{Kind: res.Kind, TreeIndex: res.TreeIndex, Position: res.Position, Leaf: leaf}
				copy(rec.Note[:], leaf[:])
				recs = append(recs, rec)
				if k == 0 {
					g, err := ghosttree.GlobalPositionOf(res)
					if err != nil {
						c.t.Fatal(err)
					}
					marker := ghosttree.K("ghost/pir-restart-marker", seqBytes(seq))
					if err := ghosttree.MarkSpent(c.st, ghosttree.Coin, number, marker, g); err != nil {
						c.t.Fatal(err)
					}
					recs = append(recs, ghosttree.Record{Kind: ghosttree.CoinMarkers, Leaf: marker})
				}
			}
			var err error
			if fields, err = ghosttree.ReadHeaderFields(c.st, number); err != nil {
				c.t.Fatal(err)
			}
		}
		header := &types.Header{Number: new(big.Int).SetUint64(number), Difficulty: big.NewInt(1), BaseFee: big.NewInt(1)}
		if number > 0 {
			header.ParentHash = c.headers[number-1].Hash()
		}
		fields.SetOn(header)
		rawdb.WriteHeader(c.db, header)
		rawdb.WriteCanonicalHash(c.db, header.Hash(), number)
		c.records[header.Hash()] = recs
		c.states[header.Hash()] = c.st.Copy()
		c.headers = append(c.headers, header)
	}
	if err := c.h.Sync(c.headers[head], func(h *types.Header) ([]ghosttree.Record, error) {
		return c.records[h.Hash()], nil
	}); err != nil {
		c.t.Fatal(err)
	}
}

// node is the state a node holds: the state after every block for which
// has reports true, and a count of the states asked for.
type node struct {
	c     *stateChain
	has   func(number uint64) bool
	reads int
}

func (n *node) stateAt(h *types.Header) (ghosttree.StateDB, error) {
	n.reads++
	if st, ok := n.c.states[h.Hash()]; ok && n.has(h.Number.Uint64()) {
		return st.Copy(), nil
	}
	return nil, fmt.Errorf("missing trie node %x (path ): not found", h.Root)
}

func newRestartServer(t *testing.T, c *stateChain, n *node) (*BulkServer, *recordingHandler) {
	t.Helper()
	srv, h := newTestBulkServer(t, &restoreChain{db: c.db, h: c.h}, Budget{Window: time.Minute, PerClient: 1000, Total: 1000})
	srv.SetState(n.stateAt)
	return srv, h
}

// checkServing checks that the server serves the snapshot anchored at block
// anchor with the indexed trees, the blocks after it up to head with their
// lookup lists, and a coin witness that, read through PIR, verifies against
// the anchor header.
func checkServing(t *testing.T, c *stateChain, srv *BulkServer, anchor, head uint64) {
	t.Helper()
	hd, err := srv.Header("wallet")
	if err != nil {
		t.Fatalf("head %d: no snapshot served: %v", head, err)
	}
	if hd.Number != anchor || hd.Anchor != c.headers[anchor].Hash() {
		t.Fatalf("head %d: snapshot at block %d, want %d", head, hd.Number, anchor)
	}
	headerEntry(t, hd, IndexTable, ghosttree.Coin)
	blocks, err := srv.Blocks("wallet", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != int(head-anchor) {
		t.Fatalf("head %d: %d blocks after the anchor, want %d", head, len(blocks), head-anchor)
	}
	for i, b := range blocks {
		if b.Number != anchor+uint64(i)+1 || b.Lookup == nil || b.Lookup.Digest() != *c.headers[b.Number].LookupDigest {
			t.Fatalf("head %d: block %d served without its lookup lists", head, b.Number)
		}
	}
	snap := srv.Snapshot()
	ni, wi := headerEntry(t, hd, NoteTable, ghosttree.Coin), headerEntry(t, hd, WitnessTable, ghosttree.Coin)
	last := hd.Entries[wi].Records - 1
	got, err := pirRead(t, srv, "wallet", hd, wi, last)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, snap.Records(wi)[last]) {
		t.Fatal("coin witness read through PIR differs from the snapshot's record")
	}
	sib, err := DecodeWitnessRecord(got)
	if err != nil {
		t.Fatal(err)
	}
	note, err := DecodeNoteRecord(snap.Records(ni)[last])
	if err != nil {
		t.Fatal(err)
	}
	if !ghosttree.VerifyMembership(c.headers[anchor], ghosttree.Coin, uint32(last), note.Leaf, siblingArray(t, sib)) {
		t.Fatalf("coin witness %d does not verify against block %d", last, anchor)
	}
}

// TestRestoreServerAfterRestart covers a node that restarts with some of
// the states of the head's snapshot interval pruned.
func TestRestoreServerAfterRestart(t *testing.T) {
	t.Run("interval states kept", testRestartIntervalKept)
	t.Run("anchor state pruned", func(t *testing.T) {
		// After a crash only the head and its parent are left.
		testRestartWaitsForNextAnchor(t, func(n uint64) bool { return n >= 46 })
	})
	t.Run("state after the anchor pruned", func(t *testing.T) {
		// The anchor's state is there, a later block's is not.
		testRestartWaitsForNextAnchor(t, func(n uint64) bool { return n == 40 || n >= 46 })
	})
}

// testRestartIntervalKept: a node that kept the state of every block from
// the anchor to the head serves at once.
func testRestartIntervalKept(t *testing.T) {
	c := newStateChain(t, 47)
	n := &node{c: c, has: func(number uint64) bool { return number >= 40 }}
	srv, _ := newRestartServer(t, c, n)
	if err := srv.Update(c.headers[47]); err != nil {
		t.Fatalf("head 47 with the states of blocks 40 to 47: %v", err)
	}
	checkServing(t, c, srv, 40, 47)
}

// testRestartWaitsForNextAnchor: a node restarted at head 47 that lacks a
// state of the interval anchored at block 40 fails once, does not retry on
// the later heads of the interval, and serves the snapshot at block 60 as
// soon as the head reaches it, with only the states it made since.
func testRestartWaitsForNextAnchor(t *testing.T, kept func(uint64) bool) {
	c := newStateChain(t, 47)
	n := &node{c: c, has: kept}
	srv, logs := newRestartServer(t, c, n)

	err := srv.Update(c.headers[47])
	if !errors.Is(err, ErrStateUnavailable) {
		t.Fatalf("head 47 without its interval's states: %v, want %v", err, ErrStateUnavailable)
	}
	if _, err := srv.Header("wallet"); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("a snapshot served without its states: %v", err)
	}

	// The node imports blocks 48 to 61, so it holds their states.
	c.extend(61)
	n.has = func(number uint64) bool { return kept(number) || number >= 48 }
	reads := n.reads
	for head := 48; head < 60; head++ {
		if err := srv.Update(c.headers[head]); !errors.Is(err, ErrStateUnavailable) {
			t.Fatalf("head %d in the pruned interval: %v, want %v", head, err, ErrStateUnavailable)
		}
	}
	if n.reads != reads {
		t.Fatalf("%d state reads retrying the pruned interval, want none", n.reads-reads)
	}
	records := logs.take()
	if w := countMessages(records, `WARN "PIR restore server waits for the next snapshot anchor"`); w != 1 {
		t.Fatalf("%d warnings over the pruned interval, want 1:\n%v", w, records)
	}
	if f := countMessages(records, "Failed to update PIR restore server"); f != 0 {
		t.Fatalf("%d update failures logged over the pruned interval, want 0", f)
	}

	// Within one interval: the head reaches block 60 and the snapshot there
	// is built and served, then kept at head 61.
	if err := srv.Update(c.headers[60]); err != nil {
		t.Fatalf("head 60: %v", err)
	}
	checkServing(t, c, srv, 60, 60)
	if err := srv.Update(c.headers[61]); err != nil {
		t.Fatalf("head 61: %v", err)
	}
	checkServing(t, c, srv, 60, 61)

	// A head whose anchor is another block is tried again at once: a
	// reorganisation that replaces block 60 is not held back by the wait.
	if err := srv.Update(c.headers[47]); !errors.Is(err, ErrStateUnavailable) {
		t.Fatalf("head 47 again: %v", err)
	}
	if err := srv.Update(c.headers[61]); err != nil {
		t.Fatalf("head 61 after a wait at block 40: %v", err)
	}
}
