package ghostpir

import (
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
)

// restoreBenchChain builds an indexed chain through height head. The trie
// and history share an in-memory database, as in the restore server tests.
func restoreBenchChain(b testing.TB, head uint64) (ethdb.Database, state.Database, *ghosttree.History, []*types.Header) {
	b.Helper()
	db := rawdb.NewMemoryDatabase()
	b.Cleanup(func() { db.Close() })
	trie := state.NewDatabase(db)
	h := ghosttree.NewHistory(db)
	var (
		parent  common.Hash
		headers []*types.Header
		records [][]ghosttree.Record
		root    = types.EmptyRootHash
	)
	for n := uint64(0); n <= head; n++ {
		st, err := state.New(root, trie, nil)
		if err != nil {
			b.Fatal(err)
		}
		var recs []ghosttree.Record
		if n > 0 {
			for i, kind := range []ghosttree.Kind{ghosttree.Coin, ghosttree.Coin, ghosttree.Data} {
				leaf := ghosttree.K("ghost/restore-update-leaf", seqBytes(n*3+uint64(i)))
				res, err := ghosttree.AppendTagged(st, kind, n, leaf, ghosttree.DeriveLookupTag(leaf, 0))
				if err != nil {
					b.Fatal(err)
				}
				r := ghosttree.Record{Kind: kind, TreeIndex: res.TreeIndex, Position: res.Position, Leaf: leaf}
				copy(r.Note[:], leaf[:])
				recs = append(recs, r)
				if i == 0 || (kind == ghosttree.Data && n%2 == 0) {
					m := ghosttree.K("ghost/restore-update-marker", leaf[:])
					if err := ghosttree.MarkSpent(st, kind, n, m, ghosttree.NoGlobalPosition); err != nil {
						b.Fatal(err)
					}
					mk := ghosttree.CoinMarkers
					if kind == ghosttree.Data {
						mk = ghosttree.DataMarkers
					}
					recs = append(recs, ghosttree.Record{Kind: mk, Leaf: m})
				}
			}
		}
		fields, err := ghosttree.ReadHeaderFields(st, n)
		if err != nil {
			b.Fatal(err)
		}
		root, err = st.Commit(n, true)
		if err != nil {
			b.Fatal(err)
		}
		hdr := &types.Header{Number: new(big.Int).SetUint64(n), Difficulty: big.NewInt(1), BaseFee: big.NewInt(1), ParentHash: parent, Root: root}
		fields.SetOn(hdr)
		parent = hdr.Hash()
		rawdb.WriteHeader(db, hdr)
		rawdb.WriteCanonicalHash(db, parent, n)
		headers = append(headers, hdr)
		records = append(records, recs)
	}
	if err := h.Sync(headers[len(headers)-1], func(header *types.Header) ([]ghosttree.Record, error) {
		return records[header.Number.Uint64()], nil
	}); err != nil {
		b.Fatal(err)
	}
	return db, trie, h, headers
}

// BenchmarkRestoreUpdate measures BulkServer.Update between snapshot builds.
// The same per-block load as BenchmarkRestoreSizes fills a partial page in
// each history. Include reopening the trie and checking lookup digests.
// Snapshot construction, chain generation and networking are outside timing.
func BenchmarkRestoreUpdate(b *testing.B) {
	const anchor = 1500
	db, trie, h, headers := restoreBenchChain(b, anchor+SnapshotInterval-1)
	srv, err := NewBulkServer(db, h, DefaultBudget, nil)
	if err != nil {
		b.Fatal(err)
	}
	srv.SetState(func(header *types.Header) (ghosttree.StateDB, error) {
		return state.New(header.Root, trie, nil)
	})
	if err := srv.Update(headers[anchor]); err != nil {
		b.Fatal(err)
	}
	for _, n := range []int{1, SnapshotInterval / 2, SnapshotInterval - 1} {
		b.Run(fmt.Sprintf("blocks=%d", n), func(b *testing.B) {
			if err := srv.Update(headers[anchor+n-1]); err != nil {
				b.Fatal(err)
			}
			// Each trial starts with the preceding head already served.
			before := srv.cur.Load()
			b.ReportAllocs()
			for b.Loop() {
				srv.cur.Store(before)
				if err := srv.Update(headers[anchor+n]); err != nil {
					b.Fatal(err)
				}
			}
			if got := len(srv.cur.Load().blocks); got != n {
				b.Fatalf("served %d blocks, want %d", got, n)
			}
		})
	}
	b.Run("advance-through-interval", func(b *testing.B) {
		if err := srv.Update(headers[anchor]); err != nil {
			b.Fatal(err)
		}
		before := srv.cur.Load()
		b.ReportAllocs()
		for b.Loop() {
			srv.cur.Store(before)
			for n := 1; n < SnapshotInterval; n++ {
				if err := srv.Update(headers[anchor+n]); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
}

// BenchmarkRestoreBuild includes a fresh view cache, all history and state
// reads, admission, indexes, database preprocessing and bulk publication.
// At this height the coin history has just crossed the first page boundary.
func BenchmarkRestoreBuild(b *testing.B) {
	const anchor = 2060
	db, trie, _, headers := restoreBenchChain(b, anchor)
	reader := &historyReader{Database: db}
	b.ReportAllocs()
	for b.Loop() {
		srv, err := NewBulkServer(db, ghosttree.NewHistory(reader), DefaultBudget, nil)
		if err != nil {
			b.Fatal(err)
		}
		srv.SetState(func(header *types.Header) (ghosttree.StateDB, error) {
			return state.New(header.Root, trie, nil)
		})
		if err := srv.Update(headers[anchor]); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(reader.gets)/float64(b.N), "history-gets/op")
}

// BenchmarkRestoreHistory builds a snapshot without the optional indexes.
// With 32,800 coin notes and 16,400 data notes, both end in partial pages
// and the coin tree exceeds a page set. Generation is outside timing.
func BenchmarkRestoreHistory(b *testing.B) {
	if uint64(1)<<ghosttree.Release.Depth < 32800 {
		b.Skip("requires a tree larger than one page set")
	}
	c := newRestoreChain(b)
	defer c.db.Close()
	tags := bulkTestTags(1640)
	for i := 0; i < SnapshotInterval; i++ {
		c.block(tags, tags[:820], 820, 410)
		c.st.Finalise(true)
	}
	c.sync()
	anchor := c.headers[SnapshotInterval]
	b.Run("records", func(b *testing.B) {
		reader := &historyReader{Database: c.db}
		b.ReportAllocs()
		for b.Loop() {
			if _, err := BuildDatabases(ghosttree.NewHistory(reader), anchor.Hash()); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(reader.gets)/float64(b.N), "history-gets/op")
	})
	b.Run("snapshot", func(b *testing.B) {
		reader := &historyReader{Database: c.db}
		b.ReportAllocs()
		for b.Loop() {
			if _, err := BuildSnapshot(ghosttree.NewHistory(reader), anchor); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(reader.gets)/float64(b.N), "history-gets/op")
	})
	// Rebuild the same history on disk once. Each measured snapshot opens
	// a new read-only database and history, including open and close time.
	b.Run("reopen", func(b *testing.B) {
		dir := b.TempDir()
		db, err := rawdb.NewPebbleDBDatabase(dir, 16, 16, "", false, false)
		if err != nil {
			b.Fatal(err)
		}
		for _, header := range c.headers {
			rawdb.WriteHeader(db, header)
			rawdb.WriteCanonicalHash(db, header.Hash(), header.Number.Uint64())
		}
		err = ghosttree.NewHistory(db).Sync(anchor, func(header *types.Header) ([]ghosttree.Record, error) {
			return c.records[header.Number.Uint64()], nil
		})
		if err := errors.Join(err, db.Close()); err != nil {
			b.Fatal(err)
		}
		reader := new(historyReader)
		b.ReportAllocs()
		for b.Loop() {
			reader.Database, err = rawdb.NewPebbleDBDatabase(dir, 16, 16, "", true, false)
			if err != nil {
				b.Fatal(err)
			}
			_, err = BuildSnapshot(ghosttree.NewHistory(reader), anchor)
			if err := errors.Join(err, reader.Close()); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(reader.gets)/float64(b.N), "history-gets/op")
	})
}
