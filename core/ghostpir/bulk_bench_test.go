package ghostpir

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
)

// BenchmarkRestoreUpdate measures BulkServer.Update between snapshot builds.
// The same per-block load as BenchmarkRestoreSizes fills a partial page in
// each history. Include reopening the trie and checking lookup digests.
// Snapshot construction, chain generation and networking are outside timing.
func BenchmarkRestoreUpdate(b *testing.B) {
	const anchor = 1500
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	trie := state.NewDatabase(db)
	h := ghosttree.NewHistory(db)
	var (
		parent  common.Hash
		headers []*types.Header
		records [][]ghosttree.Record
		root    = types.EmptyRootHash
	)
	for n := uint64(0); n < anchor+SnapshotInterval; n++ {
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
