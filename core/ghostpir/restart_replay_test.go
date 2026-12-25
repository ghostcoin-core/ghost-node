package ghostpir

import (
	"fmt"
	"math/big"
	"math/rand/v2"
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
)

// The restore server must reopen the trie at each header's root. No past
// StateDB instances or block records are retained across updates.
type replayStore struct {
	db      ethdb.Database
	trie    state.Database
	history *ghosttree.History
	server  *BulkServer
}

func replayOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func openReplayStore(t *testing.T, dir string) *replayStore {
	t.Helper()
	var db ethdb.Database
	var err error
	if dir == "" {
		db = rawdb.NewMemoryDatabase()
	} else {
		db, err = rawdb.NewPebbleDBDatabase(dir, 16, 16, "", false, false)
		replayOK(t, err)
	}
	s := &replayStore{db: db, trie: state.NewDatabase(db), history: ghosttree.NewHistory(db)}
	t.Cleanup(func() { s.close(t) })
	s.server, err = NewBulkServer(db, s.history, DefaultBudget, nil)
	replayOK(t, err)
	s.server.SetState(func(h *types.Header) (ghosttree.StateDB, error) {
		return state.New(h.Root, s.trie, nil)
	})
	return s
}

func (s *replayStore) close(t *testing.T) {
	t.Helper()
	if s.db == nil {
		return
	}
	if err := s.trie.TrieDB().Close(); err != nil {
		t.Error(err)
	}
	if err := s.db.Close(); err != nil {
		t.Error(err)
	}
	*s = replayStore{}
}

// Both forks change the contents and length of a list. The shared prefix
// starts with empty blocks so each tree needs just one page in the test.
func replayRecords(t *testing.T, st *state.StateDB, height uint64, branch byte) []ghosttree.Record {
	t.Helper()
	var records []ghosttree.Record
	for i, kind := range []ghosttree.Kind{ghosttree.Coin, ghosttree.Data} {
		if height < SnapshotInterval-2 || (height%2 == 0 && branch == byte(i+1)) {
			continue
		}
		leaf := ghosttree.K("ghost/restore-replay-leaf", []byte{branch, byte(height), byte(i)})
		pos, err := ghosttree.AppendTagged(st, kind, height, leaf, ghosttree.DeriveLookupTag(leaf, 0))
		replayOK(t, err)
		r := ghosttree.Record{Kind: kind, TreeIndex: pos.TreeIndex, Position: pos.Position, Leaf: leaf}
		for offset := 0; offset < len(r.Note); offset += len(leaf) {
			copy(r.Note[offset:], leaf[:])
		}
		g, err := ghosttree.GlobalPositionOf(pos)
		replayOK(t, err)
		m := ghosttree.K("ghost/restore-replay-marker", leaf[:])
		replayOK(t, ghosttree.MarkSpent(st, kind, height, m, g))
		mk := []ghosttree.Kind{ghosttree.CoinMarkers, ghosttree.DataMarkers}[i]
		records = append(records, r, ghosttree.Record{Kind: mk, Leaf: m})
	}
	return records
}

// Each byte selects a branch at one height. Only new blocks supply
// records to Sync. A restart must recover the prefix without replaying it.
func (s *replayStore) apply(t *testing.T, branch []byte, from int) {
	t.Helper()
	pending := make(map[common.Hash][]ghosttree.Record)
	batch := s.db.NewBatch()
	var parent common.Hash
	root := types.EmptyRootHash
	if from > 0 && from < len(branch) {
		n := uint64(from - 1)
		parent = rawdb.ReadCanonicalHash(s.db, n)
		h := rawdb.ReadHeader(s.db, parent, n)
		if h == nil {
			t.Fatalf("missing fork parent at %d", n)
		}
		root = h.Root
	}
	for i := from; i < len(branch); i++ {
		n := uint64(i)
		st, err := state.New(root, s.trie, nil)
		replayOK(t, err)
		records := replayRecords(t, st, n, branch[i])
		fields, err := ghosttree.ReadHeaderFields(st, n)
		replayOK(t, err)
		root, err = st.Commit(n, true)
		replayOK(t, err)
		replayOK(t, s.trie.TrieDB().Commit(root, false))
		h := &types.Header{
			Number: new(big.Int).SetUint64(n), ParentHash: parent, Root: root,
			Difficulty: big.NewInt(1), BaseFee: big.NewInt(1),
		}
		fields.SetOn(h)
		parent = h.Hash()
		rawdb.WriteHeader(batch, h)
		rawdb.WriteCanonicalHash(batch, parent, n)
		pending[parent] = records
	}
	if len(pending) > 0 {
		rawdb.WriteHeadHeaderHash(batch, parent)
		replayOK(t, batch.Write())
	}
	head := rawdb.ReadHeadHeader(s.db)
	if head == nil || head.Number.Uint64() != uint64(len(branch)-1) {
		t.Fatalf("missing canonical head at %d", len(branch)-1)
	}
	replayOK(t, s.history.Sync(head, func(h *types.Header) ([]ghosttree.Record, error) {
		r, ok := pending[h.Hash()]
		if !ok {
			return nil, fmt.Errorf("unexpected replay of retained block %d", h.Number)
		}
		return r, nil
	}))
	replayOK(t, s.server.Update(head))
}

// Reuse a deterministic test stream to compare answers byte for byte.
// The complete note and marker pages at the tip also cover the blocks
// after the snapshot, where the bulk feed publishes only tags and lists.
func (s *replayStore) responses(t *testing.T, height int) map[string]any {
	t.Helper()
	hd, err := s.server.Header("wallet")
	replayOK(t, err)
	if hd.Number != SnapshotInterval || hd.Anchor != rawdb.ReadCanonicalHash(s.db, hd.Number) {
		t.Fatal("snapshot does not use the canonical anchor")
	}
	out := map[string]any{"header": hd.Encode()}
	tops, err := s.server.Tops("wallet")
	replayOK(t, err)
	if len(tops) != 2 {
		t.Fatalf("got %d tree tops", len(tops))
	}
	for _, top := range tops {
		out["tops/"+top.Kind.String()] = top.Encode()
	}
	blocks, err := s.server.Blocks("wallet", hd.Number)
	replayOK(t, err)
	if len(blocks) != height-SnapshotInterval {
		t.Fatalf("got %d blocks after anchor", len(blocks))
	}
	for i, b := range blocks {
		n := hd.Number + 1 + uint64(i)
		h := rawdb.ReadHeader(s.db, rawdb.ReadCanonicalHash(s.db, n), n)
		if h == nil || b.Number != n || b.Hash != h.Hash() {
			t.Fatalf("wrong restore block at %d", n)
		}
		if b.Lookup == nil || h.LookupDigest == nil || b.Lookup.Digest() != *h.LookupDigest {
			t.Fatalf("wrong lookup lists at %d", n)
		}
		out[fmt.Sprintf("block/%d", n)] = b.Encode()
	}
	head := rawdb.ReadCanonicalHash(s.db, uint64(height))
	for _, kind := range []ghosttree.Kind{ghosttree.Coin, ghosttree.Data, ghosttree.CoinMarkers, ghosttree.DataMarkers} {
		table := NoteTable
		if kind.IsMarkers() {
			table = MarkerTable
			out[kind.String()], err = s.history.MarkerPage(kind, 0, 0, head)
		} else {
			out["tail/"+kind.String()], err = s.history.PageRootTail(kind, 0, 0, head)
			replayOK(t, err)
			out[kind.String()], err = s.history.PageSet(kind, 0, []uint32{0}, head)
		}
		replayOK(t, err)
		headerEntry(t, hd, table, kind)
		headerEntry(t, hd, IndexTable, kind)
	}
	// Query the last record of every nonempty snapshot table.
	rnd := rand.NewChaCha8([32]byte{1})
	for i, entry := range hd.Entries {
		if entry.Records == 0 {
			continue
		}
		shape, err := EntryShape(hd, i)
		replayOK(t, err)
		client, err := NewClient(shape)
		replayOK(t, err)
		query, _, err := client.Query(entry.Records-1, rnd)
		replayOK(t, err)
		answer, err := s.server.Query("wallet", i, query)
		replayOK(t, err)
		if len(answer) != shape.AnswerBytes() {
			t.Fatalf("table %d: got %d answer bytes, want %d", i, len(answer), shape.AnswerBytes())
		}
		out[fmt.Sprintf("query/%v/%v", entry.Kind, entry.Table)] = answer
	}
	return out
}

func TestRestoreReplayAfterReopenAndFork(t *testing.T) {
	dir := t.TempDir()
	disk := openReplayStore(t, dir)
	branch := make([]byte, SnapshotInterval+6)
	check := func(stage string, path []byte, from int) {
		t.Helper()
		disk.apply(t, path, from)
		clean := openReplayStore(t, "")
		defer clean.close(t)
		clean.apply(t, path, 0)
		got := disk.responses(t, len(path)-1)
		for name, want := range clean.responses(t, len(path)-1) {
			if !reflect.DeepEqual(got[name], want) {
				t.Fatalf("%s: %s differs from clean replay", stage, name)
			}
		}
	}
	// A cold read of the persisted history followed by a warm tail extension.
	initial := branch[:SnapshotInterval+4]
	disk.apply(t, initial, 0)
	disk.close(t)
	disk = openReplayStore(t, dir)
	check("restart", initial, len(initial))
	check("extend", branch, len(initial))
	for i := SnapshotInterval + 3; i < len(branch); i++ {
		branch[i] = 1
	}
	check("replace tail", branch, SnapshotInterval+3)
	for i := SnapshotInterval; i < len(branch); i++ {
		branch[i] = 2
	}
	check("replace anchor", branch, SnapshotInterval)
	disk.close(t)
	disk = openReplayStore(t, dir)
	check("restart on replacement", branch, len(branch))
	clear(branch)
	check("return to original branch", branch, SnapshotInterval)
}
