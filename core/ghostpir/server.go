package ghostpir

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/log"
)

// Server answers PIR queries to one snapshot's database. It holds no key and
// asks for no permission: the database and the a_j are built from public
// data, and a query is answered for whoever sends it. What the server sees
// of a query (its bytes, the answer, their sizes and the work done) is the
// same for every record, and that is all it logs.
type Server struct {
	db  *Database
	log log.Logger
}

// NewServer serves db, logging to logger (the root logger when nil).
func NewServer(db *Database, logger log.Logger) *Server {
	if logger == nil {
		logger = log.Root()
	}
	return &Server{db: db, log: logger}
}

// Shape is the public description of the database served.
func (s *Server) Shape() Shape { return s.db.shape }

// Answer computes the answer to a query from client, an opaque label of the
// requester used only in the log. A query of another shape or snapshot is
// refused before any work.
func (s *Server) Answer(client string, query []byte) ([]byte, error) {
	return s.AnswerContext(context.Background(), client, query)
}

// AnswerContext computes the answer to a query from client while honoring
// ctx cancellation between row products and capping worker concurrency to
// avoid starving block validation and peer handling.
func (s *Server) AnswerContext(ctx context.Context, client string, query []byte) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	shape := s.db.shape
	snapshot := hex.EncodeToString(shape.Seed[:8])
	b, err := decodeQuery(shape, query)
	if err != nil {
		s.log.Debug("Refused PIR query", "snapshot", snapshot, "client", client, "query", len(query), "err", err)
		return nil, err
	}
	return s.answerDecoded(ctx, client, len(query), b)
}

func (s *Server) answerDecoded(ctx context.Context, client string, queryLen int, b [][]uint64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	start := time.Now()
	shape := s.db.shape
	snapshot := hex.EncodeToString(shape.Seed[:8])
	ans := make([]uint32, shape.Rows*N)
	// Leave at least half the CPUs free for consensus, P2P and cheap RPCs.
	workers := restoreWorkers()
	parallelWorkers(shape.Rows, workers, func(lo, hi int) {
		acc := newAccumulator()
		for r := lo; r < hi; r++ {
			if r&15 == 0 && ctx.Err() != nil {
				return
			}
			s.db.rowProduct(acc, r, b, ans[r*N:(r+1)*N])
		}
	})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := encodeAnswer(shape.Seed, shape.Rows, s.db.hint, ans)
	s.log.Debug("Answered PIR query", "snapshot", snapshot, "client", client,
		"query", queryLen, "answer", len(out), "elapsed", common.PrettyDuration(time.Since(start)))
	return out, nil
}

// EntryShape is the shape of the PIR database of entry i of a snapshot
// header: the records the header lists for it, under the entry's seed. A
// client derives every shape from the header alone. An entry without
// records has no database (ErrShape).
func EntryShape(h *SnapshotHeader, i int) (Shape, error) {
	if h == nil || i < 0 || i >= len(h.Entries) {
		return Shape{}, fmt.Errorf("%w: entry %d", ErrNoDatabase, i)
	}
	e := h.Entries[i]
	return NewShape(DatabaseSeed(h.ID(), i), e.RecordSize, e.Records)
}

// Query answers a PIR query to the database of entry i of the snapshot
// served (the hint buckets and overflow entries of a tree, its notes, its
// witness or lookup records, or a marker list), as Server.Answer does.
func (s *BulkServer) Query(client string, i int, query []byte) ([]byte, error) {
	return s.QueryContext(context.Background(), client, i, query)
}

// QueryContext answers a PIR query while honoring ctx cancellation. The
// per-client budget is checked and charged first, then the snapshot, entry
// and query wire shape are validated before charging the shared global budget
// so malformed queries cannot exhaust the server budget for other clients.
func (s *BulkServer) QueryContext(ctx context.Context, client string, i int, query []byte) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	gen, err := s.budget.chargeClient(client)
	if err != nil {
		s.log.Debug("Refused PIR restore request", "client", client, "request", "query", "err", err)
		return nil, err
	}
	// Keep this gate across decoding, arithmetic and encoding. A second
	// client must not claim another pool or retain another old snapshot.
	if !s.mu.TryLock() {
		return nil, ErrRestoreBusy
	}
	defer s.mu.Unlock()
	st := s.cur.Load()
	if st == nil {
		return nil, ErrNoSnapshot
	}
	if i < 0 || i >= len(st.servers) || st.servers[i] == nil {
		return nil, fmt.Errorf("%w: entry %d of %d", ErrNoDatabase, i, len(st.servers))
	}
	srv := st.servers[i]
	b, err := decodeQuery(srv.db.shape, query)
	if err != nil {
		snapshot := hex.EncodeToString(srv.db.shape.Seed[:8])
		srv.log.Debug("Refused PIR query", "snapshot", snapshot, "client", client, "query", len(query), "err", err)
		return nil, err
	}
	if err := s.budget.commitTotal(client, gen); err != nil {
		s.log.Debug("Refused PIR restore request", "client", client, "request", "query", "err", err)
		return nil, err
	}
	return srv.answerDecoded(ctx, client, len(query), b)
}
