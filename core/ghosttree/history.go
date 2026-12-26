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
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/lru"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/ethdb"
)

var (
	// ErrBadRecord is returned by ApplyBlock for a record that does not
	// continue its tree: a gap, a position already stored, a block number
	// below the record before it, a zero leaf or an unknown kind.
	ErrBadRecord = errors.New("record does not continue its tree")

	// ErrBlockApplied is returned by ApplyBlock for a block already applied.
	ErrBlockApplied = errors.New("block already applied to the tree history")

	// ErrBlockUnknown is returned by RevertBlock for a block not applied.
	ErrBlockUnknown = errors.New("block not in the tree history")

	// ErrRevertOrder is returned by RevertBlock for a block whose trees hold
	// records of a later block, which must be reverted first.
	ErrRevertOrder = errors.New("later records of the tree remain; revert the newest block first")

	// ErrCorruptHistory is returned for stored history that breaks a rule of
	// its layout.
	ErrCorruptHistory = errors.New("corrupt tree history")
)

// SaltBytes is the length of the per-coin salt that a salted commit carries
// in the clear and the history keeps with its leaf.
const SaltBytes = 16

// Record is one leaf of the history with its note, where it was appended, and
// the salt of a salted commit. Salt is nil for a leaf without one: a version 1
// commit, a reveal remainder (whose salt is in its note) or a marker.
type Record struct {
	Kind      Kind
	TreeIndex uint64
	Position  uint32
	Leaf      common.Hash
	Note      [NoteBytes]byte
	Salt      *[SaltBytes]byte
}

// History is the store of every leaf and note of every tree index of both
// kinds on the canonical chain, and of every spent marker of both kinds in
// the order the chain spent them. A node keeps it at its chain head with Sync
// (and Unwind while it deletes blocks); ApplyBlock and RevertBlock move it
// one block at a time. The store derives nothing from state and prunes
// nothing.
// viewKey identifies a cached verified treeView for one tree at one anchor.
type viewKey struct {
	kind      Kind
	treeIndex uint64
	anchor    common.Hash
}

const (
	// maxCachedViews and maxCachedViewRoots bound the in-memory treeView cache
	// (262,144 roots = 8 MiB) so repeated page and page-root RPCs avoid
	// rescanning LevelDB under RLock without unbounded memory growth.
	maxCachedViews     = 64
	maxCachedViewRoots = 262_144
)

type History struct {
	p    Params
	db   ethdb.Database
	lock sync.RWMutex

	cacheMu   sync.Mutex
	viewCache *lru.BasicLRU[viewKey, *treeView]
	viewRoots int
}

// NewHistory returns the tree history kept in db.
func NewHistory(db ethdb.Database) *History {
	c := lru.NewBasicLRU[viewKey, *treeView](maxCachedViews)
	return &History{p: Release, db: db, viewCache: &c}
}

func (h *History) cachedView(key viewKey) *treeView {
	h.cacheMu.Lock()
	defer h.cacheMu.Unlock()
	if h.viewCache == nil {
		return nil
	}
	v, ok := h.viewCache.Get(key)
	if !ok {
		return nil
	}
	return v
}

func (h *History) storeView(key viewKey, v *treeView) {
	if v == nil || len(v.roots) > maxCachedViewRoots {
		return
	}
	h.cacheMu.Lock()
	defer h.cacheMu.Unlock()
	if h.viewCache == nil {
		c := lru.NewBasicLRU[viewKey, *treeView](maxCachedViews)
		h.viewCache = &c
	}
	if old, ok := h.viewCache.Peek(key); ok {
		h.viewRoots -= len(old.roots)
		h.viewCache.Remove(key)
	}
	for h.viewCache.Len() >= maxCachedViews || (h.viewCache.Len() > 0 && h.viewRoots+len(v.roots) > maxCachedViewRoots) {
		_, evicted, ok := h.viewCache.RemoveOldest()
		if !ok {
			break
		}
		h.viewRoots -= len(evicted.roots)
	}
	h.viewCache.Add(key, v)
	h.viewRoots += len(v.roots)
}

func (h *History) removeCachedView(key viewKey) {
	h.cacheMu.Lock()
	defer h.cacheMu.Unlock()
	if h.viewCache == nil {
		return
	}
	if old, ok := h.viewCache.Peek(key); ok {
		h.viewRoots -= len(old.roots)
		h.viewCache.Remove(key)
	}
}

func (h *History) clearCache() {
	h.cacheMu.Lock()
	defer h.cacheMu.Unlock()
	if h.viewCache != nil {
		h.viewCache.Purge()
	}
	h.viewRoots = 0
}

// stored is a record as kept in the database: the block number, the leaf,
// the note and, for a salted commit, the salt after the note.
type stored struct {
	number uint64
	leaf   common.Hash
	note   [NoteBytes]byte
	salt   *[SaltBytes]byte
}

const (
	storedSize       = 8 + common.HashLength + NoteBytes
	storedSaltedSize = storedSize + SaltBytes
)

func (s *stored) encode() []byte {
	size := storedSize
	if s.salt != nil {
		size = storedSaltedSize
	}
	enc := make([]byte, size)
	binary.BigEndian.PutUint64(enc, s.number)
	copy(enc[8:], s.leaf[:])
	copy(enc[8+common.HashLength:], s.note[:])
	if s.salt != nil {
		copy(enc[storedSize:], s.salt[:])
	}
	return enc
}

// decodeStored decodes a stored record of either length: without a salt, or
// with the salt after the note.
func decodeStored(enc []byte) (*stored, error) {
	s, err := storedValue(enc)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// storedValue lets readers that consume the fields immediately keep the
// decoded record on the stack. A salt still belongs to its own entry.
func storedValue(enc []byte) (stored, error) {
	if len(enc) != storedSize && len(enc) != storedSaltedSize {
		return stored{}, fmt.Errorf("%w: record of %d bytes", ErrCorruptHistory, len(enc))
	}
	s := stored{number: binary.BigEndian.Uint64(enc)}
	copy(s.leaf[:], enc[8:])
	copy(s.note[:], enc[8+common.HashLength:storedSize])
	if len(enc) == storedSaltedSize {
		s.salt = new([SaltBytes]byte)
		copy(s.salt[:], enc[storedSize:])
	}
	return s, nil
}

// slot is one position of one tree.
type slot struct {
	kind      Kind
	treeIndex uint64
	position  uint32
}

const slotSize = 1 + 8 + 4

// spentMarker is one marker of one marker list.
type spentMarker struct {
	kind   Kind
	marker common.Hash
}

// encodeBlock is the block entry: its number and the slots it wrote.
func encodeBlock(number uint64, slots []slot) []byte {
	enc := make([]byte, 8, 8+len(slots)*slotSize)
	binary.BigEndian.PutUint64(enc, number)
	for _, s := range slots {
		var b [slotSize]byte
		b[0] = byte(s.kind)
		binary.BigEndian.PutUint64(b[1:], s.treeIndex)
		binary.BigEndian.PutUint32(b[9:], s.position)
		enc = append(enc, b[:]...)
	}
	return enc
}

// blockFrame checks the complete block entry and returns its number and
// encoded slots. Coverage checks need only the number.
func blockFrame(enc []byte) (uint64, []byte, error) {
	if len(enc) < 8 || (len(enc)-8)%slotSize != 0 {
		return 0, nil, fmt.Errorf("%w: block entry of %d bytes", ErrCorruptHistory, len(enc))
	}
	return binary.BigEndian.Uint64(enc), enc[8:], nil
}

// decodeSlots materializes the slots returned by blockFrame in write order.
func decodeSlots(b []byte) []slot {
	if len(b) == 0 {
		return nil
	}
	slots := make([]slot, len(b)/slotSize)
	for i := range slots {
		slots[i] = slot{Kind(b[0]), binary.BigEndian.Uint64(b[1:]), binary.BigEndian.Uint32(b[9:])}
		b = b[slotSize:]
	}
	return slots
}

func decodeBlock(enc []byte) (uint64, []slot, error) {
	number, b, err := blockFrame(enc)
	if err != nil {
		return 0, nil, err
	}
	return number, decodeSlots(b), nil
}

func (h *History) encoded(s slot) ([]byte, error) {
	return rawdb.ReadGhostTreeLeaf(h.db, uint8(s.kind), s.treeIndex, s.position)
}

// read returns the stored record at a slot, nil if there is none.
func (h *History) read(s slot) (*stored, error) {
	enc, err := h.encoded(s)
	if err != nil || enc == nil {
		return nil, err
	}
	return decodeStored(enc)
}

// lastPosition is the last position of a full tree.
func (h *History) lastPosition() uint32 { return uint32(h.p.capacity() - 1) }

// ApplyBlock adds the records of a canonical block, in the order the block
// appended them. Every record of a tree must continue it: the next free
// position, or position 0 of the next index after a tree that filled in an
// earlier block. A record of a marker list (CoinMarkers, DataMarkers) takes
// the next position of its list, whatever its TreeIndex and Position say,
// and carries the marker as its leaf; the spent-marker index then points the
// marker at that slot, unless an earlier spend already has. On an error
// nothing is written.
func (h *History) ApplyBlock(blockHash common.Hash, number uint64, records []Record) error {
	if err := h.p.pageable(); err != nil {
		return err
	}
	h.lock.Lock()
	defer h.lock.Unlock()

	if enc, err := rawdb.ReadGhostTreeBlock(h.db, blockHash); err != nil {
		return err
	} else if enc != nil {
		return fmt.Errorf("%w: %x", ErrBlockApplied, blockHash)
	}
	batch := h.db.NewBatch()
	if err := h.applyBlock(batch, blockHash, number, records, new(markerHints)); err != nil {
		return err
	}
	if err := batch.Write(); err != nil {
		return err
	}
	h.clearCache()
	return nil
}

// applyBlock writes the records of a block and its block entry to batch,
// replacing any block entry already stored under the hash. The caller holds
// the lock and only reuses hints after the batch commits.
func (h *History) applyBlock(batch ethdb.KeyValueWriter, blockHash common.Hash, number uint64, records []Record, hints *markerHints) error {
	pending := make(map[slot]*stored)
	lookup := func(s slot) (*stored, error) {
		if r, ok := pending[s]; ok {
			return r, nil
		}
		return h.read(s)
	}
	// The next free slot of each marker list.
	nextMarker := make(map[Kind]slot)
	// The markers the block indexes, so that the first spend in it wins.
	indexed := make(map[spentMarker]bool)
	slots := make([]slot, 0, len(records))
	for i, r := range records {
		if r.Kind.IsMarkers() {
			s, ok := nextMarker[r.Kind]
			if !ok {
				var err error
				if s, err = h.nextFree(r.Kind, hints[r.Kind]); err != nil {
					return err
				}
				hints[r.Kind] = markerHint{index: s.treeIndex, first: uint64(s.position)}
			}
			if s.treeIndex == hints[r.Kind].index {
				hints[r.Kind].end = uint64(s.position) + 1
			}
			r.TreeIndex, r.Position, r.Note, r.Salt = s.treeIndex, s.position, [NoteBytes]byte{}, nil
			if s.position < h.lastPosition() {
				nextMarker[r.Kind] = slot{r.Kind, s.treeIndex, s.position + 1}
			} else if s.treeIndex < math.MaxUint64 {
				nextMarker[r.Kind] = slot{r.Kind, s.treeIndex + 1, 0}
			} else {
				nextMarker[r.Kind] = slot{r.Kind, s.treeIndex, 0}
			}
		}
		if !r.Kind.stored() || (r.Kind.valid() && r.Leaf == (common.Hash{})) || uint64(r.Position) >= h.p.capacity() {
			return fmt.Errorf("%w: record %d: kind %v, leaf %x, position %d", ErrBadRecord, i, r.Kind, r.Leaf, r.Position)
		}
		s := slot{r.Kind, r.TreeIndex, r.Position}
		if have, err := lookup(s); err != nil {
			return err
		} else if have != nil {
			return fmt.Errorf("%w: record %d: %v tree %d position %d already stored", ErrBadRecord, i, r.Kind, r.TreeIndex, r.Position)
		}
		// The record before it: the previous position, or the last position
		// of the previous tree, which must have filled in an earlier block.
		// A marker list has no such rule: the next list starts at once.
		prev, strict := slot{r.Kind, r.TreeIndex, r.Position - 1}, false
		if r.Position == 0 {
			prev, strict = slot{r.Kind, r.TreeIndex - 1, h.lastPosition()}, r.Kind.valid()
		}
		if r.Position > 0 || r.TreeIndex > 0 {
			before, err := lookup(prev)
			if err != nil {
				return err
			}
			if before == nil || before.number > number || (strict && before.number == number) {
				return fmt.Errorf("%w: record %d: %v tree %d position %d does not follow the stored records", ErrBadRecord, i, r.Kind, r.TreeIndex, r.Position)
			}
		}
		rec := &stored{number: number, leaf: r.Leaf, note: r.Note}
		if r.Salt != nil {
			salt := *r.Salt
			rec.salt = &salt
		}
		pending[s] = rec
		slots = append(slots, s)
		if err := rawdb.WriteGhostTreeLeaf(batch, uint8(r.Kind), r.TreeIndex, r.Position, rec.encode()); err != nil {
			return err
		}
		// A leaf of a tree is indexed by the tag its note starts with; a
		// marker has no note and no tag.
		if r.Kind.valid() {
			if err := rawdb.WriteGhostTreeTag(batch, uint8(r.Kind), tagLevel(r.Position), r.TreeIndex, noteTag(&rec.note), r.Position); err != nil {
				return err
			}
		}
		// A marker is indexed by its value, at the slot of the first record
		// that spent it: the chain never spends a marker twice.
		if r.Kind.IsMarkers() && !indexed[spentMarker{r.Kind, r.Leaf}] {
			_, _, ok, err := rawdb.ReadGhostTreeMarker(h.db, uint8(r.Kind), r.Leaf)
			if err != nil {
				return err
			}
			if !ok {
				if err := rawdb.WriteGhostTreeMarker(batch, uint8(r.Kind), r.Leaf, s.treeIndex, s.position); err != nil {
					return err
				}
			}
			indexed[spentMarker{r.Kind, r.Leaf}] = true
		}
		// The record that completes a page of a tree also stores the page's
		// root.
		if r.Kind.valid() && (uint64(r.Position)+1)%PageLeaves == 0 {
			first := r.Position + 1 - PageLeaves
			leaves := make([]common.Hash, PageLeaves)
			read, err := h.readPagePrefix(r.Kind, r.TreeIndex, first, pending, leaves)
			if err != nil {
				return err
			}
			for j := read; j < len(leaves); j++ {
				rec, err := lookup(slot{r.Kind, r.TreeIndex, first + uint32(j)})
				if err != nil {
					return err
				}
				if rec == nil {
					return fmt.Errorf("%w: %v tree %d position %d missing below a full page", ErrCorruptHistory, r.Kind, r.TreeIndex, first+uint32(j))
				}
				leaves[j] = rec.leaf
			}
			root := PageRoot(r.Kind, leaves)
			if err := rawdb.WriteGhostTreePageRoot(batch, uint8(r.Kind), r.TreeIndex, r.Position/PageLeaves, root); err != nil {
				return err
			}
		}
	}
	return rawdb.WriteGhostTreeBlock(batch, blockHash, encodeBlock(number, slots))
}

// readPagePrefix fills the persisted part of a completing page under the
// history lock. Stop at the first pending slot, even if later slots are on
// disk. Resume ordinary lookups at that slot or at an earlier gap, after
// releasing the iterator.
func (h *History) readPagePrefix(kind Kind, index uint64, first uint32, pending map[slot]*stored, leaves []common.Hash) (int, error) {
	n := 0
	for n < len(leaves) {
		if _, ok := pending[slot{kind, index, first + uint32(n)}]; ok {
			break
		}
		n++
	}
	if n < minLeafScan {
		return 0, nil
	}
	reader, err := rawdb.OpenGhostTreeLeafRange(h.db, uint8(kind), index, first)
	if err != nil || reader == nil {
		return 0, err
	}
	defer reader.Release()
	for j := range n {
		enc, err := reader.Next(first + uint32(j))
		if err != nil || enc == nil {
			return j, err
		}
		rec, err := storedValue(enc)
		if err != nil {
			return j, err
		}
		leaves[j] = rec.leaf
	}
	return n, nil
}

// markerHints belong to a single locked applyRange. For each list, first
// was the count returned by the last search for this index. [first,end)
// contains the positions added to that index by the committed block.
// Nothing is carried over a rollback, retry or new call to Sync.
type markerHints [4]markerHint

type markerHint struct {
	index, first, end uint64
}

// markerCount repeats countAt at the maximum height. While the search
// interval still contains the previous answer, its midpoint was tested
// last time. Such a midpoint was occupied exactly when it was below first.
// Only [first,end) has changed. After divergence, probe every position
// outside that newly written interval as usual, even in a list with holes.
func (h *History) markerCount(kind Kind, index uint64, hint markerHint) (uint64, error) {
	// At the last index, a full list wraps to position zero on the same
	// index. Treat that special case as an ordinary search.
	if hint.end == 0 || hint.index != index || index == math.MaxUint64 {
		return h.countAt(kind, index, math.MaxUint64)
	}
	lo, hi := uint64(0), h.p.capacity()
	for lo < hi {
		mid := lo + (hi-lo)/2
		previous := lo <= hint.first && hint.first <= hi
		written := hint.first <= mid && mid < hint.end
		occupied := mid < hint.end
		if !previous && !written {
			rec, err := h.read(slot{kind, index, uint32(mid)})
			if err != nil {
				return 0, err
			}
			occupied = rec != nil
		}
		if occupied {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo, nil
}

// nextFree returns the first stored-to-be slot of a kind: the first position
// without a record of the first index that is not full.
func (h *History) nextFree(kind Kind, hint markerHint) (slot, error) {
	for index := uint64(0); ; index++ {
		count, err := h.markerCount(kind, index, hint)
		if err != nil {
			return slot{}, err
		}
		if count < h.p.capacity() {
			return slot{kind, index, uint32(count)}, nil
		}
		if index == math.MaxUint64 {
			return slot{}, fmt.Errorf("%w: %v exhausted", ErrBadRecord, kind)
		}
	}
}

// RevertBlock removes the records of a block that left the canonical chain.
// The block must be the newest applied one in every tree it wrote to. On an
// error nothing is removed.
func (h *History) RevertBlock(blockHash common.Hash) error {
	h.lock.Lock()
	defer h.lock.Unlock()

	batch := h.db.NewBatch()
	if err := h.revertBlock(batch, blockHash); err != nil {
		return err
	}
	if err := batch.Write(); err != nil {
		return err
	}
	h.clearCache()
	return nil
}

// revertBlock writes the removal of a block's records and block entry to
// batch. The caller holds the lock.
func (h *History) revertBlock(batch ethdb.KeyValueWriter, blockHash common.Hash) error {
	enc, err := rawdb.ReadGhostTreeBlock(h.db, blockHash)
	if err != nil {
		return err
	}
	if enc == nil {
		return fmt.Errorf("%w: %x", ErrBlockUnknown, blockHash)
	}
	number, slots, err := decodeBlock(enc)
	if err != nil {
		return err
	}
	mine := make(map[slot]bool, len(slots))
	for _, s := range slots {
		mine[s] = true
	}
	for _, s := range slots {
		rec, err := h.read(s)
		if err != nil {
			return err
		}
		if rec == nil || rec.number != number {
			return fmt.Errorf("%w: %v tree %d position %d of block %x", ErrCorruptHistory, s.kind, s.treeIndex, s.position, blockHash)
		}
		// Whatever follows the record must be the block's own.
		next := slot{s.kind, s.treeIndex, s.position + 1}
		if s.position == h.lastPosition() {
			if s.treeIndex == math.MaxUint64 {
				next = s
			} else {
				next = slot{s.kind, s.treeIndex + 1, 0}
			}
		}
		if !mine[next] {
			if later, err := h.read(next); err != nil {
				return err
			} else if later != nil {
				return fmt.Errorf("%w: %v tree %d position %d", ErrRevertOrder, next.kind, next.treeIndex, next.position)
			}
		}
		if err := rawdb.DeleteGhostTreeLeaf(batch, uint8(s.kind), s.treeIndex, s.position); err != nil {
			return err
		}
		if s.kind.valid() {
			if err := rawdb.DeleteGhostTreeTag(batch, uint8(s.kind), tagLevel(s.position), s.treeIndex, noteTag(&rec.note), s.position); err != nil {
				return err
			}
		}
		// The index entry of a marker goes with the record it points at.
		if s.kind.IsMarkers() {
			index, position, ok, err := rawdb.ReadGhostTreeMarker(h.db, uint8(s.kind), rec.leaf)
			if err != nil {
				return err
			}
			if ok && index == s.treeIndex && position == s.position {
				if err := rawdb.DeleteGhostTreeMarker(batch, uint8(s.kind), rec.leaf); err != nil {
					return err
				}
			}
		}
		if s.kind.valid() && (uint64(s.position)+1)%PageLeaves == 0 {
			if err := rawdb.DeleteGhostTreePageRoot(batch, uint8(s.kind), s.treeIndex, s.position/PageLeaves); err != nil {
				return err
			}
		}
	}
	return rawdb.DeleteGhostTreeBlock(batch, blockHash)
}
