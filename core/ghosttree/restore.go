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
	"fmt"
	"math"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
)

// RestoreEnd describes the last tree or marker list of a verified restore
// snapshot. For a nonempty tree the rightmost leaf and its path recover
// the occupied subtrees, without reading the entire last page again.
type RestoreEnd struct {
	Index, Count uint64
	Leaf         common.Hash
	Siblings     []common.Hash
}

// RestoreEntry is the part of one history record used by the bulk restore
// feed. Leaf is the spent marker for a marker list.
type RestoreEntry struct {
	Index    uint64
	Position uint32
	Leaf     common.Hash
	Tag      [TagBytes]byte
}

// RestoreTail verifies the whole blocks after one snapshot. Its value can
// be copied to extend a verified prefix without changing published data.
// Only one local reader advances a copy.
type RestoreTail struct {
	h      *History
	parent common.Hash
	number uint64
	ends   [4]treeState
}

// NewRestoreTail checks the snapshot's endpoints against the canonical
// anchor before using them as the start of a bulk restore feed.
func NewRestoreTail(h *History, anchor common.Hash, ends [4]RestoreEnd) (*RestoreTail, error) {
	if err := h.p.pageable(); err != nil {
		return nil, err
	}
	h.lock.RLock()
	defer h.lock.RUnlock()
	n, header, err := h.canonicalHeader(anchor)
	if err != nil {
		return nil, err
	}
	if header.Hash() != anchor {
		return nil, fmt.Errorf("%w: inconsistent anchor at block %d", ErrNotCanonical, n)
	}
	if err := h.covers(anchor, n); err != nil {
		return nil, err
	}
	t := &RestoreTail{h: h, parent: anchor, number: n}
	for _, k := range storedKinds {
		e := ends[k]
		s := &t.ends[k]
		s.index, s.count = e.Index, e.Count
		count, err := h.countAt(k, e.Index, n)
		if err != nil {
			return nil, err
		}
		if count != e.Count || (e.Index > 0 && count == 0) {
			return nil, fmt.Errorf("%w: %v index %d has %d records, snapshot has %d", ErrCorruptHistory, k, e.Index, count, e.Count)
		}
		if k.IsMarkers() {
			continue
		}
		if s.count > 0 {
			if len(e.Siblings) != h.p.Depth {
				return nil, fmt.Errorf("%w: %v snapshot path has %d siblings", ErrCorruptHistory, k, len(e.Siblings))
			}
			// At position count-1 every set bit names a completed left
			// subtree. Inserting the last leaf carries through its low
			// ones, replacing the first clear bit. Higher clear bits
			// remain inactive, so the other siblings are never used.
			s.count--
			z := h.p.zeros(k)
			for l, sibling := range e.Siblings {
				if s.count>>l&1 == 0 && sibling != z[l] {
					return nil, fmt.Errorf("%w: %v snapshot path extends past the final leaf", ErrRootMismatch, k)
				}
			}
			copy(s.frontier[:], e.Siblings)
			s.restoreAppend(h.p, k, e.Leaf)
		}
		want := HeaderRoot(header, k)
		if want == nil || s.restoreRoot(h.p, k) != *want {
			return nil, fmt.Errorf("%w: %v snapshot at block %d", ErrRootMismatch, k, n)
		}
	}
	return t, nil
}

// restoreAppend extends an in-memory frontier, using the same carry as
// appendLeaf. The caller handles rollover. At a page boundary it returns
// the completed page root as well.
func (s *treeState) restoreAppend(p Params, kind Kind, leaf common.Hash) (page common.Hash) {
	cur := leaf
	for l := 0; l < p.Depth; l++ {
		if s.count>>l&1 == 0 {
			s.frontier[l] = cur
			break
		}
		cur = node(kind, l, s.frontier[l], cur)
		if l+1 == PageLevels {
			page = cur
		}
	}
	s.count++
	if s.count == p.capacity() {
		s.finalRoot = cur
	}
	return page
}

func (s *treeState) restoreRoot(p Params, k Kind) common.Hash {
	if s.count == p.capacity() {
		return s.finalRoot
	}
	z := p.zeros(k)
	cur := z[0]
	for l := 0; l < p.Depth; l++ {
		if s.count>>l&1 != 0 {
			cur = node(k, l, s.frontier[l], cur)
		} else {
			cur = node(k, l, cur, z[l])
		}
	}
	return cur
}

// CheckBlock confirms that a previously verified block is still
// canonical and applied before its immutable bulk data is reused.
func (t *RestoreTail) CheckBlock(hash common.Hash, number uint64) error {
	h := t.h
	h.lock.RLock()
	defer h.lock.RUnlock()
	n, _, err := h.canonicalHeader(hash)
	if err != nil {
		return err
	}
	if n != number || n > t.number {
		return fmt.Errorf("%w: restore block %d", ErrNotCanonical, number)
	}
	return h.covers(hash, number)
}

// Next checks a canonical child and returns only the new records of each
// kind, in position order. Retain neither entries nor progress on failure.
func (t *RestoreTail) Next(hash common.Hash) ([4][]RestoreEntry, error) {
	var empty [4][]RestoreEntry
	h := t.h
	h.lock.RLock()
	defer h.lock.RUnlock()
	n, header, err := h.canonicalHeader(hash)
	if err != nil {
		return empty, err
	}
	if n == 0 || n-1 != t.number || header.ParentHash != t.parent || header.Hash() != hash {
		return empty, fmt.Errorf("%w: block %d does not extend restore history", ErrNotCanonical, n)
	}
	slots, err := h.coveredSlots(hash, n)
	if err != nil {
		return empty, err
	}
	ends := t.ends
	var out [4][]RestoreEntry
	for len(slots) != 0 {
		at := slots[0]
		k := at.kind
		if !k.stored() {
			return empty, fmt.Errorf("%w: invalid history kind %d", ErrCorruptHistory, k)
		}
		s := &ends[k]
		if s.count == h.p.capacity() {
			if s.index == math.MaxUint64 || (k.valid() && len(out[k]) > 0) {
				return empty, fmt.Errorf("%w: invalid %v rollover at block %d", ErrCorruptHistory, k, n)
			}
			*s = treeState{index: s.index + 1}
		}
		if at.treeIndex != s.index || uint64(at.position) != s.count {
			return empty, fmt.Errorf("%w: %v block %d does not continue index %d at %d", ErrCorruptHistory, k, n, s.index, s.count)
		}
		size := restoreRunLength(slots)
		start := len(out[k])
		out[k], err = h.readRestoreRun(slots[:size], n, out[k])
		if err != nil {
			return empty, err
		}
		slots = slots[size:]
		if k.IsMarkers() {
			s.count += uint64(size)
			continue
		}
		for _, entry := range out[k][start:] {
			page := s.restoreAppend(h.p, k, entry.Leaf)
			if s.count%PageLeaves == 0 {
				root, ok, err := rawdb.ReadGhostTreePageRoot(h.db, uint8(k), s.index, entry.Position/PageLeaves)
				if err != nil {
					return empty, err
				}
				if ok && page != root {
					return empty, fmt.Errorf("%w: %v tree %d page %d", ErrPageMismatch, k, s.index, entry.Position/PageLeaves)
				}
			}
		}
	}
	for _, k := range storedKinds {
		s := &ends[k]
		// A block entry cannot silently omit the last slots of a kind.
		// The store is contiguous and block numbers are non-decreasing.
		if err := h.checkRestoreEnd(k, n, s); err != nil {
			return empty, err
		}
		if k.valid() {
			want := HeaderRoot(header, k)
			if want == nil || s.restoreRoot(h.p, k) != *want {
				return empty, fmt.Errorf("%w: %v tree %d at block %d", ErrRootMismatch, k, s.index, n)
			}
		}
	}
	t.ends, t.parent, t.number = ends, hash, n
	return out, nil
}

// restoreRunLength takes a nonempty prefix of consecutive positions of
// one tree. Stop at a page boundary so no read can pass a page check or
// rollover, even at the last uint32 position.
func restoreRunLength(slots []slot) int {
	first := slots[0]
	limit := min(len(slots), PageLeaves-int(first.position%PageLeaves))
	size := 1
	for size < limit && slots[size] == (slot{first.kind, first.treeIndex, first.position + uint32(size)}) {
		size++
	}
	return size
}

// readRestoreRun appends the validated entries in slot order. Release
// the iterator before any point read, frontier work or page root lookup.
func (h *History) readRestoreRun(slots []slot, number uint64, out []RestoreEntry) ([]RestoreEntry, error) {
	var reader *rawdb.GhostTreeLeafRange
	if len(slots) >= minLeafScan {
		out = slices.Grow(out, len(slots))
		first := slots[0]
		var err error
		reader, err = rawdb.OpenGhostTreeLeafRange(h.db, uint8(first.kind), first.treeIndex, first.position)
		if err != nil {
			return nil, err
		}
		if reader != nil {
			defer reader.Release()
		}
	}
	for _, at := range slots {
		var rec stored
		var err error
		if reader != nil {
			var enc []byte
			enc, err = reader.Next(at.position)
			if err != nil {
				return nil, err
			}
			if enc == nil {
				reader.Release()
				reader = nil
			} else {
				rec, err = storedValue(enc)
			}
		}
		if reader == nil {
			rec, err = h.mustRead(at)
		}
		if err != nil {
			return nil, err
		}
		if rec.number != number {
			return nil, fmt.Errorf("%w: %v index %d position %d belongs to block %d, want %d", ErrCorruptHistory, at.kind, at.treeIndex, at.position, rec.number, number)
		}
		out = append(out, RestoreEntry{Index: at.treeIndex, Position: at.position, Leaf: rec.leaf, Tag: noteTag(&rec.note)})
	}
	return out, nil
}

func (h *History) checkRestoreEnd(k Kind, n uint64, s *treeState) error {
	next := slot{k, s.index, uint32(s.count)}
	if s.count == h.p.capacity() {
		if s.index == math.MaxUint64 {
			return nil
		}
		next.treeIndex++
		next.position = 0
	}
	rec, err := h.read(next)
	if err != nil {
		return err
	}
	if rec != nil && rec.number <= n {
		return fmt.Errorf("%w: %v index %d position %d missing from block %d", ErrCorruptHistory, k, next.treeIndex, next.position, n)
	}
	return nil
}
