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

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
)

var (
	// ErrHistoryNotReady is returned for an anchor the tree history does not
	// hold yet, or while the history and the canonical chain disagree.
	ErrHistoryNotReady = errors.New("tree history does not cover the anchor")

	// errStaleHistory makes Sync build the history again from genesis.
	errStaleHistory = errors.New("stored tree history does not match the chain")
)

// headKey is the block-entry key of the history's head, the block whose
// ancestry the store holds: the zero hash, which no block has. Its value is
// the head's number and hash.
var headKey = common.Hash{}

const headSize = 8 + common.HashLength

// storedKinds are the kinds the history keeps records of.
var storedKinds = [...]Kind{Coin, Data, CoinMarkers, DataMarkers}

// RecordsFunc returns the records a canonical block appended, in the order it
// appended them: the leaves of both trees with their tree index, position and
// note, and the spent markers of both kinds as records of CoinMarkers and
// DataMarkers (see ApplyBlock). An error means the block's records cannot be
// known; the history then stops below the block.
type RecordsFunc func(header *types.Header) ([]Record, error)

// blockID is a block of a branch the history moves along.
type blockID struct {
	number uint64
	hash   common.Hash
}

func (h *History) readHead() (uint64, common.Hash, bool, error) {
	enc, err := rawdb.ReadGhostTreeBlock(h.db, headKey)
	if err != nil || enc == nil {
		return 0, common.Hash{}, false, err
	}
	if len(enc) != headSize {
		return 0, common.Hash{}, false, fmt.Errorf("%w: head of %d bytes", ErrCorruptHistory, len(enc))
	}
	return binary.BigEndian.Uint64(enc), common.BytesToHash(enc[8:]), true, nil
}

// writeHead stores the head with the markers that the history keeps the tag
// index (see ReadNoteBucket) and the spent-marker index, which serves the
// reorg and rebuild bookkeeping: it is written when a block is applied and
// read when a block is reverted.
func writeHead(w ethdb.KeyValueWriter, number uint64, hash common.Hash) error {
	enc := make([]byte, headSize)
	binary.BigEndian.PutUint64(enc, number)
	copy(enc[8:], hash[:])
	if err := rawdb.WriteGhostTreeTagged(w); err != nil {
		return err
	}
	if err := rawdb.WriteGhostTreeMarked(w); err != nil {
		return err
	}
	return rawdb.WriteGhostTreeBlock(w, headKey, enc)
}

// Sync makes the history hold the records of head's ancestry, and nothing
// else: it reverts, newest first, the blocks of the stored head's branch above
// the common ancestor and applies the incoming branch oldest first. Every
// write stores a complete prefix with its head. Consecutive blocks without
// records may share a write. A store without a head, or one that does not fit
// the stored headers, is cleared and built again from genesis. The headers
// of both branches must be in the database. If records fails for a block,
// Sync commits through its parent and returns the error, unless that write
// itself fails.
func (h *History) Sync(head *types.Header, records RecordsFunc) error {
	if err := h.p.pageable(); err != nil {
		return err
	}
	if head == nil || head.Number == nil || !head.Number.IsUint64() {
		return errors.New("tree history: no head header")
	}
	h.lock.Lock()
	defer h.lock.Unlock()
	defer h.clearCache()

	err := h.sync(head, records, false)
	if errors.Is(err, errStaleHistory) {
		err = h.sync(head, records, true)
	}
	return err
}

func (h *History) sync(head *types.Header, records RecordsFunc, rebuild bool) error {
	tip := blockID{head.Number.Uint64(), head.Hash()}
	var first uint64
	if !rebuild {
		number, hash, ok, err := h.readHead()
		switch {
		case err != nil:
			return fmt.Errorf("%w: %w", errStaleHistory, err)
		case !ok:
			return fmt.Errorf("%w: no head", errStaleHistory)
		}
		// A history built before the tag index has none: built again.
		if tagged, err := rawdb.ReadGhostTreeTagged(h.db); err != nil {
			return fmt.Errorf("%w: %w", errStaleHistory, err)
		} else if !tagged {
			return fmt.Errorf("%w: no tag index", errStaleHistory)
		}
		// So is one built before the spent-marker index.
		if marked, err := rawdb.ReadGhostTreeMarked(h.db); err != nil {
			return fmt.Errorf("%w: %w", errStaleHistory, err)
		} else if !marked {
			return fmt.Errorf("%w: no spent-marker index", errStaleHistory)
		}
		// And so is one whose records are not in the layout of this
		// version, such as one written before the note grew: no block can
		// be applied on it or reverted from it.
		if err := h.checkLayout(); err != nil {
			return fmt.Errorf("%w: %w", errStaleHistory, err)
		}
		old := blockID{number, hash}
		if old == tip {
			return nil
		}
		// Normal growth already supplies the link to the current head.
		// Still verify both stored headers, each just once.
		if tip.number > 0 && number == tip.number-1 && head.ParentHash == hash {
			if _, err := h.header(number, hash); err != nil {
				return fmt.Errorf("%w: %w", errStaleHistory, err)
			}
			return h.applyRange(tip.number, tip, records)
		}
		fork, err := h.commonAncestor(old, tip)
		if err != nil {
			return err
		}
		for old.number > fork {
			header, err := h.header(old.number, old.hash)
			if err != nil {
				return err
			}
			batch := h.db.NewBatch()
			if err := h.revertBlock(batch, old.hash); err != nil {
				return fmt.Errorf("%w: revert block %d: %w", errStaleHistory, old.number, err)
			}
			old = blockID{old.number - 1, header.ParentHash}
			if err := commitHead(batch, old); err != nil {
				return err
			}
		}
		if fork == tip.number {
			return nil
		}
		first = fork + 1
	} else if err := h.reset(); err != nil {
		return err
	}
	return h.applyRange(first, tip, records)
}

// header checks the requested link even when a local store supplied the bytes.
func (h *History) header(number uint64, hash common.Hash) (*types.Header, error) {
	header := rawdb.ReadHeader(h.db, hash, number)
	if header == nil || header.Number == nil || !header.Number.IsUint64() || header.Number.Uint64() != number || header.Hash() != hash {
		return nil, fmt.Errorf("tree history: header %d %x missing or inconsistent", number, hash)
	}
	return header, nil
}

// commonAncestor walks each branch with one cursor, without retaining a list
// for either one. A missing old branch can require a rebuild. A missing
// incoming link must not cause a reset of a readable history.
func (h *History) commonAncestor(old, cur blockID) (uint64, error) {
	for old != cur {
		if old.number >= cur.number {
			if old.number == 0 {
				return 0, fmt.Errorf("%w: branches with different genesis blocks", errStaleHistory)
			}
			header, err := h.header(old.number, old.hash)
			if err != nil {
				return 0, fmt.Errorf("%w: %w", errStaleHistory, err)
			}
			old = blockID{old.number - 1, header.ParentHash}
		} else {
			header, err := h.header(cur.number, cur.hash)
			if err != nil {
				return 0, err
			}
			cur = blockID{cur.number - 1, header.ParentHash}
		}
	}
	if _, err := h.header(old.number, old.hash); err != nil {
		return 0, fmt.Errorf("%w: %w", errStaleHistory, err)
	}
	return old.number, nil
}

// historyWindow bounds both the number of endpoints per level of a walk
// and the number of empty rollback entries committed with a single head.
const historyWindow = 256

// walk visits [first, tip] in ascending order using parent links alone.
// Split from the newest end, retaining only each subrange's last hash.
// The first range may be short. Each child's span (last minus first) is
// at most the parent's divided by 256, so at most eight levels store
// hashes for any uint64 height. Single-block updates need no split.
func (h *History) walk(first uint64, tip blockID, visit func(blockID) error) error {
	if first == tip.number {
		return visit(tip)
	}
	span := tip.number - first
	width := span/historyWindow + 1
	splits := int(span / width)
	var ends [historyWindow]common.Hash
	for i := splits; i > 0; i-- {
		ends[i] = tip.hash
		for j := uint64(0); j < width; j++ {
			header, err := h.header(tip.number, tip.hash)
			if err != nil {
				return err
			}
			tip = blockID{tip.number - 1, header.ParentHash}
		}
	}
	ends[0] = tip.hash
	for i := 0; i <= splits; i++ {
		if i != 0 {
			first = tip.number + 1
			tip.number += width
			tip.hash = ends[i]
		}
		if err := h.walk(first, tip, visit); err != nil {
			return err
		}
	}
	return nil
}

func commitHead(batch ethdb.Batch, tip blockID) error {
	if err := writeHead(batch, tip.number, tip.hash); err != nil {
		return err
	}
	return batch.Write()
}

// Empty blocks do not depend on earlier uncommitted records. Retain a
// rollback entry for each, then commit the group and its last head in one
// write. A block with records must read a committed prefix, as before.
func (h *History) applyRange(first uint64, tip blockID, records RecordsFunc) error {
	var pending ethdb.Batch
	var last blockID
	var count int
	var hints markerHints
	flush := func() error {
		if pending == nil {
			return nil
		}
		err := commitHead(pending, last)
		pending, count = nil, 0
		return err
	}
	err := h.walk(first, tip, func(b blockID) error {
		header, err := h.header(b.number, b.hash)
		if err != nil {
			return err
		}
		recs, err := records(header)
		if err != nil {
			// Preserve the prefix through the parent, unless its write failed.
			if writeErr := flush(); writeErr != nil {
				return writeErr
			}
			return fmt.Errorf("tree history: records of block %d %x: %w", b.number, b.hash, err)
		}
		if len(recs) == 0 {
			if pending == nil {
				pending = h.db.NewBatch()
			}
			if err := rawdb.WriteGhostTreeBlock(pending, b.hash, encodeBlock(b.number, nil)); err != nil {
				return err
			}
			last = b
			count++
			if count == historyWindow {
				return flush()
			}
			return nil
		}
		if err := flush(); err != nil {
			return err
		}
		batch := h.db.NewBatch()
		// Keep the previous search results local to this locked prefix.
		next := hints
		if err := h.applyBlock(batch, b.hash, b.number, recs, &next); err != nil {
			return fmt.Errorf("%w: apply block %d: %w", errStaleHistory, b.number, err)
		}
		if err := commitHead(batch, b); err != nil {
			return err
		}
		hints = next
		return nil
	})
	if err != nil {
		return err
	}
	return flush()
}

// checkLayout decodes the first record of every stored kind, which a history
// written in an older layout fails, as every record of it is in that layout.
func (h *History) checkLayout() error {
	for _, kind := range storedKinds {
		if _, err := h.read(slot{kind, 0, 0}); err != nil {
			return fmt.Errorf("%v tree 0 position 0: %w", kind, err)
		}
	}
	return nil
}

// reset removes the head, the markers of the tag and spent-marker indexes
// and every record, page root, tag key and spent-marker entry, whatever the
// layout of the records. Block entries stay behind, as no list of them is
// kept; applying a block replaces its entry.
func (h *History) reset() error {
	batch := h.db.NewBatch()
	if err := rawdb.DeleteGhostTreeBlock(batch, headKey); err != nil {
		return err
	}
	if err := rawdb.DeleteGhostTreeTagged(batch); err != nil {
		return err
	}
	if err := rawdb.DeleteGhostTreeMarked(batch); err != nil {
		return err
	}
	flush := func(force bool) error {
		if !force && batch.ValueSize() < ethdb.IdealBatchSize {
			return nil
		}
		if err := batch.Write(); err != nil {
			return err
		}
		batch.Reset()
		return nil
	}
	// The head goes first, so a reset cut short is done again.
	if err := flush(true); err != nil {
		return err
	}
	// Delete every leaf and page root by prefix iteration rather than
	// contiguous-prefix binary search so an interrupted reset leaves no
	// unreachable keys behind on restart.
	if err := rawdb.DeleteGhostTreeLeaves(h.db, batch, func() error { return flush(false) }); err != nil {
		return err
	}
	if err := rawdb.DeleteGhostTreePageRoots(h.db, batch, func() error { return flush(false) }); err != nil {
		return err
	}
	// Tag keys are removed by their own range, which also takes any left
	// without a record.
	if err := rawdb.DeleteGhostTreeTags(h.db, batch, func() error { return flush(false) }); err != nil {
		return err
	}
	// So are the entries of the spent-marker index.
	if err := rawdb.DeleteGhostTreeMarkers(h.db, batch, func() error { return flush(false) }); err != nil {
		return err
	}
	return flush(true)
}

// Unwind reverts the history's head block if its hash is hash, making its
// parent the head; for any other hash it does nothing. A node rewinding its
// chain calls it for each block it deletes, newest first, while the block's
// header is still stored.
func (h *History) Unwind(hash common.Hash) error {
	h.lock.Lock()
	defer h.lock.Unlock()

	number, head, ok, err := h.readHead()
	if err != nil || !ok || head != hash {
		return err
	}
	header, err := h.header(number, hash)
	if err != nil {
		return err
	}
	batch := h.db.NewBatch()
	if err := h.revertBlock(batch, hash); err != nil {
		return err
	}
	if number == 0 {
		err = rawdb.DeleteGhostTreeBlock(batch, headKey)
	} else {
		err = writeHead(batch, number-1, header.ParentHash)
	}
	if err != nil {
		return err
	}
	if err := batch.Write(); err != nil {
		return err
	}
	h.clearCache()
	return nil
}

// covers checks that the history holds the canonical anchor at number: its
// head is canonical, at or above the anchor, and the anchor is applied.
func (h *History) covers(anchor common.Hash, number uint64) error {
	_, err := h.coveredBlock(anchor, number)
	return err
}

// coveredSlots also returns the positions of the applied block, in the
// order they were appended. The caller holds the history lock.
func (h *History) coveredSlots(anchor common.Hash, number uint64) ([]slot, error) {
	b, err := h.coveredBlock(anchor, number)
	if err != nil {
		return nil, err
	}
	return decodeSlots(b), nil
}

// coveredBlock verifies coverage before any slot decoding. The caller
// holds the history lock.
func (h *History) coveredBlock(anchor common.Hash, number uint64) ([]byte, error) {
	headNumber, headHash, ok, err := h.readHead()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: no history head", ErrHistoryNotReady)
	}
	if headNumber < number {
		return nil, fmt.Errorf("%w: history at block %d, anchor at %d", ErrHistoryNotReady, headNumber, number)
	}
	if rawdb.ReadCanonicalHash(h.db, headNumber) != headHash {
		return nil, fmt.Errorf("%w: history head %d %x not canonical", ErrHistoryNotReady, headNumber, headHash)
	}
	enc, err := rawdb.ReadGhostTreeBlock(h.db, anchor)
	if err != nil {
		return nil, err
	}
	if enc == nil {
		return nil, fmt.Errorf("%w: anchor %x not applied", ErrHistoryNotReady, anchor)
	}
	applied, slots, err := blockFrame(enc)
	if err != nil {
		return nil, err
	}
	if applied != number {
		return nil, fmt.Errorf("%w: anchor %x applied at %d", ErrCorruptHistory, anchor, applied)
	}
	return slots, nil
}
