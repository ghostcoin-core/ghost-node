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
	"errors"
	"fmt"
	"math/bits"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
)

// A note bucket is the leaves of one tree, as of an anchor, whose note
// starts with a tag in one bit prefix. The tag is the first TagBytes bytes
// of the note (its nonce), read as a big-endian number; the node never
// derives one, it only reads those bytes. A wallet that knows its tags reads
// its buckets instead of every page. The number of prefix bits is fixed by
// the tree's leaf count at the anchor (BucketBits), so that every bucket
// holds about the same number of notes whatever a wallet asks for.

const (
	// TagBytes is the length of a note's lookup tag.
	TagBytes = rawdb.GhostTreeTagBytes

	// MaxBucketBits is the most prefix bits a bucket has: the whole tag.
	MaxBucketBits = 8 * TagBytes

	// MinBucketNotes is the number of notes a bucket holds at least once a
	// tree has that many.
	MinBucketNotes = 4096

	// MaxBucketEntries is the most entries one read of a bucket returns
	// (ReadNoteBucketPage): twice MinBucketNotes, the size below which a
	// bucket of the m rule falls, so an honest bucket nearly always comes in
	// one read. A larger bucket is read in pages of this many.
	MaxBucketEntries = 2 * MinBucketNotes

	// MaxBucketScan is the most keys of the tag index one read of a bucket
	// visits, in every level together. A committer picks the tag of a note,
	// so a bucket can be made far larger than the m rule's; one past this
	// is refused (ErrBucketTooLarge) and a wallet reads the pages instead.
	MaxBucketScan = 1 << 18
)

var (
	// ErrBucketBits is returned for prefix bits other than those of the
	// tree's leaf count at the anchor.
	ErrBucketBits = errors.New("bucket bits do not match the tree")

	// ErrBucketPrefix is returned for a prefix wider than its bits.
	ErrBucketPrefix = errors.New("bucket prefix beyond its bits")

	// ErrBucketTooLarge is returned for a bucket whose tag index range holds
	// more than MaxBucketScan keys.
	ErrBucketTooLarge = errors.New("bucket too large to serve; read the pages")
)

// bucketScan is MaxBucketScan, lowered by tests.
var bucketScan = MaxBucketScan

// BucketBits returns the prefix bits of the buckets of a tree of count
// leaves: floor(log2(count / 4096)), clamped to 0 to 24.
func BucketBits(count uint64) uint32 {
	q := count / MinBucketNotes
	if q == 0 {
		return 0
	}
	return min(uint32(bits.Len64(q)-1), MaxBucketBits)
}

// BucketEntry is one leaf of a bucket at its position.
type BucketEntry struct {
	Position uint32
	PageEntry
}

// NoteBucket is the leaves of a bucket, or of one page of it, in increasing
// position order. More reports leaves of the bucket past the last entry; the
// next page starts at position Next.
type NoteBucket struct {
	Entries []BucketEntry
	More    bool
	Next    uint32
}

// tagLevel is the level of the tag index a position is kept in: the bucket
// bits of the tree once the position is filled. A tree whose bucket bits are
// m has its positions in levels 0 to m, and level m ends below twice its
// leaf count (below 8,192 for m = 0), so a read as of an anchor visits no
// later level and at most about as many positions past the anchor as before
// it, however far the tree has grown since.
func tagLevel(position uint32) uint8 {
	return uint8(BucketBits(uint64(position) + 1))
}

// noteTag returns the tag a note starts with.
func noteTag(note *[NoteBytes]byte) (tag [TagBytes]byte) {
	copy(tag[:], note[:TagBytes])
	return tag
}

// tagNumber is a tag as a big-endian number.
func tagNumber(tag [TagBytes]byte) uint32 {
	return uint32(tag[0])<<16 | uint32(tag[1])<<8 | uint32(tag[2])
}

// bucketOf returns the prefix of a tag with the given bits.
func bucketOf(tag uint32, bits uint32) uint32 {
	return tag >> (MaxBucketBits - bits)
}

// tagRange returns the first and last tag of a bucket.
func tagRange(bits, prefix uint32) (first, last uint32) {
	shift := MaxBucketBits - bits
	return prefix << shift, (prefix+1)<<shift - 1
}

// ReadNoteBucket returns the leaves of tree treeIndex of a kind (Coin or
// Data) as of the anchor block whose note's tag starts with the bits-bit
// prefix, each with its position, leaf, note and salt, in position order: the
// whole bucket, as ReadNoteBucketPage with no limit on the entries. It is for
// readers inside the node; the RPC reads a bucket in pages.
func ReadNoteBucket(h *History, kind Kind, treeIndex uint64, bits uint32, prefix uint32, anchor common.Hash) (*NoteBucket, error) {
	return ReadNoteBucketPage(h, kind, treeIndex, bits, prefix, anchor, 0, 0)
}

// ReadNoteBucketPage returns the leaves of tree treeIndex of a kind (Coin or
// Data) as of the anchor block whose note's tag starts with the bits-bit
// prefix and whose position is start or later, each with its position, leaf,
// note and salt, in position order, at most limit of them (no limit for 0).
// When the bucket holds more past the last one returned, More is set and
// Next is the start of the next page. It refuses bits other than BucketBits
// of the tree's leaf count at the anchor and a prefix of 2^bits or more, and
// a bucket whose tag index range holds more than MaxBucketScan keys
// (ErrBucketTooLarge). The anchor must be canonical and applied to the
// history, and a tree index other than 0 must have a leaf at it. The bucket
// is not checked against a header root.
func ReadNoteBucketPage(h *History, kind Kind, treeIndex uint64, bits uint32, prefix uint32, anchor common.Hash, start uint32, limit int) (*NoteBucket, error) {
	if !kind.valid() {
		return nil, ErrUnknownKind
	}
	if bits > MaxBucketBits {
		return nil, fmt.Errorf("%w: %d bits, at most %d", ErrBucketBits, bits, MaxBucketBits)
	}
	if uint64(prefix) >= uint64(1)<<bits {
		return nil, fmt.Errorf("%w: prefix %#x of %d bits", ErrBucketPrefix, prefix, bits)
	}
	if err := h.p.pageable(); err != nil {
		return nil, err
	}
	h.lock.RLock()
	defer h.lock.RUnlock()

	number, _, err := h.canonicalHeader(anchor)
	if err != nil {
		return nil, err
	}
	if err := h.tagged(anchor, number); err != nil {
		return nil, err
	}
	count, err := h.countAt(kind, treeIndex, number)
	if err != nil {
		return nil, err
	}
	if count == 0 && treeIndex > 0 {
		return nil, fmt.Errorf("%w: %v tree %d at block %d", ErrNoTree, kind, treeIndex, number)
	}
	if want := BucketBits(count); bits != want {
		return nil, fmt.Errorf("%w: %d bits, %v tree %d of %d leaves at block %d has %d", ErrBucketBits, bits, kind, treeIndex, count, number, want)
	}
	out := &NoteBucket{Entries: []BucketEntry{}}
	if count == 0 || uint64(start) >= count {
		return out, nil
	}
	// The positions below count are in levels 0 to bits; no later level is
	// read, and the positions past the anchor in level bits are passed over.
	// Every key of the range is visited, at most MaxBucketScan in all, and
	// only the positions from start on are kept.
	first, last := tagRange(bits, prefix)
	var positions []uint32
	keep := func(t rawdb.GhostTreeTagged) {
		if t.Position >= start {
			positions = append(positions, t.Position)
		}
	}
	scan := bucketScan
	for level := uint32(0); level <= bits; level++ {
		read, err := rawdb.ScanGhostTreeTagRange(h.db, uint8(kind), uint8(level), treeIndex, first, last, count, scan, keep)
		if errors.Is(err, rawdb.ErrGhostTreeTagScan) {
			return nil, fmt.Errorf("%w: %v tree %d bucket %#x of %d bits holds more than %d index keys", ErrBucketTooLarge, kind, treeIndex, prefix, bits, MaxBucketScan)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCorruptHistory, err)
		}
		scan -= read
	}
	slices.Sort(positions)
	if limit > 0 && len(positions) > limit {
		out.More, out.Next = true, positions[limit-1]+1
		positions = positions[:limit]
	}

	out.Entries = make([]BucketEntry, 0, len(positions))
	var reader *rawdb.GhostTreeLeafRange
	var next uint64
	if denseBucket(positions) {
		reader, err = rawdb.OpenGhostTreeLeafRange(h.db, uint8(kind), treeIndex, positions[0])
		if err != nil {
			return nil, err
		}
		if reader != nil {
			next = uint64(positions[0])
			defer reader.Release()
		}
	}
	for _, pos := range positions {
		var enc []byte
		if reader != nil {
			enc, err = nextBucketLeaf(reader, next, pos)
			if err != nil {
				return nil, err
			}
			if enc == nil {
				reader.Release()
				reader = nil
			} else {
				next = uint64(pos) + 1
			}
		}
		var rec stored
		if enc == nil {
			rec, err = h.mustRead(slot{kind, treeIndex, pos})
		} else {
			rec, err = storedValue(enc)
		}
		if err != nil {
			return nil, err
		}
		if t := tagNumber(noteTag(&rec.note)); t < first || t > last {
			return nil, fmt.Errorf("%w: %v tree %d position %d indexed under another tag", ErrCorruptHistory, kind, treeIndex, pos)
		}
		out.Entries = append(out.Entries, BucketEntry{Position: pos, PageEntry: PageEntry{Leaf: rec.leaf, Note: rec.note, Salt: rec.salt}})
	}
	return out, nil
}

// denseBucket permits an ordered scan over sorted positions only for
// bounded runs with at least one requested leaf per four keys on average.
func denseBucket(positions []uint32) bool {
	if len(positions) < minLeafScan {
		return false
	}
	span := uint64(positions[len(positions)-1]) + 1 - uint64(positions[0])
	return span <= 2*MaxBucketEntries && span <= 4*uint64(len(positions))
}

// nextBucketLeaf skips intervening leaves. A failed skip or a duplicate
// position requests point reads starting at pos. Only the requested
// position's read error belongs to this bucket.
func nextBucketLeaf(reader *rawdb.GhostTreeLeafRange, next uint64, pos uint32) ([]byte, error) {
	for ; next < uint64(pos); next++ {
		if data, err := reader.Next(uint32(next)); err != nil || data == nil {
			return nil, nil
		}
	}
	if next != uint64(pos) {
		return nil, nil
	}
	return reader.Next(pos)
}

// tagged checks that the history covers the canonical anchor at number and
// keeps the tag index: its head is canonical and at or above the anchor,
// the anchor is applied, and the tag-index marker is present.
func (h *History) tagged(anchor common.Hash, number uint64) error {
	if err := h.covers(anchor, number); err != nil {
		return err
	}
	if tagged, err := rawdb.ReadGhostTreeTagged(h.db); err != nil {
		return err
	} else if !tagged {
		return fmt.Errorf("%w: history without the tag index", ErrHistoryNotReady)
	}
	return nil
}
