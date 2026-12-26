// Copyright 2026 The Ghost Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

package era

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
)

type positionFile struct {
	*bytes.Reader
	closes int
}

func (f *positionFile) Close() error {
	f.closes++
	return nil
}

func positionArchive(t *testing.T, first uint64, count int) []byte {
	t.Helper()
	var buf bytes.Buffer
	b := NewBuilder(&buf)
	for i := 0; i < count; i++ {
		header := &types.Header{
			Number: new(big.Int).SetUint64(first + uint64(i)), Difficulty: big.NewInt(1),
		}
		block := types.NewBlockWithHeader(header)
		if err := b.Add(block, nil, big.NewInt(int64(100+i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.Finalize(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestEraLastHeight(t *testing.T) {
	const last = math.MaxUint64
	for _, tt := range []struct {
		start uint64
		count int
	}{
		{0, 1}, {21, 2}, {last - 1, 1}, {last - 2, 3}, {last, 1},
	} {
		t.Run(fmt.Sprintf("%d-%d", tt.start, tt.count), func(t *testing.T) {
			buf := positionArchive(t, tt.start, tt.count)
			e, err := From(&positionFile{Reader: bytes.NewReader(buf)})
			if err != nil {
				t.Fatal(err)
			}
			if e.Start() != tt.start || e.Count() != uint64(tt.count) {
				t.Fatal("wrong metadata")
			}
			t.Run("single", func(t *testing.T) {
				for i := 0; i < tt.count; i++ {
					n := tt.start + uint64(i)
					got, err := e.GetBlockByNumber(n)
					if err != nil || got.NumberU64() != n {
						t.Fatalf("missing block %d: %v", n, err)
					}
				}
				// Outside both ends, including a wrapped zero after the final height.
				for _, n := range []uint64{tt.start - 1, tt.start + uint64(tt.count)} {
					if b, err := e.GetBlockByNumber(n); err == nil || err.Error() != "out-of-bounds" || b != nil {
						t.Fatalf("outside block %d returned %v, %v", n, b, err)
					}
				}
				td, err := e.InitialTD()
				if err != nil || td.Uint64() != 99 {
					t.Fatalf("initial difficulty: %v", err)
				}
			})
			t.Run("raw", func(t *testing.T) {
				it, err := NewRawIterator(e)
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; i < tt.count; i++ {
					n := tt.start + uint64(i)
					if !it.Next() || it.Error() != nil || it.Number() != n {
						t.Fatalf("missing raw block %d: %v", n, it.Error())
					}
					var h types.Header
					if err := rlp.Decode(it.Header, &h); err != nil || h.Number.Uint64() != n {
						t.Fatalf("header %d: %v", n, err)
					}
				}
				if it.Next() || it.Next() || it.Error() != nil || it.Header != nil || it.Number() != tt.start+uint64(tt.count-1) {
					t.Fatal("raw iterator did not stop cleanly")
				}
			})
			t.Run("decoded", func(t *testing.T) {
				it, err := NewIterator(e)
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; i < tt.count; i++ {
					n := tt.start + uint64(i)
					if !it.Next() || it.Error() != nil || it.Number() != n {
						t.Fatalf("missing decoded block %d: %v", n, it.Error())
					}
					block, rs, err := it.BlockAndReceipts()
					if err != nil || block.NumberU64() != n || len(rs) != 0 {
						t.Fatalf("record %d: %v", n, err)
					}
					td, err := it.TotalDifficulty()
					if err != nil || td.Uint64() != uint64(100+i) {
						t.Fatalf("difficulty %d: %v", n, err)
					}
				}
				if it.Next() || it.Next() || it.Error() != nil || it.Number() != tt.start+uint64(tt.count-1) {
					t.Fatal("decoded iterator did not stop cleanly")
				}
			})
		})
	}
}

func TestEraIndexCapacity(t *testing.T) {
	first := uint64(math.MaxUint64) - uint64(MaxEra1Size-1)
	buf := positionArchive(t, first, MaxEra1Size)
	e, err := From(&positionFile{Reader: bytes.NewReader(buf)})
	if err != nil {
		t.Fatal(err)
	}
	if e.Start() != first || e.Count() != uint64(MaxEra1Size) {
		t.Fatal("wrong maximum interval")
	}
	for _, n := range []uint64{first, math.MaxUint64} {
		b, err := e.GetBlockByNumber(n)
		if err != nil || b.NumberU64() != n {
			t.Fatalf("missing block %d: %v", n, err)
		}
	}
}

func TestEraMetadataBounds(t *testing.T) {
	const last = math.MaxUint64
	original := positionArchive(t, last-1, 2)
	check := func(buf []byte) {
		t.Helper()
		if e, err := From(&positionFile{Reader: bytes.NewReader(buf)}); err == nil || e != nil {
			t.Fatal("accepted an impossible interval")
		}
	}
	for _, count := range []uint64{0, uint64(MaxEra1Size) + 1, last} {
		buf := bytes.Clone(original)
		binary.LittleEndian.PutUint64(buf[len(buf)-8:], count)
		check(buf)
	}
	bad := bytes.Clone(original)
	binary.LittleEndian.PutUint64(bad[len(bad)-32:], last)
	check(bad)
	for _, n := range []int{0, 7, 23, 24, 39} {
		if e, err := From(&positionFile{Reader: bytes.NewReader(original[len(original)-n:])}); e != nil || err != io.ErrUnexpectedEOF {
			t.Fatalf("short index of %d bytes: %v", n, err)
		}
	}
	e, err := From(&iteratorFile{Reader: bytes.NewReader(original), failAt: int64(len(original) - 16)})
	if err != nil {
		t.Fatal(err)
	}
	if b, err := e.GetBlockByNumber(last); b != nil || err != io.ErrClosedPipe {
		t.Fatalf("index read at last height: %v", err)
	}
	if b, err := e.GetBlockByNumber(last); err != nil || b.NumberU64() != last {
		t.Fatalf("index read retry: %v", err)
	}
	for _, at := range []int{len(original) - 8, len(original) - 32} {
		if e, err := From(&iteratorFile{Reader: bytes.NewReader(original), failAt: int64(at)}); e != nil || err != io.ErrClosedPipe {
			t.Fatalf("metadata read at %d: %v", at, err)
		}
	}
}

func TestEraRelativeOffsets(t *testing.T) {
	original := positionArchive(t, 2, 1)
	base := int64(len(original)) - 32
	// The offset guard only promises space for a complete header.
	for _, rel := range []int64{-base, -8} {
		buf := bytes.Clone(original)
		binary.LittleEndian.PutUint64(buf[base+16:], uint64(rel))
		e, err := From(&positionFile{Reader: bytes.NewReader(buf)})
		if err != nil {
			t.Fatal(err)
		}
		if off, err := e.readOffset(2); err != nil || off != base+rel {
			t.Fatalf("boundary offset %d returned %d, %v", rel, off, err)
		}
	}
	for _, rel := range []int64{-base - 1, -7, 0, 1, math.MinInt64, math.MaxInt64} {
		buf := bytes.Clone(original)
		binary.LittleEndian.PutUint64(buf[base+16:], uint64(rel))
		e, err := From(&positionFile{Reader: bytes.NewReader(buf)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.readOffset(2); err == nil {
			t.Fatalf("accepted relative offset %d", rel)
		}
		it, err := NewRawIterator(e)
		if err != nil {
			t.Fatal(err)
		}
		if it.Next() || it.Error() == nil || it.Header != nil || it.Number() != 1 {
			t.Fatalf("invalid offset %d advanced the iterator", rel)
		}
	}
}

func TestEraFileOwnership(t *testing.T) {
	bad := []byte{1}
	good := positionArchive(t, math.MaxUint64, 1)
	for _, open := range []struct {
		name    string
		fn      func(ReadAtSeekCloser) (*Era, error)
		onError int
	}{
		{"borrowed", From, 0},
		{"owned", openOwned, 1},
	} {
		f := &positionFile{Reader: bytes.NewReader(bad)}
		if e, err := open.fn(f); e != nil || err != io.ErrUnexpectedEOF || f.closes != open.onError {
			t.Fatalf("%s error: closes %d, err %v", open.name, f.closes, err)
		}
		f = &positionFile{Reader: bytes.NewReader(good)}
		e, err := open.fn(f)
		if err != nil || f.closes != 0 {
			t.Fatalf("%s success: closes %d, err %v", open.name, f.closes, err)
		}
		if err := e.Close(); err != nil || f.closes != 1 {
			t.Fatalf("%s close: %v, count %d", open.name, err, f.closes)
		}
	}
	path := filepath.Join(t.TempDir(), "test.era1")
	if err := os.WriteFile(path, bad, 0600); err != nil {
		t.Fatal(err)
	}
	if e, err := Open(path); e != nil || err != io.ErrUnexpectedEOF {
		t.Fatalf("Open error: %v", err)
	}
	if err := os.WriteFile(path, good, 0600); err != nil {
		t.Fatal(err)
	}
	e, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if e.Start() != math.MaxUint64 {
		t.Fatal("wrong last height")
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
}
