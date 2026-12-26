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
	"fmt"
	"io"
	"math/big"
	"math/rand"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

type iteratorFile struct {
	*bytes.Reader
	failAt int64
}

func (f *iteratorFile) Close() error { return nil }
func (f *iteratorFile) ReadAt(p []byte, off int64) (int, error) {
	if off == f.failAt {
		f.failAt = -1
		return 0, io.ErrClosedPipe
	}
	return f.Reader.ReadAt(p, off)
}

// Synthetic account transactions exercise the archive codec only.
// Authorization fields have the right lengths and contain test bytes.
func iteratorArchive(t testing.TB, n, width int) (*Era, types.Blocks, []types.Receipts) {
	t.Helper()
	var buf bytes.Buffer
	writer := NewBuilder(&buf)
	// Fixed test data avoids unrealistically compressible repeated fields.
	rng := rand.New(rand.NewSource(1))
	field := func(n int) []byte {
		b := make([]byte, n)
		rng.Read(b)
		return b
	}
	blocks := make(types.Blocks, n)
	groups := make([]types.Receipts, n)
	var parent common.Hash
	for i := range blocks {
		h := &types.Header{
			Number: big.NewInt(int64(i + 100)), Difficulty: big.NewInt(1), ParentHash: parent,
			Time: uint64(1000 + i), GasLimit: 30_000_000,
		}
		var txs types.Transactions
		for j := 0; j < width; j++ {
			tag := byte(i + j + 1)
			tx := types.NewTx(&types.GhostAccountTx{
				ChainID: big.NewInt(1), Nonce: uint64(i*width + j),
				GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(2), Gas: 200_000,
				To: &common.Address{tag}, Value: big.NewInt(3), Data: []byte{tag, byte(i)},
				Scheme:    types.GhostScheme(types.GhostSchemeMLDSA44),
				PublicKey: field(types.GhostMLDSA44PublicKeySize),
				Signature: field(types.GhostMLDSA44SignatureSize),
			})
			txs = append(txs, tx)
			h.GasUsed += 100_000
			groups[i] = append(groups[i], &types.Receipt{
				Type: tx.Type(), Status: types.ReceiptStatusSuccessful, CumulativeGasUsed: h.GasUsed,
				Logs: []*types.Log{{Address: common.Address{tag}, Data: field(64)}},
			})
		}
		blocks[i] = types.NewBlock(h, txs, nil, groups[i], trie.NewStackTrie(nil))
		parent = blocks[i].Hash()
		if err := writer.Add(blocks[i], groups[i], big.NewInt(int64(500+i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := writer.Finalize(); err != nil {
		t.Fatal(err)
	}
	e, err := From(&iteratorFile{Reader: bytes.NewReader(buf.Bytes()), failAt: -1})
	if err != nil {
		t.Fatal(err)
	}
	return e, blocks, groups
}

func iteratorBytes(t *testing.T, x any) []byte {
	t.Helper()
	blob, err := rlp.EncodeToBytes(x)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func TestIteratorDecodedEntries(t *testing.T) {
	// The large body spans multiple compressed chunks.
	for _, width := range []int{0, 1, 20} {
		e, blocks, groups := iteratorArchive(t, 5, width)
		it, err := NewIterator(e)
		if err != nil {
			t.Fatal(err)
		}
		var held *types.Block
		var retained types.Receipts
		for i, block := range blocks {
			if !it.Next() || it.Error() != nil || it.Number() != block.NumberU64() {
				t.Fatalf("entry %d: %v", i, it.Error())
			}
			switch i {
			case 0, 4:
				got, rs, err := it.BlockAndReceipts()
				if err != nil || !bytes.Equal(iteratorBytes(t, got), iteratorBytes(t, block)) ||
					!bytes.Equal(iteratorBytes(t, rs), iteratorBytes(t, groups[i])) {
					t.Fatalf("entry %d: %v", i, err)
				}
				td, err := it.TotalDifficulty()
				if err != nil || td.Cmp(big.NewInt(int64(500+i))) != 0 {
					t.Fatalf("entry %d difficulty: %v", i, err)
				}
				if i == 0 {
					held, retained = got, rs
				}
			case 1:
				// Leave header, body, and total difficulty entirely unread.
				got, err := it.Receipts()
				if err != nil || !bytes.Equal(iteratorBytes(t, got), iteratorBytes(t, groups[i])) {
					t.Fatalf("receipts: %v", err)
				}
			case 2:
				// Skip all readers.
			case 3:
				got, err := it.Block()
				if err != nil || !bytes.Equal(iteratorBytes(t, got), iteratorBytes(t, block)) {
					t.Fatalf("block: %v", err)
				}
			}
		}
		if it.Next() || it.Error() != nil || it.inner.Header != nil || it.inner.Body != nil || it.inner.Receipts != nil || it.inner.TotalDifficulty != nil {
			t.Fatal("reader survived exhaustion")
		}
		if !bytes.Equal(iteratorBytes(t, held), iteratorBytes(t, blocks[0])) || !bytes.Equal(iteratorBytes(t, retained), iteratorBytes(t, groups[0])) {
			t.Fatal("a later read changed returned data")
		}
	}
}

func TestIteratorResetsPrivateStreams(t *testing.T) {
	e, blocks, groups := iteratorArchive(t, 2, 1)
	it, err := NewIterator(e)
	if err != nil || !it.Next() || it.Error() != nil {
		t.Fatalf("first entry: %v", err)
	}
	streams := func() [3]io.Reader {
		return [3]io.Reader{it.inner.Header, it.inner.Body, it.inner.Receipts}
	}
	first := streams()
	// Leave buffered data in all three decoders.
	for _, reader := range first {
		if _, err := io.ReadFull(reader, make([]byte, 7)); err != nil {
			t.Fatal(err)
		}
	}
	if !it.Next() || it.Error() != nil || streams() != first {
		t.Fatal("private readers were replaced")
	}
	got, rs, err := it.BlockAndReceipts()
	if err != nil || !bytes.Equal(iteratorBytes(t, got), iteratorBytes(t, blocks[1])) ||
		!bytes.Equal(iteratorBytes(t, rs), iteratorBytes(t, groups[1])) {
		t.Fatalf("read after reset: %v", err)
	}
}

func TestRawIteratorRetainedStreams(t *testing.T) {
	e, blocks, groups := iteratorArchive(t, 2, 20)
	it, err := NewRawIterator(e)
	if err != nil || !it.Next() || it.Error() != nil {
		t.Fatalf("first entry: %v", err)
	}
	streams := []io.Reader{it.Header, it.Body, it.Receipts, it.TotalDifficulty}
	td := bigToBytes32(big.NewInt(500))
	expected := [][]byte{iteratorBytes(t, blocks[0].Header()), iteratorBytes(t, blocks[0].Body()), iteratorBytes(t, groups[0]), td[:]}
	first := make([]byte, len(streams))
	for i, r := range streams {
		if _, err := io.ReadFull(r, first[i:i+1]); err != nil {
			t.Fatal(err)
		}
	}
	if !it.Next() || it.Error() != nil {
		t.Fatal("missing second entry")
	}
	for i, r := range streams {
		tail, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(append([]byte{first[i]}, tail...), expected[i]) {
			t.Fatalf("retained reader %d: %v", i, err)
		}
	}
	got, err := io.ReadAll(it.Body)
	if err != nil || !bytes.Equal(got, iteratorBytes(t, blocks[1].Body())) {
		t.Fatalf("second body: %v", err)
	}
}

func TestIteratorReadRetry(t *testing.T) {
	e, blocks, groups := iteratorArchive(t, 2, 1)
	off, err := e.readOffset(e.Start() + 1)
	if err != nil {
		t.Fatal(err)
	}
	// Last eight bytes are the count. The preceding word is the final index.
	offsets := []int64{e.m.length - 16, off}
	for i := 0; i < 3; i++ {
		n, err := e.s.LengthAt(off)
		if err != nil {
			t.Fatal(err)
		}
		off += n
		offsets = append(offsets, off)
	}
	for i, at := range offsets {
		it, err := NewIterator(e)
		if err != nil || !it.Next() || it.Error() != nil {
			t.Fatalf("first entry: %v", err)
		}
		e.f.(*iteratorFile).failAt = at
		if it.Next() != (i != 0) || it.Error() != io.ErrClosedPipe || it.Number() != e.Start() {
			t.Fatalf("read %d: %v", i, it.Error())
		}
		if it.inner.Header != nil || it.inner.Body != nil || it.inner.Receipts != nil || it.inner.TotalDifficulty != nil {
			t.Fatalf("read %d kept partial values", i)
		}
		if !it.Next() || it.Error() != nil || it.Number() != e.Start()+1 {
			t.Fatalf("retry %d: %v", i, it.Error())
		}
		got, rs, err := it.BlockAndReceipts()
		if err != nil || !bytes.Equal(iteratorBytes(t, got), iteratorBytes(t, blocks[1])) ||
			!bytes.Equal(iteratorBytes(t, rs), iteratorBytes(t, groups[1])) {
			t.Fatalf("retry %d result: %v", i, err)
		}
	}
}

func BenchmarkIteratorDecode(b *testing.B) {
	for _, tc := range []struct{ n, width int }{
		{1, 0}, {16, 0}, {512, 0}, {128, 1}, {128, 8}, {2048, 0},
	} {
		b.Run(fmt.Sprintf("blocks%d_tx%d", tc.n, tc.width), func(b *testing.B) {
			e, _, _ := iteratorArchive(b, tc.n, tc.width)
			b.ReportAllocs()
			for b.Loop() {
				it, err := NewIterator(e)
				if err != nil {
					b.Fatal(err)
				}
				seen := 0
				for it.Next() {
					if err := it.Error(); err != nil {
						b.Fatal(err)
					}
					block, receipts, err := it.BlockAndReceipts()
					if err != nil || len(block.Transactions()) != tc.width || len(receipts) != tc.width || block.NumberU64() != it.Number() {
						b.Fatalf("entry %d: %v", seen, err)
					}
					td, err := it.TotalDifficulty()
					if err != nil || td.Uint64() != uint64(500+seen) {
						b.Fatalf("difficulty: %v", err)
					}
					seen++
				}
				if seen != tc.n || it.Error() != nil {
					b.Fatalf("read %d: %v", seen, it.Error())
				}
			}
		})
	}
}
