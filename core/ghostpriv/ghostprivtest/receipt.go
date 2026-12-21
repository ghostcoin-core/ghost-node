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

//go:build cgo && (ghostrelease || ghostproofs) && (linux || darwin)

package ghostprivtest

import (
	"bytes"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb/memorydb"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/ethereum/go-ethereum/triedb"
)

// VerifyProof resolves nodes by their content hash. Check each lookup
// explicitly, so the only trusted inputs here are the header and position.
type byDigest struct{ *memorydb.Database }

func (p byDigest) Get(key []byte) ([]byte, error) {
	raw, err := p.Database.Get(key)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(crypto.Keccak256(raw), key) {
		return nil, fmt.Errorf("proof node differs from its requested hash")
	}
	return raw, nil
}

// included rebuilds a single synthetic block's trie. Only its proof nodes
// and the supplied header root are made available to VerifyProof.
func included(root common.Hash, list types.DerivableList, position int) ([]byte, error) {
	if position < 0 || position >= list.Len() {
		return nil, fmt.Errorf("no item at position %d", position)
	}
	disk := rawdb.NewMemoryDatabase()
	defer disk.Close()
	db := triedb.NewDatabase(disk, nil)
	defer db.Close()
	data := trie.NewEmpty(db)
	for i := 0; i < list.Len(); i++ {
		var encoded bytes.Buffer
		list.EncodeIndex(i, &encoded)
		if encoded.Len() == 0 {
			return nil, fmt.Errorf("empty item at position %d", i)
		}
		if err := data.Update(rlp.AppendUint64(nil, uint64(i)), encoded.Bytes()); err != nil {
			return nil, err
		}
	}
	if data.Hash() != root {
		return nil, fmt.Errorf("block items do not reproduce the header root")
	}
	proof := byDigest{memorydb.New()}
	defer proof.Close()
	key := rlp.AppendUint64(nil, uint64(position))
	if err := data.Prove(key, proof); err != nil {
		return nil, err
	}
	value, err := trie.VerifyProof(root, key, proof)
	if err != nil {
		return nil, err
	}
	if len(value) == 0 {
		return nil, fmt.Errorf("missing item in proof at %d", position)
	}
	missing := rlp.AppendUint64(nil, uint64(list.Len()))
	if other, _ := trie.VerifyProof(root, missing, proof); len(other) != 0 {
		return nil, fmt.Errorf("unexpected item beyond the end")
	}
	return value, nil
}

// ReceiptAt authenticates the transaction and its receipt at the same
// position. The transaction hash attached by the database is not encoded
// in the receipt trie. The test supplies the selected block's header.
func ReceiptAt(t interface {
	Helper()
	Fatalf(string, ...any)
}, block *types.Block, receipts types.Receipts, position int) *types.Receipt {
	t.Helper()
	txs := block.Transactions()
	if len(txs) != len(receipts) {
		t.Fatalf("transaction and receipt counts differ")
	}
	raw, err := included(block.TxHash(), txs, position)
	if err != nil {
		t.Fatalf("transaction inclusion at %d: %v", position, err)
	}
	var tx types.Transaction
	if err := tx.UnmarshalBinary(raw); err != nil || tx.Hash() != txs[position].Hash() {
		t.Fatalf("transaction mismatch at %d (%v)", position, err)
	}
	raw, err = included(block.ReceiptHash(), receipts, position)
	if err != nil {
		t.Fatalf("receipt inclusion at %d: %v", position, err)
	}
	var receipt types.Receipt
	if err := receipt.UnmarshalBinary(raw); err != nil {
		t.Fatalf("receipt decoding at %d: %v", position, err)
	}
	if receipt.Type != tx.Type() || receipt.Status != types.ReceiptStatusSuccessful ||
		receipts[position].TxHash != tx.Hash() || receipts[position].TransactionIndex != uint(position) {
		t.Fatalf("receipt status, type or database metadata differs at %d", position)
	}
	return &receipt
}
