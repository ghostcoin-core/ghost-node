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

package core

import (
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
)

type treeRecordReads struct {
	ethdb.Database
	views int
}

func (db *treeRecordReads) ReadAncients(fn func(ethdb.AncientReaderOp) error) error {
	db.views++
	return db.Database.ReadAncients(fn)
}

func TestStoredTreeRecords(t *testing.T) {
	db := &treeRecordReads{Database: rawdb.NewMemoryDatabase()}
	defer db.Close()
	chain := &BlockChain{db: db}
	header := &types.Header{Number: big.NewInt(7), Difficulty: big.NewInt(1)}
	hash := header.Hash()
	check := func(views int, want []ghosttree.Record, message string) {
		t.Helper()
		db.views = 0
		got, err := chain.treeRecords(header)
		if db.views != views || !reflect.DeepEqual(got, want) || err == nil && message != "" || err != nil && err.Error() != message {
			t.Fatalf("got %d views, %d records, %v, want %d views, %d records, %q", db.views, len(got), err, views, len(want), message)
		}
	}
	check(1, nil, "body of block 7 missing")
	// An empty transaction list with malformed uncles still fails body decoding.
	rawdb.WriteBodyRLP(db, hash, 7, []byte{0xc2, 0xc0, 0x80})
	check(1, nil, "body of block 7 missing")
	rawdb.WriteBody(db, hash, 7, &types.Body{})
	check(1, nil, "")
	coin := ghosttree.TreeAccount(ghosttree.Coin)
	tx := types.NewTransaction(0, coin, big.NewInt(1), 230000, big.NewInt(1), nil)
	body := &types.Body{Transactions: []*types.Transaction{tx, tx}}
	rawdb.WriteBody(db, hash, 7, body)
	check(2, nil, "0 receipts for 2 transactions in block 7")
	valid := &types.Receipt{Status: types.ReceiptStatusSuccessful, Logs: []*types.Log{
		{Address: coin, Topics: []common.Hash{ghosttree.K(ghostpriv.TagCommitReceipt)}, Data: make([]byte, 72+ghostpriv.NoteSize+ghostpriv.SaltSize)},
	}}
	badLog := &types.Receipt{Logs: []*types.Log{{Address: coin}}}
	badStatus := &types.Receipt{PostState: []byte{2}}
	rawdb.WriteReceipts(db, hash, 7, types.Receipts{badLog})
	check(2, nil, "1 receipts for 2 transactions in block 7")
	rawdb.WriteReceipts(db, hash, 7, types.Receipts{badLog, badStatus})
	check(2, nil, "0 receipts for 2 transactions in block 7")
	rawdb.WriteReceipts(db, hash, 7, types.Receipts{valid, badLog, valid})
	check(2, nil, "3 receipts for 2 transactions in block 7")
	rawdb.WriteReceipts(db, hash, 7, types.Receipts{valid, badLog})
	check(2, nil, fmt.Sprintf("%v: receipt 1, log 0", ghostpriv.ErrReceiptLog))
	if _, err := chain.treeRecords(header); !errors.Is(err, ghostpriv.ErrReceiptLog) {
		t.Fatal(err)
	}

	// Retry after the failed batch and read a replacement block at the same height.
	rows := types.Receipts{valid, {PostState: common.Hash{3}.Bytes()}}
	rawdb.WriteReceipts(db, hash, 7, rows)
	want, err := ghostpriv.HistoryRecords(rows)
	if err != nil {
		t.Fatal(err)
	}
	check(2, want, "")
	header.Extra = []byte{7}
	rawdb.WriteBody(db, header.Hash(), 7, body)
	rawdb.WriteReceipts(db, header.Hash(), 7, types.Receipts{{}, {}})
	check(2, nil, "")
	header.Extra = nil
	check(2, want, "")
}
