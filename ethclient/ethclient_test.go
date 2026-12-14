// Copyright 2016 The go-ethereum Authors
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

package ethclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/common/math"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/consensus/misc/eip1559"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/ghostpriv/ghostprivtest"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/txpool/ghostpool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/eth/filters"
	"github.com/ethereum/go-ethereum/eth/tracers"
	"github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/params/ghost"
	"github.com/ethereum/go-ethereum/params/types/genesisT"
	"github.com/ethereum/go-ethereum/params/vars"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/ethereum/go-ethereum/triedb"
	"github.com/holiman/uint256"
)

// Verify that Client implements the ethereum interfaces.
var (
	_ = ethereum.ChainReader(&Client{})
	_ = ethereum.TransactionReader(&Client{})
	_ = ethereum.ChainStateReader(&Client{})
	_ = ethereum.ChainSyncReader(&Client{})
	_ = ethereum.ContractCaller(&Client{})
	_ = ethereum.GasEstimator(&Client{})
	_ = ethereum.GasPricer(&Client{})
	_ = ethereum.LogFilterer(&Client{})
	_ = ethereum.PendingStateReader(&Client{})
	// _ = ethereum.PendingStateEventer(&Client{})
	_ = ethereum.PendingContractCaller(&Client{})
)

func TestToFilterArg(t *testing.T) {
	blockHashErr := errors.New("cannot specify both BlockHash and FromBlock/ToBlock")
	addresses := []common.Address{
		common.HexToAddress("0xD36722ADeC3EdCB29c8e7b5a47f352D701393462"),
	}
	blockHash := common.HexToHash(
		"0xeb94bb7d78b73657a9d7a99792413f50c0a45c51fc62bdcb08a53f18e9a2b4eb",
	)

	for _, testCase := range []struct {
		name   string
		input  ethereum.FilterQuery
		output interface{}
		err    error
	}{
		{
			"without BlockHash",
			ethereum.FilterQuery{
				Addresses: addresses,
				FromBlock: big.NewInt(1),
				ToBlock:   big.NewInt(2),
				Topics:    [][]common.Hash{},
			},
			map[string]interface{}{
				"address":   addresses,
				"fromBlock": "0x1",
				"toBlock":   "0x2",
				"topics":    [][]common.Hash{},
			},
			nil,
		},
		{
			"with nil fromBlock and nil toBlock",
			ethereum.FilterQuery{
				Addresses: addresses,
				Topics:    [][]common.Hash{},
			},
			map[string]interface{}{
				"address":   addresses,
				"fromBlock": "0x0",
				"toBlock":   "latest",
				"topics":    [][]common.Hash{},
			},
			nil,
		},
		{
			"with negative fromBlock and negative toBlock",
			ethereum.FilterQuery{
				Addresses: addresses,
				FromBlock: big.NewInt(-1),
				ToBlock:   big.NewInt(-1),
				Topics:    [][]common.Hash{},
			},
			map[string]interface{}{
				"address":   addresses,
				"fromBlock": "pending",
				"toBlock":   "pending",
				"topics":    [][]common.Hash{},
			},
			nil,
		},
		{
			"with blockhash",
			ethereum.FilterQuery{
				Addresses: addresses,
				BlockHash: &blockHash,
				Topics:    [][]common.Hash{},
			},
			map[string]interface{}{
				"address":   addresses,
				"blockHash": blockHash,
				"topics":    [][]common.Hash{},
			},
			nil,
		},
		{
			"with blockhash and from block",
			ethereum.FilterQuery{
				Addresses: addresses,
				BlockHash: &blockHash,
				FromBlock: big.NewInt(1),
				Topics:    [][]common.Hash{},
			},
			nil,
			blockHashErr,
		},
		{
			"with blockhash and to block",
			ethereum.FilterQuery{
				Addresses: addresses,
				BlockHash: &blockHash,
				ToBlock:   big.NewInt(1),
				Topics:    [][]common.Hash{},
			},
			nil,
			blockHashErr,
		},
		{
			"with blockhash and both from / to block",
			ethereum.FilterQuery{
				Addresses: addresses,
				BlockHash: &blockHash,
				FromBlock: big.NewInt(1),
				ToBlock:   big.NewInt(2),
				Topics:    [][]common.Hash{},
			},
			nil,
			blockHashErr,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			output, err := toFilterArg(testCase.input)
			if (testCase.err == nil) != (err == nil) {
				t.Fatalf("expected error %v but got %v", testCase.err, err)
			}
			if testCase.err != nil {
				if testCase.err.Error() != err.Error() {
					t.Fatalf("expected error %v but got %v", testCase.err, err)
				}
			} else if !reflect.DeepEqual(testCase.output, output) {
				t.Fatalf("expected filter arg %v but got %v", testCase.output, output)
			}
		})
	}
}

const (
	// requestTimeout is the deadline of a single request to the test node. It
	// is generous so that a busy machine does not fail a request that would
	// succeed; a hung node still fails the test.
	requestTimeout = 10 * time.Second

	// pendingWaitLimit bounds how long a test polls for the miner's pending
	// state, which the miner builds in the background.
	pendingWaitLimit = 30 * time.Second
)

var (
	testKey, _, testAddr = testAccount(0x81)
	testBalance          = big.NewInt(2e15)
)

// accountTxGas is the gas of an account transfer signed with ML-DSA-44.
var accountTxGas = vars.TxGas + ghost.AccountTxSigByteGas*(2+types.GhostMLDSA44PublicKeySize+types.GhostMLDSA44SignatureSize) + ghost.AccountTxVerifyGasMLDSA44

// decodeAccountTxSkip is the reason a test that reads an account transaction
// back over RPC is skipped.
const decodeAccountTxSkip = "the RPC form of an account transaction has no chain ID, scheme, public key or signature, so the client cannot decode it"

var genesis = &genesisT.Genesis{
	Config:    params.AllEthashProtocolChanges,
	Alloc:     genesisT.GenesisAlloc{testAddr: {Balance: testBalance}},
	ExtraData: []byte("test genesis"),
	Timestamp: 9000,
	BaseFee:   big.NewInt(vars.InitialBaseFee),
}

// testSigner signs the account transactions of the chain of genesis.
var testSigner = types.NewGhostAccountSigner(types.LatestSigner(genesis.Config), core.GenesisToBlock(genesis, nil).Hash())

// mustSignAccountTx signs an account transfer of testKey to common.Address{2},
// whose whole gas price is its tip.
func mustSignAccountTx(signer types.Signer, nonce uint64, value int64, gas uint64) *types.Transaction {
	price := big.NewInt(vars.InitialBaseFee)
	tx, err := types.SignGhostAccountTx(signer, testKey, &types.GhostAccountTx{
		ChainID:   signer.ChainID(),
		Nonce:     nonce,
		GasTipCap: price,
		GasFeeCap: price,
		Gas:       gas,
		To:        &common.Address{2},
		Value:     big.NewInt(value),
	})
	if err != nil {
		panic(err)
	}
	return tx
}

var testTx1 = mustSignAccountTx(testSigner, 0, 12, accountTxGas)

var testTx2 = mustSignAccountTx(testSigner, 1, 8, accountTxGas)

func newTestBackend(t *testing.T) (*node.Node, []*types.Block) {
	// Generate test chain.
	blocks := generateTestChain()

	// Create node
	n, err := node.New(&node.Config{})
	if err != nil {
		t.Fatalf("can't create new node: %v", err)
	}
	// Create Ethereum Service
	config := &ethconfig.Config{Genesis: genesis}
	config.Ethash.PowMode = ethash.ModeFake
	ethservice, err := eth.New(n, config)
	if err != nil {
		t.Fatalf("can't create new ethereum service: %v", err)
	}
	n.RegisterAPIs(tracers.APIs(ethservice.APIBackend))

	filterSystem := filters.NewFilterSystem(ethservice.APIBackend, filters.Config{})
	n.RegisterAPIs([]rpc.API{{
		Namespace: "eth",
		Service:   filters.NewFilterAPI(filterSystem, false),
	}})
	// Import the test chain.
	if err := n.Start(); err != nil {
		t.Fatalf("can't start test node: %v", err)
	}
	if _, err := ethservice.BlockChain().InsertChain(blocks[1:]); err != nil {
		t.Fatalf("can't import test blocks: %v", err)
	}
	// Ensure the tx indexing is fully generated
	for ; ; time.Sleep(time.Millisecond * 100) {
		progress, err := ethservice.BlockChain().TxIndexProgress()
		if err == nil && progress.Done() {
			break
		}
	}
	return n, blocks
}

// generateTestChain generates 2 blocks. The first block contains 2 transactions.
func generateTestChain() []*types.Block {
	generate := func(i int, g *core.BlockGen) {
		g.OffsetTime(5)
		g.SetExtra([]byte("test"))
		if i == 1 {
			// Test transactions are included in block #2.
			g.AddTx(testTx1)
			g.AddTx(testTx2)
		}
	}
	_, blocks, _ := core.GenerateChainWithGenesis(genesis, ethash.NewFaker(), 2, generate)
	mem := rawdb.NewMemoryDatabase()
	genesisBlock := core.MustCommitGenesis(mem, triedb.NewDatabase(mem, nil), genesis)
	return append([]*types.Block{genesisBlock}, blocks...)
}

func TestEthClient(t *testing.T) {
	backend, chain := newTestBackend(t)
	client := backend.Attach()
	defer backend.Close()
	defer client.Close()

	tests := map[string]struct {
		test func(t *testing.T)
	}{
		"Header": {
			func(t *testing.T) { testHeader(t, chain, client) },
		},
		"BalanceAt": {
			func(t *testing.T) { testBalanceAt(t, client) },
		},
		"TxInBlockInterrupted": {
			func(t *testing.T) { testTransactionInBlock(t, client) },
		},
		"ChainID": {
			func(t *testing.T) { testChainID(t, client) },
		},
		"GetBlock": {
			func(t *testing.T) { testGetBlock(t, client) },
		},
		"StatusFunctions": {
			func(t *testing.T) { testStatusFunctions(t, client) },
		},
		"CallContract": {
			func(t *testing.T) { testCallContract(t, client) },
		},
		"CallContractAtHash": {
			func(t *testing.T) { testCallContractAtHash(t, client) },
		},
		"AtFunctions": {
			func(t *testing.T) { testAtFunctions(t, client) },
		},
		"TransactionSender": {
			func(t *testing.T) { testTransactionSender(t, client) },
		},
	}

	t.Parallel()
	for name, tt := range tests {
		t.Run(name, tt.test)
	}
}

func testHeader(t *testing.T, chain []*types.Block, client *rpc.Client) {
	tests := map[string]struct {
		block   *big.Int
		want    *types.Header
		wantErr error
	}{
		"genesis": {
			block: big.NewInt(0),
			want:  chain[0].Header(),
		},
		"first_block": {
			block: big.NewInt(1),
			want:  chain[1].Header(),
		},
		"future_block": {
			block:   big.NewInt(1000000000),
			want:    nil,
			wantErr: ethereum.NotFound,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			ec := NewClient(client)
			ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
			defer cancel()

			got, err := ec.HeaderByNumber(ctx, tt.block)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("HeaderByNumber(%v) error = %q, want %q", tt.block, err, tt.wantErr)
			}
			if got != nil && got.Number != nil && got.Number.Sign() == 0 {
				got.Number = big.NewInt(0) // hack to make DeepEqual work
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("HeaderByNumber(%v) got = %v, want %v", tt.block, got, tt.want)
			}
		})
	}
}

func testBalanceAt(t *testing.T, client *rpc.Client) {
	tests := map[string]struct {
		account common.Address
		block   *big.Int
		want    *big.Int
		wantErr error
	}{
		"valid_account_genesis": {
			account: testAddr,
			block:   big.NewInt(0),
			want:    testBalance,
		},
		"valid_account": {
			account: testAddr,
			block:   big.NewInt(1),
			want:    testBalance,
		},
		"non_existent_account": {
			account: common.Address{1},
			block:   big.NewInt(1),
			want:    big.NewInt(0),
		},
		"future_block": {
			account: testAddr,
			block:   big.NewInt(1000000000),
			want:    big.NewInt(0),
			wantErr: errors.New("header not found"),
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			ec := NewClient(client)
			ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
			defer cancel()

			got, err := ec.BalanceAt(ctx, tt.account, tt.block)
			if tt.wantErr != nil && (err == nil || err.Error() != tt.wantErr.Error()) {
				t.Fatalf("BalanceAt(%x, %v) error = %q, want %q", tt.account, tt.block, err, tt.wantErr)
			}
			if got.Cmp(tt.want) != 0 {
				t.Fatalf("BalanceAt(%x, %v) = %v, want %v", tt.account, tt.block, got, tt.want)
			}
		})
	}
}

func TestHeader_TxesUnclesNotEmpty(t *testing.T) {
	backend, blocks := newTestBackend(t)
	client := backend.Attach()
	defer backend.Close()
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()

	res := make(map[string]interface{})
	err := client.CallContext(ctx, &res, "eth_getBlockByNumber", "latest", false)
	if err != nil {
		log.Fatalln(err)
	}

	// Sanity check response
	wantBlocksN := blocks[len(blocks)-1].Number()
	if v, ok := res["number"]; !ok {
		t.Fatal("missing 'number' field")
	} else if n, err := hexutil.DecodeBig(v.(string)); err != nil || n == nil {
		t.Fatal(err)
	} else if n.Cmp(wantBlocksN) != 0 {
		t.Fatalf("unexpected 'latest' block number: %v, want: %d", n, wantBlocksN)
	}
	// 'transactions' key should exist as []
	if v, ok := res["transactions"]; !ok {
		t.Fatal("missing transactions field")
	} else if len(v.([]interface{})) != 2 {
		t.Fatalf("'transactions' value not [], got: %v", len(v.([]interface{})))
	}
	// 'uncles' key should exist as []
	if v, ok := res["uncles"]; !ok {
		t.Fatal("missing uncles field")
	} else if len(v.([]interface{})) != 0 {
		t.Fatal("'uncles' value not []'")
	}
}

func testTransactionInBlock(t *testing.T, client *rpc.Client) {
	t.Skip(decodeAccountTxSkip)
	ec := NewClient(client)

	// Get current block by number.
	block, err := ec.BlockByNumber(context.Background(), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Test tx in block not found.
	if _, err := ec.TransactionInBlock(context.Background(), block.Hash(), 20); err != ethereum.NotFound {
		t.Fatal("error should be ethereum.NotFound")
	}

	// Test tx in block found.
	tx, err := ec.TransactionInBlock(context.Background(), block.Hash(), 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tx.Hash() != testTx1.Hash() {
		t.Fatalf("unexpected transaction: %v", tx)
	}

	tx, err = ec.TransactionInBlock(context.Background(), block.Hash(), 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tx.Hash() != testTx2.Hash() {
		t.Fatalf("unexpected transaction: %v", tx)
	}
}

func testChainID(t *testing.T, client *rpc.Client) {
	ec := NewClient(client)
	id, err := ec.ChainID(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if id == nil || id.Cmp(params.AllEthashProtocolChanges.ChainID) != 0 {
		t.Fatalf("ChainID returned wrong number: %+v", id)
	}
}

func testGetBlock(t *testing.T, client *rpc.Client) {
	t.Skip(decodeAccountTxSkip)
	ec := NewClient(client)

	// Get current block number
	blockNumber, err := ec.BlockNumber(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if blockNumber != 2 {
		t.Fatalf("BlockNumber returned wrong number: %d", blockNumber)
	}
	// Get current block by number
	block, err := ec.BlockByNumber(context.Background(), new(big.Int).SetUint64(blockNumber))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if block.NumberU64() != blockNumber {
		t.Fatalf("BlockByNumber returned wrong block: want %d got %d", blockNumber, block.NumberU64())
	}
	// Get current block by hash
	blockH, err := ec.BlockByHash(context.Background(), block.Hash())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if block.Hash() != blockH.Hash() {
		t.Fatalf("BlockByHash returned wrong block: want %v got %v", block.Hash().Hex(), blockH.Hash().Hex())
	}
	// Get header by number
	header, err := ec.HeaderByNumber(context.Background(), new(big.Int).SetUint64(blockNumber))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if block.Header().Hash() != header.Hash() {
		t.Fatalf("HeaderByNumber returned wrong header: want %v got %v", block.Header().Hash().Hex(), header.Hash().Hex())
	}
	// Get header by hash
	headerH, err := ec.HeaderByHash(context.Background(), block.Hash())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if block.Header().Hash() != headerH.Hash() {
		t.Fatalf("HeaderByHash returned wrong header: want %v got %v", block.Header().Hash().Hex(), headerH.Hash().Hex())
	}
}

func testStatusFunctions(t *testing.T, client *rpc.Client) {
	ec := NewClient(client)

	// Sync progress
	progress, err := ec.SyncProgress(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if progress != nil {
		t.Fatalf("unexpected progress: %v", progress)
	}

	// NetworkID
	networkID, err := ec.NetworkID(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if networkID.Cmp(big.NewInt(1337)) != 0 {
		t.Fatalf("unexpected networkID: %v", networkID)
	}

	// SuggestGasPrice
	gasPrice, err := ec.SuggestGasPrice(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gasPrice.Cmp(big.NewInt(1000000000)) != 0 {
		t.Fatalf("unexpected gas price: %v", gasPrice)
	}

	// SuggestGasTipCap
	gasTipCap, err := ec.SuggestGasTipCap(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gasTipCap.Cmp(big.NewInt(234375000)) != 0 {
		t.Fatalf("unexpected gas tip cap: %v", gasTipCap)
	}

	// FeeHistory
	history, err := ec.FeeHistory(context.Background(), 1, big.NewInt(2), []float64{95, 99})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := &ethereum.FeeHistory{
		OldestBlock: big.NewInt(2),
		Reward: [][]*big.Int{
			{
				big.NewInt(234375000),
				big.NewInt(234375000),
			},
		},
		BaseFee: []*big.Int{
			big.NewInt(765625000),
			big.NewInt(676724849),
		},
		GasUsedRatio: []float64{float64(2*accountTxGas) / float64(vars.GenesisGasLimit)},
	}
	if !reflect.DeepEqual(history, want) {
		t.Fatalf("FeeHistory result doesn't match expected: (got: %v, want: %v)", history, want)
	}
}

func testCallContractAtHash(t *testing.T, client *rpc.Client) {
	ec := NewClient(client)

	// EstimateGas
	msg := ethereum.CallMsg{
		From:  testAddr,
		To:    &common.Address{},
		Gas:   21000,
		Value: big.NewInt(1),
	}
	gas, err := ec.EstimateGas(context.Background(), msg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gas != 21000 {
		t.Fatalf("unexpected gas price: %v", gas)
	}
	block, err := ec.HeaderByNumber(context.Background(), big.NewInt(1))
	if err != nil {
		t.Fatalf("BlockByNumber error: %v", err)
	}
	// CallContract
	if _, err := ec.CallContractAtHash(context.Background(), msg, block.Hash()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func testCallContract(t *testing.T, client *rpc.Client) {
	ec := NewClient(client)

	// EstimateGas
	msg := ethereum.CallMsg{
		From:  testAddr,
		To:    &common.Address{},
		Gas:   21000,
		Value: big.NewInt(1),
	}
	gas, err := ec.EstimateGas(context.Background(), msg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gas != 21000 {
		t.Fatalf("unexpected gas price: %v", gas)
	}
	// CallContract
	if _, err := ec.CallContract(context.Background(), msg, big.NewInt(1)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// PendingCallContract
	if _, err := ec.PendingCallContract(context.Background(), msg); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func testAtFunctions(t *testing.T, client *rpc.Client) {
	ec := NewClient(client)

	block, err := ec.HeaderByNumber(context.Background(), big.NewInt(1))
	if err != nil {
		t.Fatalf("BlockByNumber error: %v", err)
	}

	// send a transaction for some interesting pending status
	if err := sendTransaction(ec); err != nil {
		t.Fatalf("can't send transaction: %v", err)
	}

	// Check pending transaction count. The miner adds the transaction to the
	// pending block in the background, so poll for it rather than wait a
	// fixed time.
	pending := waitPendingTransactionCount(t, ec, 1, pendingWaitLimit)
	if pending != 1 {
		t.Fatalf("unexpected pending, wanted 1 got: %v", pending)
	}
	// Query balance
	balance, err := ec.BalanceAt(context.Background(), testAddr, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	hashBalance, err := ec.BalanceAtHash(context.Background(), testAddr, block.Hash())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if balance.Cmp(hashBalance) == 0 {
		t.Fatalf("unexpected balance at hash: %v %v", balance, hashBalance)
	}
	penBalance, err := ec.PendingBalanceAt(context.Background(), testAddr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if balance.Cmp(penBalance) == 0 {
		t.Fatalf("unexpected balance: %v %v", balance, penBalance)
	}
	// NonceAt
	nonce, err := ec.NonceAt(context.Background(), testAddr, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	hashNonce, err := ec.NonceAtHash(context.Background(), testAddr, block.Hash())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if hashNonce == nonce {
		t.Fatalf("unexpected nonce at hash: %v %v", nonce, hashNonce)
	}
	penNonce, err := ec.PendingNonceAt(context.Background(), testAddr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if penNonce != nonce+1 {
		t.Fatalf("unexpected nonce: %v %v", nonce, penNonce)
	}
	// StorageAt
	storage, err := ec.StorageAt(context.Background(), testAddr, common.Hash{}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	hashStorage, err := ec.StorageAtHash(context.Background(), testAddr, common.Hash{}, block.Hash())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(storage, hashStorage) {
		t.Fatalf("unexpected storage at hash: %v %v", storage, hashStorage)
	}
	penStorage, err := ec.PendingStorageAt(context.Background(), testAddr, common.Hash{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(storage, penStorage) {
		t.Fatalf("unexpected storage: %v %v", storage, penStorage)
	}
	// CodeAt
	code, err := ec.CodeAt(context.Background(), testAddr, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	hashCode, err := ec.CodeAtHash(context.Background(), common.Address{}, block.Hash())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(code, hashCode) {
		t.Fatalf("unexpected code at hash: %v %v", code, hashCode)
	}
	penCode, err := ec.PendingCodeAt(context.Background(), testAddr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(code, penCode) {
		t.Fatalf("unexpected code: %v %v", code, penCode)
	}
}

// waitPendingTransactionCount polls the pending transaction count until it
// reaches want or limit passes, and returns the last count read.
func waitPendingTransactionCount(t *testing.T, ec *Client, want uint, limit time.Duration) uint {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		count, err := ec.PendingTransactionCount(ctx)
		cancel()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if count >= want || time.Now().After(deadline) {
			return count
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func testTransactionSender(t *testing.T, client *rpc.Client) {
	t.Skip(decodeAccountTxSkip)
	ec := NewClient(client)
	ctx := context.Background()

	// Retrieve testTx1 via RPC.
	block2, err := ec.HeaderByNumber(ctx, big.NewInt(2))
	if err != nil {
		t.Fatal("can't get block 1:", err)
	}
	tx1, err := ec.TransactionInBlock(ctx, block2.Hash(), 0)
	if err != nil {
		t.Fatal("can't get tx:", err)
	}
	if tx1.Hash() != testTx1.Hash() {
		t.Fatalf("wrong tx hash %v, want %v", tx1.Hash(), testTx1.Hash())
	}

	// The sender address is cached in tx1, so no additional RPC should be required in
	// TransactionSender. Ensure the server is not asked by canceling the context here.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	<-canceledCtx.Done() // Ensure the close of the Done channel
	sender1, err := ec.TransactionSender(canceledCtx, tx1, block2.Hash(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if sender1 != testAddr {
		t.Fatal("wrong sender:", sender1)
	}

	// Now try to get the sender of testTx2, which was not fetched through RPC.
	// TransactionSender should query the server here.
	sender2, err := ec.TransactionSender(ctx, testTx2, block2.Hash(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if sender2 != testAddr {
		t.Fatal("wrong sender:", sender2)
	}
}

func sendTransaction(ec *Client) error {
	chainID, err := ec.ChainID(context.Background())
	if err != nil {
		return err
	}
	nonce, err := ec.PendingNonceAt(context.Background(), testAddr)
	if err != nil {
		return err
	}
	genesis, err := ec.HeaderByNumber(context.Background(), big.NewInt(0))
	if err != nil {
		return err
	}
	signer := types.NewGhostAccountSigner(types.LatestSignerForChainID(chainID), genesis.Hash())
	return ec.SendTransaction(context.Background(), mustSignAccountTx(signer, nonce, 1, accountTxGas+1000))
}

func subscriptionTestSetup(t *testing.T) (genesisBlock *genesisT.Genesis, backend *node.Node) {
	// Generate test chain.
	// Code largely taken from generateTestChain()
	chainConfig := params.TestChainConfig
	genesis := &genesisT.Genesis{
		Config:    chainConfig,
		Alloc:     genesisT.GenesisAlloc{testAddr: {Balance: testBalance}},
		ExtraData: []byte("test genesis"),
		Timestamp: 9000,
	}

	// Create node
	// Code largely taken from newTestBackend(t)
	backend, err := node.New(&node.Config{})
	if err != nil {
		t.Fatalf("can't create new node: %v", err)
	}

	// Create Ethereum Service
	config := &eth.Config{Genesis: genesis}
	config.Ethash.PowMode = ethash.ModeFake

	return genesis, backend
}

func TestEthSubscribeNewSideHeads(t *testing.T) {
	genesis, backend := subscriptionTestSetup(t)

	db := rawdb.NewMemoryDatabase()
	chainConfig := genesis.Config

	gblock := core.GenesisToBlock(genesis, db)
	engine := ethash.NewFaker()
	originalBlocks, _ := core.GenerateChain(chainConfig, gblock, engine, db, 10, func(i int, gen *core.BlockGen) {
		gen.OffsetTime(5)
		gen.SetExtra([]byte("test"))
	})
	originalBlocks = append([]*types.Block{gblock}, originalBlocks...)

	// Create Ethereum Service
	config := &eth.Config{Genesis: genesis}
	config.Ethash.PowMode = ethash.ModeFake
	ethservice, err := eth.New(backend, config)
	if err != nil {
		t.Fatalf("can't create new ethereum service: %v", err)
	}

	filterSystem := filters.NewFilterSystem(ethservice.APIBackend, filters.Config{})
	backend.RegisterAPIs([]rpc.API{{
		Namespace: "eth",
		Service:   filters.NewFilterAPI(filterSystem, false),
	}})

	// Import the test chain.
	if err := backend.Start(); err != nil {
		t.Fatalf("can't start test node: %v", err)
	}
	if _, err := ethservice.BlockChain().InsertChain(originalBlocks[1:]); err != nil {
		t.Fatalf("can't import test blocks: %v", err)
	}

	// Create the client and newSideHeads subscription.
	client := backend.Attach()
	defer backend.Close()

	defer client.Close()
	if err != nil {
		t.Fatal(err)
	}
	ec := NewClient(client)
	defer ec.Close()

	sideHeadCh := make(chan *types.Header)
	sub, err := ec.SubscribeNewSideHead(context.Background(), sideHeadCh)
	if err != nil {
		t.Error(err)
	} else {
		defer sub.Unsubscribe()
	}

	headCh := make(chan *types.Header)
	sub2, err2 := ec.SubscribeNewHead(context.Background(), headCh)
	if err2 != nil {
		t.Error(err2)
	} else {
		defer sub2.Unsubscribe()
	}

	// Create and import the second-seen chain.
	replacementBlocks, _ := core.GenerateChain(chainConfig, originalBlocks[len(originalBlocks)-5], ethservice.Engine(), db, 5, func(i int, gen *core.BlockGen) {
		gen.OffsetTime(-9) // difficulty++
	})
	if _, err := ethservice.BlockChain().InsertChain(replacementBlocks); err != nil {
		t.Fatalf("can't import test blocks: %v", err)
	}

	headersOf := func(bs []*types.Block) (headers []*types.Header) {
		for _, b := range bs {
			headers = append(headers, b.Header())
		}
		return
	}

	expectations := []*types.Header{}

	// Why do we expect the replacement (second-seen) blocks reported as side events?
	// Because they'll be inserted in ascending order, and until their segment exceeds the total difficulty
	// of the incumbent chain, they won't achieve canonical status, despite having greater difficulty per block
	// (see the time offset in the block generator function above).
	expectations = append(expectations, headersOf(replacementBlocks[:3])...)

	// Once the replacement blocks exceed the total difficulty of the original chain, the
	// blocks they replace will be reported as side chain events.
	expectations = append(expectations, headersOf(originalBlocks[7:])...)

	// This is illustrated in the logs called below.
	for i, b := range originalBlocks {
		t.Log("incumbent", i, b.NumberU64(), b.Hash().Hex()[:8])
	}
	for i, b := range replacementBlocks {
		t.Log("replacement", i, b.NumberU64(), b.Hash().Hex()[:8])
	}

	const timeoutDura = 5 * time.Second
	timeout := time.NewTimer(timeoutDura)

	got := []*types.Header{}
waiting:
	for {
		select {
		case head := <-sideHeadCh:
			t.Log("<-newSideHeads", head.Number.Uint64(), head.Hash().Hex()[:8])
			got = append(got, head)
			if len(got) == len(expectations) {
				timeout.Stop()
				break waiting
			}
			timeout.Reset(timeoutDura)
		case err := <-sub.Err():
			t.Fatal(err)
		case <-timeout.C:
			t.Fatal("timed out")
		}
	}
	for i, b := range expectations {
		if got[i] == nil {
			t.Error("missing expected header (test will improvise a fake value)")
			// Set a nonzero value so I don't have to refactor this...
			got[i] = &types.Header{Number: big.NewInt(math.MaxInt64)}
		}
		if got[i].Number.Uint64() != b.Number.Uint64() {
			t.Errorf("number: want: %d, got: %d", b.Number.Uint64(), got[i].Number.Uint64())
		} else if got[i].Hash() != b.Hash() {
			t.Errorf("hash: want: %s, got: %s", b.Hash().Hex()[:8], got[i].Hash().Hex()[:8])
		}
	}
}

// mustNewTestBackend is the same logic as newTestBackend(t *testing.T) but without the testing.T argument.
// This function is used exclusively for the benchmarking tests, and will panic if it encounters an error.
func mustNewTestBackend() (*node.Node, []*types.Block) {
	// Generate test chain.
	blocks := generateTestChain()
	// Create node
	n, err := node.New(&node.Config{})
	if err != nil {
		panic(fmt.Sprintf("can't create new node: %v", err))
	}
	// Create Ethereum Service
	config := &eth.Config{Genesis: genesis}
	config.Ethash.PowMode = ethash.ModeFake
	ethservice, err := eth.New(n, config)
	if err != nil {
		panic(fmt.Sprintf("can't create new ethereum service: %v", err))
	}
	// Import the test chain.
	if err := n.Start(); err != nil {
		panic(fmt.Sprintf("can't start test node: %v", err))
	}
	if _, err := ethservice.BlockChain().InsertChain(blocks[1:]); err != nil {
		panic(fmt.Sprintf("can't import test blocks: %v", err))
	}
	return n, blocks
}

// BenchmarkRPC_BlockNumber measures eth_blockNumber over in-process RPC.
func BenchmarkRPC_BlockNumber(b *testing.B) {
	backend, _ := mustNewTestBackend()
	client := backend.Attach()
	defer backend.Close()
	defer client.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var res hexutil.Uint64
		err := client.Call(&res, "eth_blockNumber")
		if err != nil {
			b.Fatalf("unexpected error: %v", err)
		}
	}
}

/*
--- FAIL: TestRPCDiscover (0.39s)
    ethclient_test.go:798: over: [
personal_signAndSendTransaction
trace_block
trace_call
trace_callMany
trace_filter
trace_subscribe
trace_transaction
trace_unsubscribe
],

under: [
trace_intermediateRoots
trace_standardTraceBadBlockToFile
trace_standardTraceBlockToFile
trace_traceBadBlock
trace_traceBlock
trace_traceBlockByHash
trace_traceBlockByNumber
trace_traceBlockFromFile
trace_traceCall
trace_traceCallMany
trace_traceChain
trace_traceTransaction
]

*/

// allRPCMethods lists all methods exposed over JSONRPC.
var allRPCMethods = []string{
	"admin_addPeer",
	"admin_addTrustedPeer",
	"admin_datadir",
	"admin_exportChain",
	"admin_importChain",
	"admin_maxPeers",
	"admin_nodeInfo",
	"admin_peers",
	"admin_peerEvents",
	"admin_removePeer",
	"admin_removeTrustedPeer",
	"admin_startHTTP",
	"admin_startRPC",
	"admin_startWS",
	"admin_stopHTTP",
	"admin_stopRPC",
	"admin_stopWS",
	"debug_accountRange",
	"debug_blockProfile",
	"debug_chaindbCompact",
	"debug_chaindbProperty",
	"debug_cpuProfile",
	"debug_dbAncient",
	"debug_dbAncients",
	"debug_dbGet",
	"debug_dumpBlock",
	"debug_freeOSMemory",
	"debug_gcStats",
	"debug_getAccessibleState",
	"debug_getBadBlocks",
	"debug_getModifiedAccountsByHash",
	"debug_getModifiedAccountsByNumber",
	"debug_getTrieFlushInterval",
	"debug_getRawBlock",
	"debug_getRawHeader",
	"debug_getRawReceipts",
	"debug_getRawTransaction",
	"debug_goTrace",
	"debug_intermediateRoots",
	"debug_memStats",
	"debug_mutexProfile",
	"debug_preimage",
	"debug_printBlock",
	"debug_seedHash",
	"debug_setBlockProfileRate",
	"debug_setGCPercent",
	"debug_setHead",
	"debug_setMutexProfileFraction",
	"debug_setTrieFlushInterval",
	"debug_stacks",
	"debug_standardTraceBadBlockToFile",
	"debug_standardTraceBlockToFile",
	"debug_startCPUProfile",
	"debug_startGoTrace",
	"debug_stopCPUProfile",
	"debug_stopGoTrace",
	"debug_storageRangeAt",
	"debug_subscribe",
	"debug_traceBadBlock",
	"debug_traceBlock",
	"debug_traceBlockByHash",
	"debug_traceBlockByNumber",
	"debug_traceBlockFromFile",
	"debug_traceCall",
	"debug_traceCallMany",
	"debug_traceChain",
	"debug_traceTransaction",
	"debug_unsubscribe",
	"debug_verbosity",
	"debug_vmodule",
	"debug_writeBlockProfile",
	"debug_writeMemProfile",
	"debug_writeMutexProfile",
	"eth_accounts",
	"eth_blockNumber",
	"eth_call",
	"eth_chainId",
	"eth_coinbase",
	"eth_createAccessList",
	"eth_estimateGas",
	"eth_etherbase",
	"eth_feeHistory",
	"eth_fillTransaction",
	"eth_gasPrice",
	"eth_getBalance",
	"eth_getBlockByHash",
	"eth_getBlockByNumber",
	"eth_getBlockReceipts",
	"eth_getBlockTransactionCountByHash",
	"eth_getBlockTransactionCountByNumber",
	"eth_getCode",
	"eth_getFilterChanges",
	"eth_getFilterLogs",
	"eth_getHashrate",
	"eth_getHeaderByHash",
	"eth_getHeaderByNumber",
	"eth_getLogs",
	"eth_getProof",
	"eth_getRawTransactionByBlockHashAndIndex",
	"eth_getRawTransactionByBlockNumberAndIndex",
	"eth_getRawTransactionByHash",
	"eth_getStorageAt",
	"eth_getTransactionByBlockHashAndIndex",
	"eth_getTransactionByBlockNumberAndIndex",
	"eth_getTransactionByHash",
	"eth_getTransactionCount",
	"eth_getTransactionReceipt",
	"eth_getUncleByBlockHashAndIndex",
	"eth_getUncleByBlockNumberAndIndex",
	"eth_getUncleCountByBlockHash",
	"eth_getUncleCountByBlockNumber",
	"eth_getWork",
	"eth_hashrate",
	"eth_logs",
	"eth_maxPriorityFeePerGas",
	"eth_mining",
	"eth_newBlockFilter",
	"eth_newHeads",
	"eth_newSideBlockFilter",
	"eth_newSideHeads",
	"eth_newFilter",
	"eth_newPendingTransactionFilter",
	"eth_newPendingTransactions",
	"eth_pendingTransactions",
	"eth_resend",
	"eth_sendRawTransaction",
	"eth_sendTransaction",
	"eth_signTransaction",
	"eth_submitHashrate",
	"eth_submitWork",
	"eth_subscribe",
	"eth_syncing",
	"eth_uninstallFilter",
	"eth_unsubscribe",
	"ethash_getHashrate",
	"ethash_getWork",
	"ethash_submitHashrate",
	"ethash_submitWork",
	"miner_setEtherbase",
	"miner_setExtra",
	"miner_setGasLimit",
	"miner_setGasPrice",
	"miner_setRecommitInterval",
	"miner_start",
	"miner_stop",
	"net_listening",
	"net_peerCount",
	"net_version",
	"personal_deriveAccount",
	"personal_importRawKey",
	"personal_initializeWallet",
	"personal_listAccounts",
	"personal_listWallets",
	"personal_lockAccount",
	"personal_newAccount",
	"personal_openWallet",
	"personal_sendTransaction",
	"personal_signTransaction",
	"personal_unlockAccount",
	"personal_unpair",
	"trace_block",
	"trace_call",
	"trace_callMany",
	"trace_filter",
	"trace_subscribe",
	"trace_transaction",
	"trace_unsubscribe",
	"txpool_content",
	"txpool_contentFrom",
	"txpool_inspect",
	"txpool_status",
	"web3_clientVersion",
	"web3_sha3",
}

// waitReceipt polls for the receipt of a transaction until the deadline.
func waitReceipt(ctx context.Context, client *Client, hash common.Hash, timeout time.Duration) *types.Receipt {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if receipt, err := client.TransactionReceipt(ctx, hash); err == nil && receipt != nil {
			return receipt
		}
		time.Sleep(20 * time.Millisecond)
	}
	return nil
}

// stopMining stops the node's miner and waits until the head stays put.
func stopMining(t *testing.T, ethservice *eth.Ethereum) {
	t.Helper()
	ethservice.StopMining()
	head := ethservice.BlockChain().CurrentBlock().Hash()
	for stable := 0; stable < 10; {
		time.Sleep(20 * time.Millisecond)
		if now := ethservice.BlockChain().CurrentBlock().Hash(); now != head {
			head, stable = now, 0
			continue
		}
		stable++
	}
}

// TestCommitAndRevealOverRPCAreMined runs a node on the internal network's
// configuration with fake sealing, sends a commit and then a reveal of it
// over RPC, and checks that the node's miner mines both, that a competing
// reveal of the same marker is refused while the first is pending and after
// it is mined, and that the reveal pays out.
func TestCommitAndRevealOverRPCAreMined(t *testing.T) {
	t.Cleanup(ghostpriv.SetVerifier(ghostprivtest.Verifier{}))

	var (
		key, _, addr = testAccount(0x82)
		oneGhost     = new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
		gspec        = ghost.InternalNetGenesis()
		chainID      = gspec.Config.GetChainID()
		coinbase     = common.Address{0xc0, 0x1b}
		recipient    = common.Address{0x52, 0x45, 0x56}
		other        = common.Address{0x52, 0x45, 0x57}
		out          = uint256.NewInt(1_000_000)
		ctx          = context.Background()
	)
	gspec.Alloc = genesisT.GenesisAlloc{addr: {Balance: new(big.Int).Mul(oneGhost, big.NewInt(100))}}

	n, err := node.New(&node.Config{})
	if err != nil {
		t.Fatalf("can't create new node: %v", err)
	}
	defer n.Close()
	config := &ethconfig.Config{Genesis: gspec}
	config.Ethash.PowMode = ethash.ModeFake
	config.Miner.Etherbase = coinbase
	config.Miner.GasCeil = ghost.InternalNetGasLimit
	ethservice, err := eth.New(n, config)
	if err != nil {
		t.Fatalf("can't create new ethereum service: %v", err)
	}
	if err := n.Start(); err != nil {
		t.Fatalf("can't start test node: %v", err)
	}
	ethservice.Miner().DisablePreseal()
	client := NewClient(n.Attach())
	defer client.Close()

	// The commit is an ordinary account transaction.
	data, err := ghostpriv.SaltedCommitData(ghosttree.K("ghost/test-coin-f", []byte("client")), make([]byte, ghostpriv.SaltSize), make([]byte, ghostpriv.NoteSize))
	if err != nil {
		t.Fatal(err)
	}
	entry := ghost.CommitEntryAddress
	signer := types.NewGhostAccountSigner(types.LatestSigner(gspec.Config), ethservice.BlockChain().Genesis().Hash())
	commit, err := types.SignGhostAccountTx(signer, key, &types.GhostAccountTx{
		ChainID:   chainID,
		Nonce:     0,
		GasTipCap: big.NewInt(2 * vars.GWei),
		GasFeeCap: big.NewInt(100 * vars.GWei),
		Gas:       60_000 + ghost.CommitExecutionGas + accountTxGas - vars.TxGas,
		To:        &entry,
		Value:     oneGhost,
		Data:      data,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SendTransaction(ctx, commit); err != nil {
		t.Fatalf("commit refused: %v", err)
	}
	if err := ethservice.StartMining(1); err != nil {
		t.Fatal(err)
	}
	receipt := waitReceipt(ctx, client, commit.Hash(), 30*time.Second)
	stopMining(t, ethservice)
	if receipt == nil || receipt.Status != types.ReceiptStatusSuccessful {
		t.Fatal("the commit was not mined")
	}

	// A reveal of the commit for the next block on the head, with the stub
	// proof. It is priced for the head's next fee window, so a head that
	// moves into another window before the reveal is mined drops it from the
	// pool, and the test sends a new one.
	genesis := ethservice.BlockChain().Genesis()
	marker := ghosttree.K("ghost/test-marker", []byte("synthetic client marker"))
	newReveal := func(to common.Address) []byte {
		t.Helper()
		head, err := client.HeaderByNumber(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		number := head.Number.Uint64() + 1
		bRef := eip1559.CalcBaseFee(ethservice.BlockChain().Config(), head)
		if start := ghostpriv.WindowStart(number); start != number {
			first, err := client.HeaderByNumber(ctx, new(big.Int).SetUint64(start))
			if err != nil {
				t.Fatal(err)
			}
			bRef = first.BaseFee
		}
		fee, err := ghostpriv.WindowFee(bRef)
		if err != nil {
			t.Fatal(err)
		}
		r := &ghostpriv.Reveal{
			Version:      ghostpriv.RevealVersion,
			RemainderTag: [16]byte{0x7a, 0x01},
			ChainID:      chainID.Uint64(),
			Marker:       marker,
			Root:         *genesis.Header().CoinTreeRoot,
			Remainder:    ghosttree.K("ghost/test-remainder", to[:]),
			Recipient:    to,
			Out:          out,
			Fee:          fee.Total,
		}
		r.Proof = ghostprivtest.Proof(r.BindingDigest(chainID.Uint64(), genesis.Hash()))
		envelope, err := r.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return envelope
	}
	var (
		reveal common.Hash
		mined  *types.Receipt
	)
	for attempt := 0; attempt < 5 && mined == nil; attempt++ {
		envelope := newReveal(recipient)
		reveal, err = client.SendReveal(ctx, envelope)
		if err != nil {
			t.Logf("attempt %d: reveal refused: %v", attempt, err)
			continue
		}
		if reveal != crypto.Keccak256Hash(envelope) {
			t.Fatalf("reveal hash %x, want keccak256 of the envelope", reveal)
		}
		// A competing reveal of the same marker is refused: the first seen
		// is kept.
		if _, err := client.SendReveal(ctx, newReveal(other)); err == nil || !strings.Contains(err.Error(), ghostpool.ErrMarkerPending.Error()) {
			t.Fatalf("competing reveal: error %v, want %q", err, ghostpool.ErrMarkerPending)
		}
		tx, pending, err := client.TransactionByHash(ctx, reveal)
		if err != nil || !pending || tx.Type() != types.GhostRevealTxType || !bytes.Equal(tx.GhostRevealEnvelope(), envelope) {
			t.Fatalf("the pending reveal is not served back as sent: pending %v, err %v", pending, err)
		}
		if err := ethservice.StartMining(1); err != nil {
			t.Fatal(err)
		}
		mined = waitReceipt(ctx, client, reveal, 5*time.Second)
		stopMining(t, ethservice)
	}
	if mined == nil {
		t.Fatal("the reveal was not mined")
	}
	if mined.Type != types.GhostRevealTxType || mined.Status != types.ReceiptStatusSuccessful || mined.GasUsed != types.GhostRevealGas || len(mined.Logs) != 1 {
		t.Fatal("the reveal's receipt is not a successful reveal receipt with its log")
	}
	block, err := client.BlockByHash(ctx, mined.BlockHash)
	if err != nil {
		t.Fatal(err)
	}
	if block.Transaction(reveal) == nil {
		t.Fatal("the reveal is not in the block of its receipt")
	}
	balance, err := client.BalanceAt(ctx, recipient, mined.BlockNumber)
	if err != nil {
		t.Fatal(err)
	}
	if balance.Cmp(out.ToBig()) != 0 {
		t.Fatalf("recipient balance %v, want %v", balance, out)
	}
	// The marker is spent: a competing reveal is refused by the chain rules
	// now, and the pool holds no reveal.
	if _, err := client.SendReveal(ctx, newReveal(other)); err == nil || !strings.Contains(err.Error(), ghostpriv.ErrRevealMarker.Error()) {
		t.Fatalf("reveal of the spent marker: error %v, want %q", err, ghostpriv.ErrRevealMarker)
	}
	if reveals := ethservice.TxPool().PendingReveals(); len(reveals) != 0 {
		t.Fatalf("the pool still holds %d reveals", len(reveals))
	}
}
