// Copyright 2018 The go-ethereum Authors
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

package miner

import (
	"crypto/rand"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/clique"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/ghostpriv/ghostprivtest"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/txpool/ghostpool"
	"github.com/ethereum/go-ethereum/core/txpool/legacypool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/event"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/params/ghost"
	"github.com/ethereum/go-ethereum/params/types/ctypes"
	"github.com/ethereum/go-ethereum/params/types/genesisT"
	"github.com/ethereum/go-ethereum/params/types/goethereum"
	"github.com/ethereum/go-ethereum/params/vars"
	"github.com/holiman/uint256"
)

const (
	// testCode is the testing contract binary code which will initialises some
	// variables in constructor
	testCode = "0x60806040527fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0060005534801561003457600080fd5b5060fc806100436000396000f3fe6080604052348015600f57600080fd5b506004361060325760003560e01c80630c4dae8814603757806398a213cf146053575b600080fd5b603d607e565b6040518082815260200191505060405180910390f35b607c60048036036020811015606757600080fd5b81019080803590602001909291905050506084565b005b60005481565b806000819055507fe9e44f9f7da8c559de847a3232b57364adc0354f15a2cd8dc636d54396f9587a6000546040518082815260200191505060405180910390a15056fea265627a7a723058208ae31d9424f2d0bc2a3da1a5dd659db2d71ec322a17db8f87e19e209e3a1ff4a64736f6c634300050a0032"

	// testGas is the gas required for contract deployment.
	testGas = 144109
)

var (
	// Test chain configurations
	testTxPoolConfig  legacypool.Config
	ethashChainConfig ctypes.ChainConfigurator
	cliqueChainConfig ctypes.ChainConfigurator

	// Test accounts: the bank and the user are ML-DSA-44 accounts. The bank
	// seals clique blocks as testBankSigner, with the ECDSA key testBankKey.
	testBankKey, _ = crypto.GenerateKey()
	testBankSigner = crypto.PubkeyToAddress(testBankKey.PublicKey)

	testBankAccountKey, _, testBankAddress = testAccount(1)
	testBankFunds                          = big.NewInt(1000000000000000000)

	_, _, testUserAddress = testAccount(2)

	testConfig = &Config{
		Recommit: time.Second,
		GasCeil:  vars.GenesisGasLimit,
	}
)

func init() {
	testTxPoolConfig = legacypool.DefaultConfig
	testTxPoolConfig.Journal = ""
	ethashTestChainConfig := *params.TestChainConfig
	ethashChainConfig = &ethashTestChainConfig
	cliqueTestChainConfig := *params.TestChainConfig
	cliqueChainConfig = &cliqueTestChainConfig
	cliqueChainConfig.MustSetConsensusEngineType(ctypes.ConsensusEngineT_Clique)
	cliqueChainConfig.SetCliquePeriod(10)
	cliqueChainConfig.SetCliqueEpoch(30000)
}

// testWorkerBackend implements worker.Backend interfaces and wraps all information needed during the testing.
type testWorkerBackend struct {
	db         ethdb.Database
	txPool     *txpool.TxPool
	chain      *core.BlockChain
	genesis    *genesisT.Genesis
	uncleBlock *types.Block
}

func newTestWorkerBackend(t *testing.T, chainConfig ctypes.ChainConfigurator, engine consensus.Engine, db ethdb.Database, n int) *testWorkerBackend {
	var gspec = &genesisT.Genesis{
		Config: chainConfig,
		Alloc:  genesisT.GenesisAlloc{testBankAddress: {Balance: testBankFunds}},
	}
	switch e := engine.(type) {
	case *clique.Clique:
		gspec.ExtraData = make([]byte, 32+common.AddressLength+crypto.SignatureLength)
		copy(gspec.ExtraData[32:32+common.AddressLength], testBankSigner.Bytes())
		e.Authorize(testBankSigner, func(account accounts.Account, s string, data []byte) ([]byte, error) {
			return crypto.Sign(crypto.Keccak256(data), testBankKey)
		})
	case *ethash.Ethash:
	case *noUncleEngine:
	default:
		t.Fatalf("unexpected consensus engine type: %T", engine)
	}
	chain, err := core.NewBlockChain(db, &core.CacheConfig{TrieDirtyDisabled: true}, gspec, nil, engine, vm.Config{}, nil, nil)
	if err != nil {
		t.Fatalf("core.NewBlockChain failed: %v", err)
	}
	pool := legacypool.New(testTxPoolConfig, chain)
	txpool, _ := txpool.New(testTxPoolConfig.PriceLimit, chain, []txpool.SubPool{pool})

	// Generate a small n-block chain and an uncle block for it
	var uncle *types.Block
	if n > 0 {
		genDb, blocks, _ := core.GenerateChainWithGenesis(gspec, engine, n, func(i int, gen *core.BlockGen) {
			gen.SetCoinbase(testBankAddress)
		})
		if _, err := chain.InsertChain(blocks); err != nil {
			t.Fatalf("failed to insert origin chain: %v", err)
		}
		parent := chain.GetBlockByHash(chain.CurrentBlock().ParentHash)
		blocks, _ = core.GenerateChain(chainConfig, parent, engine, genDb, 1, func(i int, gen *core.BlockGen) {
			gen.SetCoinbase(testUserAddress)
		})
		uncle = blocks[0]
	} else {
		_, blocks, _ := core.GenerateChainWithGenesis(gspec, engine, 1, func(i int, gen *core.BlockGen) {
			gen.SetCoinbase(testUserAddress)
		})
		uncle = blocks[0]
	}
	return &testWorkerBackend{
		db:         db,
		chain:      chain,
		txPool:     txpool,
		genesis:    gspec,
		uncleBlock: uncle,
	}
}

func (b *testWorkerBackend) BlockChain() *core.BlockChain { return b.chain }
func (b *testWorkerBackend) TxPool() *txpool.TxPool       { return b.txPool }

func (b *testWorkerBackend) newRandomUncle() *types.Block {
	var parent *types.Block
	cur := b.chain.CurrentBlock()
	if cur.Number.Uint64() == 0 {
		parent = b.chain.Genesis()
	} else {
		parent = b.chain.GetBlockByHash(b.chain.CurrentBlock().ParentHash)
	}
	blocks, _ := core.GenerateChain(b.chain.Config(), parent, b.chain.Engine(), b.db, 1, func(i int, gen *core.BlockGen) {
		var addr = make([]byte, common.AddressLength)
		rand.Read(addr)
		gen.SetCoinbase(common.BytesToAddress(addr))
	})
	return blocks[0]
}

func (b *testWorkerBackend) newRandomTx(creation bool) *types.Transaction {
	gasPrice := big.NewInt(10 * vars.InitialBaseFee)
	txdata := &types.GhostAccountTx{
		Nonce:     b.txPool.Nonce(testBankAddress),
		GasTipCap: gasPrice,
		GasFeeCap: gasPrice,
	}
	if creation {
		txdata.Gas = testGas + testAccountGas
		txdata.Value = big.NewInt(0)
		txdata.Data = common.FromHex(testCode)
	} else {
		txdata.Gas = vars.TxGas + testAccountGas
		txdata.To = &testUserAddress
		txdata.Value = big.NewInt(1000)
	}
	return b.signBankTx(txdata)
}

// signBankTx signs an account transaction of the bank for the backend's chain.
func (b *testWorkerBackend) signBankTx(txdata *types.GhostAccountTx) *types.Transaction {
	return signTestTx(b.chain.Config(), b.chain.Genesis().Hash(), testBankAccountKey, txdata)
}

// bankTransfer returns the bank's transfer of 1000 wei to the user with the
// given nonce, at the initial base fee.
func (b *testWorkerBackend) bankTransfer(nonce uint64) *types.Transaction {
	return b.signBankTx(&types.GhostAccountTx{
		Nonce:     nonce,
		GasTipCap: big.NewInt(vars.InitialBaseFee),
		GasFeeCap: big.NewInt(vars.InitialBaseFee),
		Gas:       vars.TxGas + testAccountGas,
		To:        &testUserAddress,
		Value:     big.NewInt(1000),
	})
}

// pendingTxs returns the transactions in the pool when a test worker starts.
func (b *testWorkerBackend) pendingTxs() []*types.Transaction {
	return []*types.Transaction{b.bankTransfer(0)}
}

// newTxs returns the transactions a test adds to the pool once the worker
// runs.
func (b *testWorkerBackend) newTxs() []*types.Transaction {
	return []*types.Transaction{b.bankTransfer(1)}
}

func newTestWorker(t *testing.T, chainConfig ctypes.ChainConfigurator, engine consensus.Engine, db ethdb.Database, blocks int) (*worker, *testWorkerBackend) {
	backend := newTestWorkerBackend(t, chainConfig, engine, db, blocks)
	backend.txPool.Add(backend.pendingTxs(), true, false)
	w := newWorker(testConfig, chainConfig, engine, backend, new(event.TypeMux), nil, false)
	// The fees of a clique block go to its signer, which a block's importer
	// takes as its author.
	etherbase := testBankAddress
	if _, ok := engine.(*clique.Clique); ok {
		etherbase = testBankSigner
	}
	w.setEtherbase(etherbase)
	return w, backend
}

func TestGenerateBlockAndImportEthash(t *testing.T) {
	testGenerateBlockAndImport(t, false)
}

func TestGenerateBlockAndImportClique(t *testing.T) {
	testGenerateBlockAndImport(t, true)
}

func testGenerateBlockAndImport(t *testing.T, isClique bool) {
	t.Parallel()
	var (
		engine      consensus.Engine
		chainConfig ctypes.ChainConfigurator
		db          = rawdb.NewMemoryDatabase()
	)
	if isClique {
		chainConfig = params.AllCliqueProtocolChanges
		chainConfig.SetCliquePeriod(1)
		chainConfig.SetCliqueEpoch(30000) // PTAL-meowsbits Is this problematically writing to the pointer value?
		engine = clique.New(&ctypes.CliqueConfig{
			Period: chainConfig.GetCliquePeriod(),
			Epoch:  chainConfig.GetCliqueEpoch(),
		}, db)
	} else {
		chainConfig = params.AllEthashProtocolChanges
		engine = ethash.NewFaker()
	}
	w, b := newTestWorker(t, chainConfig, engine, db, 0)
	defer w.close()

	// This test chain imports the mined blocks.
	chain, _ := core.NewBlockChain(rawdb.NewMemoryDatabase(), nil, b.genesis, nil, engine, vm.Config{}, nil, nil)
	defer chain.Stop()

	// Ignore empty commit here for less noise.
	w.skipSealHook = func(task *task) bool {
		return len(task.receipts) == 0
	}

	// Wait for mined blocks.
	sub := w.mux.Subscribe(core.NewMinedBlockEvent{})
	defer sub.Unsubscribe()

	// Start mining!
	w.start()

	for i := 0; i < 5; i++ {
		b.txPool.Add([]*types.Transaction{b.newRandomTx(true)}, true, false)
		b.txPool.Add([]*types.Transaction{b.newRandomTx(false)}, true, false)
		w.postSideBlock(core.ChainSideEvent{Block: b.newRandomUncle()})
		w.postSideBlock(core.ChainSideEvent{Block: b.newRandomUncle()})

		select {
		case ev := <-sub.Chan():
			block := ev.Data.(core.NewMinedBlockEvent).Block
			if _, err := chain.InsertChain([]*types.Block{block}); err != nil {
				t.Fatalf("failed to insert new mined block %d: %v", block.NumberU64(), err)
			}
		case <-time.After(3 * time.Second): // Worker needs 1s to include new changes.
			t.Fatalf("timeout")
		}
	}
}

func TestEmptyWorkEthash(t *testing.T) {
	t.Parallel()
	testEmptyWork(t, ethashChainConfig, ethash.NewFaker())
}
func TestEmptyWorkClique(t *testing.T) {
	t.Parallel()
	testEmptyWork(t, cliqueChainConfig, clique.New(&ctypes.CliqueConfig{
		Period: cliqueChainConfig.GetCliquePeriod(),
		Epoch:  cliqueChainConfig.GetCliqueEpoch(),
	}, rawdb.NewMemoryDatabase()))
}

func testEmptyWork(t *testing.T, chainConfig ctypes.ChainConfigurator, engine consensus.Engine) {
	defer engine.Close()

	w, _ := newTestWorker(t, chainConfig, engine, rawdb.NewMemoryDatabase(), 0)
	defer w.close()

	// The worker may publish any number of block 1 tasks depending on timing:
	// empty ones without the pool transaction, and full ones holding it. Every
	// task must be one or the other, and no empty task may follow a full one.
	var (
		sawTx  bool                     // only touched by the worker's task loop
		taskCh = make(chan struct{}, 1) // signalled when a task holds the pool tx
	)
	checkTask := func(task *task) {
		balance := task.state.GetBalance(testUserAddress)
		switch len(task.receipts) {
		case 0:
			if sawTx {
				t.Errorf("empty task published after the task holding the pool transaction")
			}
			if balance.Cmp(uint256.NewInt(0)) != 0 {
				t.Errorf("account balance mismatch: have %d, want %d", balance, 0)
			}
		case 1:
			if balance.Cmp(uint256.NewInt(1000)) != 0 {
				t.Errorf("account balance mismatch: have %d, want %d", balance, 1000)
			}
			sawTx = true
			select {
			case taskCh <- struct{}{}:
			default:
			}
		default:
			t.Errorf("receipt number mismatch: have %d, want 0 or 1", len(task.receipts))
		}
	}
	w.newTaskHook = func(task *task) {
		if task.block.NumberU64() == 1 {
			checkTask(task)
		}
	}
	w.skipSealHook = func(task *task) bool { return true }
	w.fullTaskHook = func() {
		time.Sleep(100 * time.Millisecond)
	}
	w.start() // Start mining!
	waitForTaskWithTx(t, taskCh, 3*time.Second)
}

// waitForTaskWithTx waits until the worker publishes a block 1 task holding the
// pool transaction, failing the test if none arrives within the timeout.
func waitForTaskWithTx(t *testing.T, taskCh <-chan struct{}, timeout time.Duration) {
	t.Helper()
	select {
	case <-taskCh:
	case <-time.After(timeout):
		t.Error("new task timeout: no task holding the pool transaction")
	}
}

func TestStreamUncleBlock(t *testing.T) {
	ethash := ethash.NewFaker()
	defer ethash.Close()

	w, b := newTestWorker(t, ethashChainConfig, ethash, rawdb.NewMemoryDatabase(), 1)
	defer w.close()

	var taskCh = make(chan struct{}, 3)

	taskIndex := 0
	w.newTaskHook = func(task *task) {
		if task.block.NumberU64() == 2 {
			// The first task is an empty task, the second
			// one has 1 pending tx, the third one has 1 tx
			// and 1 uncle.
			if taskIndex == 2 {
				have := task.block.Header().UncleHash
				want := types.CalcUncleHash([]*types.Header{b.uncleBlock.Header()})
				if have != want {
					t.Errorf("uncle hash mismatch: have %s, want %s", have.Hex(), want.Hex())
				}
			}
			taskCh <- struct{}{}
			taskIndex += 1
		}
	}
	w.skipSealHook = func(task *task) bool {
		return true
	}
	w.fullTaskHook = func() {
		time.Sleep(100 * time.Millisecond)
	}
	w.start()

	for i := 0; i < 2; i += 1 {
		select {
		case <-taskCh:
		case <-time.NewTimer(time.Second).C:
			t.Error("new task timeout")
		}
	}

	w.postSideBlock(core.ChainSideEvent{Block: b.uncleBlock})

	select {
	case <-taskCh:
	case <-time.NewTimer(time.Second).C:
		t.Error("new task timeout")
	}
}

// noUncleEngine is the test ethash faker refusing any block with uncles, as
// RandomX does.
type noUncleEngine struct {
	*ethash.Ethash
}

var errTestUnclesRefused = errors.New("uncles refused")

func (e *noUncleEngine) VerifyUncles(chain consensus.ChainReader, block *types.Block) error {
	if len(block.Uncles()) > 0 {
		return errTestUnclesRefused
	}
	return nil
}

func (e *noUncleEngine) FinalizeAndAssemble(chain consensus.ChainHeaderReader, header *types.Header, state *state.StateDB, txs []*types.Transaction, uncles []*types.Header, receipts []*types.Receipt, withdrawals []*types.Withdrawal) (*types.Block, error) {
	if len(uncles) > 0 {
		return nil, errTestUnclesRefused
	}
	return e.Ethash.FinalizeAndAssemble(chain, header, state, txs, uncles, receipts, withdrawals)
}

// TestSideBlockDoesNotStallRandomXStyleMining checks that a side block kept as
// a possible uncle does not stop an engine refusing uncles from mining: the
// worker must keep the uncle out and still hand the next block to the sealer.
func TestSideBlockDoesNotStallRandomXStyleMining(t *testing.T) {
	engine := &noUncleEngine{ethash.NewFaker()}
	defer engine.Close()

	w, b := newTestWorker(t, ethashChainConfig, engine, rawdb.NewMemoryDatabase(), 1)
	defer w.close()

	taskCh := make(chan *types.Block, 16)
	w.newTaskHook = func(task *task) {
		select {
		case taskCh <- task.block:
		default:
		}
	}
	w.skipSealHook = func(task *task) bool { return true }
	w.start()

	// waitTask waits for a sealing task for the given block number.
	waitTask := func(number uint64) *types.Block {
		t.Helper()
		timeout := time.NewTimer(5 * time.Second)
		defer timeout.Stop()
		for {
			select {
			case block := <-taskCh:
				if block.NumberU64() == number {
					return block
				}
			case <-timeout.C:
				t.Fatalf("no sealing task for block %d", number)
				return nil
			}
		}
	}
	waitTask(2)

	// A side block at height 1, a possible uncle for blocks 2 and 3.
	w.postSideBlock(core.ChainSideEvent{Block: b.newRandomUncle()})

	// A new head at height 2: the worker must build block 3.
	head := b.chain.GetBlockByHash(b.chain.CurrentBlock().Hash())
	blocks, _ := core.GenerateChain(b.chain.Config(), head, engine, b.db, 1, func(i int, gen *core.BlockGen) {
		gen.SetCoinbase(testUserAddress)
	})
	if _, err := b.chain.InsertChain(blocks); err != nil {
		t.Fatalf("failed to insert the new head: %v", err)
	}
	block := waitTask(3)
	if n := len(block.Uncles()); n != 0 {
		t.Fatalf("sealing task for block 3 carries %d uncles, want none", n)
	}
	if block.ParentHash() != blocks[0].Hash() {
		t.Fatalf("sealing task for block 3 has parent %x, want %x", block.ParentHash(), blocks[0].Hash())
	}
}

func TestRegenerateMiningBlockEthash(t *testing.T) {
	testRegenerateMiningBlock(t, ethashChainConfig, ethash.NewFaker())
}

func TestRegenerateMiningBlockClique(t *testing.T) {
	testRegenerateMiningBlock(t, cliqueChainConfig, clique.New(&ctypes.CliqueConfig{
		Period: cliqueChainConfig.GetCliquePeriod(),
		Epoch:  cliqueChainConfig.GetCliqueEpoch(),
	}, rawdb.NewMemoryDatabase()))
}

func testRegenerateMiningBlock(t *testing.T, chainConfig ctypes.ChainConfigurator, engine consensus.Engine) {
	defer engine.Close()

	w, b := newTestWorker(t, chainConfig, engine, rawdb.NewMemoryDatabase(), 0)
	defer w.close()

	var taskCh = make(chan struct{}, 3)

	taskIndex := 0
	w.newTaskHook = func(task *task) {
		if task.block.NumberU64() == 1 {
			// The first task is an empty task, the second
			// one has 1 pending tx, the third one has 2 txs
			if taskIndex == 2 {
				receiptLen, balance := 2, uint256.NewInt(2000)
				if len(task.receipts) != receiptLen {
					t.Errorf("receipt number mismatch: have %d, want %d", len(task.receipts), receiptLen)
				}
				if task.state.GetBalance(testUserAddress).Cmp(balance) != 0 {
					t.Errorf("account balance mismatch: have %d, want %d", task.state.GetBalance(testUserAddress), balance)
				}
			}
			taskCh <- struct{}{}
			taskIndex += 1
		}
	}
	w.skipSealHook = func(task *task) bool {
		return true
	}
	w.fullTaskHook = func() {
		time.Sleep(100 * time.Millisecond)
	}

	w.start()
	// Ignore the first two works
	for i := 0; i < 2; i += 1 {
		select {
		case <-taskCh:
		case <-time.NewTimer(time.Second).C:
			t.Error("new task timeout")
		}
	}
	b.txPool.Add(b.newTxs(), true, false)
	time.Sleep(time.Second)

	select {
	case <-taskCh:
	case <-time.NewTimer(time.Second).C:
		t.Error("new task timeout")
	}
}

func TestAdjustIntervalEthash(t *testing.T) {
	t.Parallel()
	testAdjustInterval(t, ethashChainConfig, ethash.NewFaker())
}

func TestAdjustIntervalClique(t *testing.T) {
	t.Parallel()
	testAdjustInterval(t, cliqueChainConfig, clique.New(&ctypes.CliqueConfig{
		Period: cliqueChainConfig.GetCliquePeriod(),
		Epoch:  cliqueChainConfig.GetCliqueEpoch(),
	}, rawdb.NewMemoryDatabase()))
}

func testAdjustInterval(t *testing.T, chainConfig ctypes.ChainConfigurator, engine consensus.Engine) {
	defer engine.Close()

	w, _ := newTestWorker(t, chainConfig, engine, rawdb.NewMemoryDatabase(), 0)
	defer w.close()

	w.skipSealHook = func(task *task) bool {
		return true
	}
	w.fullTaskHook = func() {
		time.Sleep(100 * time.Millisecond)
	}
	var (
		progress = make(chan struct{}, 10)
		result   = make([]float64, 0, 10)
		index    = 0
		start    atomic.Bool
	)
	w.resubmitHook = func(minInterval time.Duration, recommitInterval time.Duration) {
		// Short circuit if interval checking hasn't started.
		if !start.Load() {
			return
		}
		var wantMinInterval, wantRecommitInterval time.Duration

		switch index {
		case 0:
			wantMinInterval, wantRecommitInterval = 3*time.Second, 3*time.Second
		case 1:
			origin := float64(3 * time.Second.Nanoseconds())
			estimate := origin*(1-intervalAdjustRatio) + intervalAdjustRatio*(origin/0.8+intervalAdjustBias)
			wantMinInterval, wantRecommitInterval = 3*time.Second, time.Duration(estimate)*time.Nanosecond
		case 2:
			estimate := result[index-1]
			min := float64(3 * time.Second.Nanoseconds())
			estimate = estimate*(1-intervalAdjustRatio) + intervalAdjustRatio*(min-intervalAdjustBias)
			wantMinInterval, wantRecommitInterval = 3*time.Second, time.Duration(estimate)*time.Nanosecond
		case 3:
			wantMinInterval, wantRecommitInterval = time.Second, time.Second
		}

		// Check interval
		if minInterval != wantMinInterval {
			t.Errorf("resubmit min interval mismatch: have %v, want %v ", minInterval, wantMinInterval)
		}
		if recommitInterval != wantRecommitInterval {
			t.Errorf("resubmit interval mismatch: have %v, want %v", recommitInterval, wantRecommitInterval)
		}
		result = append(result, float64(recommitInterval.Nanoseconds()))
		index += 1
		progress <- struct{}{}
	}
	w.start()

	time.Sleep(time.Second) // Ensure two tasks have been submitted due to start opt
	start.Store(true)

	w.setRecommitInterval(3 * time.Second)
	select {
	case <-progress:
	case <-time.NewTimer(time.Second).C:
		t.Error("interval reset timeout")
	}

	w.resubmitAdjustCh <- &intervalAdjust{inc: true, ratio: 0.8}
	select {
	case <-progress:
	case <-time.NewTimer(time.Second).C:
		t.Error("interval reset timeout")
	}

	w.resubmitAdjustCh <- &intervalAdjust{inc: false}
	select {
	case <-progress:
	case <-time.NewTimer(time.Second).C:
		t.Error("interval reset timeout")
	}

	w.setRecommitInterval(500 * time.Millisecond)
	select {
	case <-progress:
	case <-time.NewTimer(time.Second).C:
		t.Error("interval reset timeout")
	}
}

func TestGetSealingWorkEthash(t *testing.T) {
	t.Parallel()
	testGetSealingWork(t, ethashChainConfig, ethash.NewFaker())
}

func TestGetSealingWorkClique(t *testing.T) {
	t.Parallel()
	testGetSealingWork(t, cliqueChainConfig, clique.New(&ctypes.CliqueConfig{
		Period: cliqueChainConfig.GetCliquePeriod(),
		Epoch:  cliqueChainConfig.GetCliqueEpoch(),
	}, rawdb.NewMemoryDatabase()))
}

func TestGetSealingWorkPostMerge(t *testing.T) {
	t.Parallel()
	local := (ctypes.ChainConfigurator)(new(goethereum.ChainConfig))
	local.SetEthashTerminalTotalDifficulty(big.NewInt(0))
	testGetSealingWork(t, local, ethash.NewFaker())
}

func testGetSealingWork(t *testing.T, chainConfig ctypes.ChainConfigurator, engine consensus.Engine) {
	defer engine.Close()

	w, b := newTestWorker(t, chainConfig, engine, rawdb.NewMemoryDatabase(), 0)
	defer w.close()

	w.setExtra([]byte{0x01, 0x02})
	w.postSideBlock(core.ChainSideEvent{Block: b.uncleBlock})

	w.skipSealHook = func(task *task) bool {
		return true
	}
	w.fullTaskHook = func() {
		time.Sleep(100 * time.Millisecond)
	}
	timestamp := uint64(time.Now().Unix())
	assertBlock := func(block *types.Block, number uint64, coinbase common.Address, random common.Hash) {
		if block.Time() != timestamp {
			// Sometime the timestamp will be mutated if the timestamp
			// is even smaller than parent block's. It's OK.
			t.Logf("Invalid timestamp, want %d, get %d", timestamp, block.Time())
		}
		if len(block.Uncles()) != 0 {
			t.Error("Unexpected uncle block")
		}
		_, isClique := engine.(*clique.Clique)
		if !isClique {
			if len(block.Extra()) != 2 {
				t.Error("Unexpected extra field")
			}
			if block.Coinbase() != coinbase {
				t.Errorf("Unexpected coinbase got %x want %x", block.Coinbase(), coinbase)
			}
		} else {
			if block.Coinbase() != (common.Address{}) {
				t.Error("Unexpected coinbase")
			}
		}
		if !isClique {
			if block.MixDigest() != random {
				t.Error("Unexpected mix digest")
			}
		}
		if block.Nonce() != 0 {
			t.Error("Unexpected block nonce")
		}
		if block.NumberU64() != number {
			t.Errorf("Mismatched block number, want %d got %d", number, block.NumberU64())
		}
	}
	var cases = []struct {
		parent       common.Hash
		coinbase     common.Address
		random       common.Hash
		expectNumber uint64
		expectErr    bool
	}{
		{
			b.chain.Genesis().Hash(),
			common.HexToAddress("0xdeadbeef"),
			common.HexToHash("0xcafebabe"),
			uint64(1),
			false,
		},
		{
			b.chain.CurrentBlock().Hash(),
			common.HexToAddress("0xdeadbeef"),
			common.HexToHash("0xcafebabe"),
			b.chain.CurrentBlock().Number.Uint64() + 1,
			false,
		},
		{
			b.chain.CurrentBlock().Hash(),
			common.Address{},
			common.HexToHash("0xcafebabe"),
			b.chain.CurrentBlock().Number.Uint64() + 1,
			false,
		},
		{
			b.chain.CurrentBlock().Hash(),
			common.Address{},
			common.Hash{},
			b.chain.CurrentBlock().Number.Uint64() + 1,
			false,
		},
		{
			common.HexToHash("0xdeadbeef"),
			common.HexToAddress("0xdeadbeef"),
			common.HexToHash("0xcafebabe"),
			0,
			true,
		},
	}

	// This API should work even when the automatic sealing is not enabled
	for _, c := range cases {
		r := w.getSealingBlock(&generateParams{
			parentHash:  c.parent,
			timestamp:   timestamp,
			coinbase:    c.coinbase,
			random:      c.random,
			withdrawals: nil,
			beaconRoot:  nil,
			noTxs:       false,
			forceTime:   true,
		})
		if c.expectErr {
			if r.err == nil {
				t.Error("Expect error but get nil")
			}
		} else {
			if r.err != nil {
				t.Errorf("Unexpected error %v", r.err)
			}
			assertBlock(r.block, c.expectNumber, c.coinbase, c.random)
		}
	}

	// This API should work even when the automatic sealing is enabled
	w.start()
	for _, c := range cases {
		r := w.getSealingBlock(&generateParams{
			parentHash:  c.parent,
			timestamp:   timestamp,
			coinbase:    c.coinbase,
			random:      c.random,
			withdrawals: nil,
			beaconRoot:  nil,
			noTxs:       false,
			forceTime:   true,
		})
		if c.expectErr {
			if r.err == nil {
				t.Error("Expect error but get nil")
			}
		} else {
			if r.err != nil {
				t.Errorf("Unexpected error %v", r.err)
			}
			assertBlock(r.block, c.expectNumber, c.coinbase, c.random)
		}
	}
}

// TestWorkerIncludesPendingReveal checks that the worker takes a reveal, which
// has no account, from the reveal pool into the block it builds, ahead of the
// ordinary transactions, and that the block imports.
func TestWorkerIncludesPendingReveal(t *testing.T) {
	t.Cleanup(ghostpriv.SetVerifier(ghostprivtest.Verifier{}))

	var (
		gspec    = ghost.InternalNetGenesis()
		engine   = ethash.NewFaker()
		oneGhost = new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
		chainID  = gspec.Config.GetChainID()
	)
	gspec.Alloc = genesisT.GenesisAlloc{testBankAddress: {Balance: new(big.Int).Mul(oneGhost, big.NewInt(100))}}
	genesisHash := core.GenesisToBlock(gspec, nil).Hash()
	signed := func(nonce uint64, to common.Address, value *big.Int, data []byte, gas uint64) *types.Transaction {
		return signTestTx(gspec.Config, genesisHash, testBankAccountKey, &types.GhostAccountTx{
			Nonce:     nonce,
			GasTipCap: big.NewInt(vars.InitialBaseFee),
			GasFeeCap: big.NewInt(100 * vars.InitialBaseFee),
			Gas:       gas,
			To:        &to,
			Value:     value,
			Data:      data,
		})
	}
	commitData, err := ghostpriv.SaltedCommitData(ghosttree.K("ghost/test-coin-f", []byte("worker")), make([]byte, ghostpriv.SaltSize), make([]byte, ghostpriv.NoteSize))
	if err != nil {
		t.Fatal(err)
	}
	commit := signed(0, ghost.CommitEntryAddress, oneGhost, commitData, 60_000+testAccountGas+ghost.CommitExecutionGas)

	// Block 1 commits one GHOST, so that the hidden set holds what the
	// reveal takes.
	_, blocks, _ := core.GenerateChainWithGenesis(gspec, engine, 1, func(i int, b *core.BlockGen) {
		b.SetCoinbase(testUserAddress)
		b.AddTx(commit)
	})
	db := rawdb.NewMemoryDatabase()
	chain, err := core.NewBlockChain(db, nil, gspec, nil, engine, vm.Config{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	if _, err := chain.InsertChain(blocks); err != nil {
		t.Fatal(err)
	}
	ghostPool := ghostpool.New(chain)
	pool, err := txpool.New(testTxPoolConfig.PriceLimit, chain, []txpool.SubPool{legacypool.New(testTxPoolConfig, chain), ghostPool})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	backend := &testWorkerBackend{db: db, chain: chain, txPool: pool, genesis: gspec}

	// A reveal for block 2, which is in the genesis's fee window.
	genesis := chain.Genesis()
	fee, err := ghostpriv.WindowFee(genesis.BaseFee())
	if err != nil {
		t.Fatal(err)
	}
	out := uint256.NewInt(1_000_000)
	recipient := common.Address{0x52, 0x45, 0x56}
	r := &ghostpriv.Reveal{
		Version:      ghostpriv.RevealVersion,
		RemainderTag: [16]byte{0x7a, 0x01},
		ChainID:      chainID.Uint64(),
		Marker:       ghosttree.K("ghost/test-marker", []byte("synthetic worker marker")),
		Root:         *genesis.Header().CoinTreeRoot,
		Remainder:    ghosttree.K("ghost/test-remainder", []byte("synthetic worker remainder")),
		Recipient:    recipient,
		Out:          out,
		Fee:          fee.Total,
	}
	r.Proof = ghostprivtest.Proof(r.BindingDigest(chainID.Uint64(), genesis.Hash()))
	envelope, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	reveal, err := types.NewGhostRevealTx(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if genesis.Hash() != genesisHash {
		t.Fatalf("genesis hash %x, the transactions are signed for %x", genesis.Hash(), genesisHash)
	}
	transfer := signed(1, testUserAddress, big.NewInt(1000), nil, vars.TxGas+testAccountGas)
	for i, err := range pool.Add([]*types.Transaction{transfer, reveal}, true, true) {
		if err != nil {
			t.Fatalf("transaction %d refused by the pool: %v", i, err)
		}
	}

	config := *testConfig
	config.GasCeil = ghost.InternalNetGasLimit
	w := newWorker(&config, gspec.Config, engine, backend, new(event.TypeMux), nil, false)
	defer w.close()

	parent := chain.CurrentBlock()
	coinbase := common.Address{0xc0, 0x1b}
	res := w.getSealingBlock(&generateParams{
		parentHash: parent.Hash(),
		timestamp:  parent.Time + 1,
		coinbase:   coinbase,
		noUncle:    true,
	})
	if res.err != nil {
		t.Fatalf("building the block: %v", res.err)
	}
	block := res.block
	txs := block.Transactions()
	if len(txs) != 2 || txs[0].Hash() != reveal.Hash() || txs[1].Hash() != transfer.Hash() {
		t.Fatalf("block carries %d transactions, want the reveal then the transfer", len(txs))
	}
	if want := uint64(types.GhostRevealGas+vars.TxGas) + testAccountGas; block.GasUsed() != want {
		t.Fatalf("block gas used %d, want %d", block.GasUsed(), want)
	}

	// The block passes block processing on import.
	if _, err := chain.InsertChain(types.Blocks{block}); err != nil {
		t.Fatalf("built block not imported: %v", err)
	}
	st, err := chain.State()
	if err != nil {
		t.Fatal(err)
	}
	if got := st.GetBalance(recipient); !got.Eq(out) {
		t.Fatalf("recipient balance %v, want %v", got, out)
	}
	if !ghosttree.IsSpent(st, ghosttree.Coin, r.Marker) {
		t.Fatal("the reveal's marker is not spent")
	}
	receipts := chain.GetReceiptsByHash(block.Hash())
	if len(receipts) != 2 || receipts[0].Type != types.GhostRevealTxType || receipts[0].Status != types.ReceiptStatusSuccessful || len(receipts[0].Logs) != 1 {
		t.Fatal("the reveal has no successful typed receipt with its log")
	}

	// On the new head the pool drops the mined reveal.
	ghostPool.Reset(parent, chain.CurrentBlock())
	if ghostPool.Has(reveal.Hash()) {
		t.Fatal("the reveal pool still holds the mined reveal")
	}
}

// TestWorkerIncludesPendingBundle checks that the miner worker takes a
// multi-reveal 0x55 bundle from the reveal pool into a 30M-gas block,
// executes all reveals, credits both recipients and the coinbase tips, and
// produces a block that imports cleanly.
func TestWorkerIncludesPendingBundle(t *testing.T) {
	t.Cleanup(ghostpriv.SetVerifier(ghostprivtest.Verifier{}))

	var (
		gspec    = ghost.InternalNetGenesis()
		engine   = ethash.NewFaker()
		oneGhost = new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
		chainID  = gspec.Config.GetChainID()
	)
	gspec.Alloc = genesisT.GenesisAlloc{testBankAddress: {Balance: new(big.Int).Mul(oneGhost, big.NewInt(100))}}
	genesisHash := core.GenesisToBlock(gspec, nil).Hash()
	signed := func(nonce uint64, to common.Address, value *big.Int, data []byte, gas uint64) *types.Transaction {
		return signTestTx(gspec.Config, genesisHash, testBankAccountKey, &types.GhostAccountTx{
			Nonce:     nonce,
			GasTipCap: big.NewInt(vars.InitialBaseFee),
			GasFeeCap: big.NewInt(100 * vars.InitialBaseFee),
			Gas:       gas,
			To:        &to,
			Value:     value,
			Data:      data,
		})
	}
	commitData, err := ghostpriv.SaltedCommitData(ghosttree.K("ghost/test-coin-f", []byte("worker-bundle")), make([]byte, ghostpriv.SaltSize), make([]byte, ghostpriv.NoteSize))
	if err != nil {
		t.Fatal(err)
	}
	commit := signed(0, ghost.CommitEntryAddress, new(big.Int).Mul(oneGhost, big.NewInt(2)), commitData, 60_000+testAccountGas+ghost.CommitExecutionGas)

	_, blocks, _ := core.GenerateChainWithGenesis(gspec, engine, 1, func(i int, b *core.BlockGen) {
		b.SetCoinbase(testUserAddress)
		b.AddTx(commit)
	})
	db := rawdb.NewMemoryDatabase()
	chain, err := core.NewBlockChain(db, nil, gspec, nil, engine, vm.Config{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	if _, err := chain.InsertChain(blocks); err != nil {
		t.Fatal(err)
	}
	ghostPool := ghostpool.New(chain)
	pool, err := txpool.New(testTxPoolConfig.PriceLimit, chain, []txpool.SubPool{legacypool.New(testTxPoolConfig, chain), ghostPool})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	backend := &testWorkerBackend{db: db, chain: chain, txPool: pool, genesis: gspec}

	genesis := chain.Genesis()
	fee, err := ghostpriv.WindowFee(genesis.BaseFee())
	if err != nil {
		t.Fatal(err)
	}
	out1, out2 := uint256.NewInt(1_000_000), uint256.NewInt(2_000_000)
	rec1, rec2 := common.Address{0x55, 0x01}, common.Address{0x55, 0x02}
	r1 := &ghostpriv.Reveal{
		Version:      ghostpriv.RevealVersion,
		RemainderTag: [16]byte{0x7a, 0x01},
		ChainID:      chainID.Uint64(),
		Marker:       ghosttree.K("ghost/test-marker", []byte("worker bundle 1")),
		Root:         *genesis.Header().CoinTreeRoot,
		Remainder:    ghosttree.K("ghost/test-remainder", []byte("worker bundle rem 1")),
		Recipient:    rec1,
		Out:          out1,
		Fee:          fee.Total,
	}
	r2 := &ghostpriv.Reveal{
		Version:      ghostpriv.RevealVersion,
		RemainderTag: [16]byte{0x7a, 0x02},
		ChainID:      chainID.Uint64(),
		Marker:       ghosttree.K("ghost/test-marker", []byte("worker bundle 2")),
		Root:         *genesis.Header().CoinTreeRoot,
		Remainder:    ghosttree.K("ghost/test-remainder", []byte("worker bundle rem 2")),
		Recipient:    rec2,
		Out:          out2,
		Fee:          fee.Total,
	}
	bundle := &ghostpriv.Bundle{
		Version: ghostpriv.BundleVersion,
		ChainID: chainID.Uint64(),
		Reveals: []*ghostpriv.Reveal{r1, r2},
	}
	bundle.Proof = ghostprivtest.BundleProof(bundle.Inputs(chainID.Uint64(), genesis.Hash()).Binding)
	benv, err := bundle.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	btx, err := types.NewGhostBundleTx(benv)
	if err != nil {
		t.Fatal(err)
	}
	transfer := signed(1, testUserAddress, big.NewInt(1000), nil, vars.TxGas+testAccountGas)
	for i, err := range pool.Add([]*types.Transaction{transfer, btx}, true, true) {
		if err != nil {
			t.Fatalf("transaction %d refused by the pool: %v", i, err)
		}
	}

	config := *testConfig
	config.GasCeil = ghost.InternalNetGasLimit
	w := newWorker(&config, gspec.Config, engine, backend, new(event.TypeMux), nil, false)
	defer w.close()

	parent := chain.CurrentBlock()
	coinbase := common.Address{0xc0, 0x55}
	res := w.getSealingBlock(&generateParams{
		parentHash: parent.Hash(),
		timestamp:  parent.Time + 1,
		coinbase:   coinbase,
		noUncle:    true,
	})
	if res.err != nil {
		t.Fatalf("building the block with bundle: %v", res.err)
	}
	block := res.block
	txs := block.Transactions()
	if len(txs) != 2 || txs[0].Hash() != btx.Hash() || txs[1].Hash() != transfer.Hash() {
		t.Fatalf("block carries %d transactions, want the bundle then the transfer", len(txs))
	}
	if want := types.GhostBundleGas(2) + vars.TxGas + testAccountGas; block.GasUsed() != want {
		t.Fatalf("block gas used %d, want %d", block.GasUsed(), want)
	}
	if _, err := chain.InsertChain(types.Blocks{block}); err != nil {
		t.Fatalf("built bundle block not imported: %v", err)
	}
	st, err := chain.State()
	if err != nil {
		t.Fatal(err)
	}
	if !st.GetBalance(rec1).Eq(out1) || !st.GetBalance(rec2).Eq(out2) {
		t.Fatalf("bundle recipients credited %v and %v, want %v and %v", st.GetBalance(rec1), st.GetBalance(rec2), out1, out2)
	}
	if !ghosttree.IsSpent(st, ghosttree.Coin, r1.Marker) || !ghosttree.IsSpent(st, ghosttree.Coin, r2.Marker) {
		t.Fatal("bundle markers were not spent")
	}
	receipts := chain.GetReceiptsByHash(block.Hash())
	if len(receipts) != 2 || receipts[0].Type != types.GhostBundleTxType || receipts[0].Status != types.ReceiptStatusSuccessful || len(receipts[0].Logs) != 2 {
		t.Fatalf("bundle receipt invalid: %+v", receipts[0])
	}
	ghostPool.Reset(parent, chain.CurrentBlock())
	if ghostPool.Has(btx.Hash()) {
		t.Fatal("the reveal pool still holds the mined bundle")
	}
}
