package ethconfig

import (
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/internal/ghostgenesis"
	"github.com/ethereum/go-ethereum/params/ghost"
	"github.com/ethereum/go-ethereum/params/types/ctypes"
	"github.com/ethereum/go-ethereum/params/types/genesisT"
	"github.com/ethereum/go-ethereum/triedb"
)

// A historical comparison, not a launch date.
const historicalTime = 1792160678

func historicalHeaders(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../cmd/ghost-genesis/testdata/historical.headers.hex")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(strings.Join(strings.Fields(string(b)), ""))
	if err != nil || len(raw) != 20*ghostgenesis.BitcoinHeaderSize {
		t.Fatalf("invalid historical headers: %v", err)
	}
	return raw
}

func headerFile(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "headers")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMainNetDisabledUntilFreeze(t *testing.T) {
	id := ghost.MainNetConfig().GetChainID()
	if ghost.MainNetLaunchTime != 0 || PublicNetwork(id) {
		t.Fatal("an announced launch requires a reviewed change to the freeze tests")
	}
	if _, err := consensusParams(id); !errors.Is(err, errMainNetUnscheduled) {
		t.Fatalf("consensus before freeze: %v", err)
	}
	c := Defaults
	if err := c.SelectMainNet(headerFile(t, historicalHeaders(t))); !errors.Is(err, errMainNetUnscheduled) {
		t.Fatalf("selection before freeze: %v", err)
	}
	if c.Genesis != nil || c.NetworkId != 0 || c.mainNetGenesis != (common.Hash{}) {
		t.Fatal("disabled selection changed default network")
	}
}

func TestMainNetOnlyVerifiedRandomX(t *testing.T) {
	id := ghost.MainNetConfig().GetChainID()
	for _, tc := range []struct {
		mode     ethash.Mode
		clique   *ctypes.CliqueConfig
		noverify bool
	}{
		{ethash.ModeShared, nil, false},
		{ethash.ModeTest, nil, false},
		{ethash.ModeFake, nil, false},
		{ethash.ModeNormal, &ctypes.CliqueConfig{}, false},
		{ethash.ModeNormal, nil, true},
	} {
		e, err := CreateConsensusEngine(nil, &ethash.Config{PowMode: tc.mode}, tc.clique, id, nil, tc.noverify, nil)
		if e != nil || err == nil || !strings.Contains(err.Error(), "verified RandomX") {
			t.Fatalf("accepted alternate engine %+v: %v", tc, err)
		}
	}
}

func TestMainNetRequiresDerivation(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	c := Defaults
	other := ghost.MainNetConfig()
	other.NetworkID = ghost.TestNetChainID
	other.ChainID.SetUint64(ghost.TestNetChainID)
	if err := c.CheckMainNet(other, db); err != nil {
		t.Fatalf("test network: %v", err)
	}
	chainOnly, networkOnly := ghost.MainNetConfig(), ghost.MainNetConfig()
	chainOnly.NetworkID = ghost.TestNetChainID
	networkOnly.ChainID.SetUint64(ghost.TestNetChainID)
	if c.CheckMainNet(ghost.MainNetConfig(), db) == nil || c.CheckMainNet(chainOnly, db) == nil ||
		c.CheckMainNet(networkOnly, db) == nil {
		t.Fatal("accepted a reserved chain or network ID without derivation")
	}
	c.NetworkId = ghost.MainNetChainID
	if c.CheckMainNet(other, db) == nil {
		t.Fatal("accepted manual peer network")
	}
	c.NetworkId = 0
	c.Genesis = &genesisT.Genesis{Config: ghost.MainNetConfig()}
	if c.CheckMainNet(other, db) == nil {
		t.Fatal("accepted manual genesis")
	}
}

func TestMainNetHeaderRequirements(t *testing.T) {
	b := historicalHeaders(t)
	path := headerFile(t, b)
	bigFile := headerFile(t, nil)
	if err := os.Truncate(bigFile, 80*100001); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path string
		launch     uint64
		now        int64
		want       error
	}{
		{"no freeze", path, 0, historicalTime, errMainNetUnscheduled},
		{"early", path, historicalTime, historicalTime - 1, nil},
		{"invalid clock", path, historicalTime, -1, nil},
		{"missing", "", historicalTime, historicalTime, nil},
		{"directory", t.TempDir(), historicalTime, historicalTime, nil},
		{"too large", bigFile, historicalTime, historicalTime, nil},
		{"empty", headerFile(t, nil), historicalTime, historicalTime, nil},
		{"partial", headerFile(t, b[:len(b)-1]), historicalTime, historicalTime, nil},
		{"wrong checkpoint", headerFile(t, b[80:]), historicalTime, historicalTime, nil},
		{"only five confirmations", headerFile(t, b[:len(b)-80]), historicalTime, historicalTime, ghostgenesis.ErrTooFewConfirmations},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Defaults
			err := c.selectMainNet(tc.path, tc.launch, tc.now)
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("selection: %v", err)
			}
			if c.Genesis != nil || c.NetworkId != 0 || c.mainNetGenesis != (common.Hash{}) {
				t.Fatal("failed selection changed configuration")
			}
		})
	}
	for _, c := range []Config{{NetworkId: ghost.TestNetChainID}, {Genesis: &genesisT.Genesis{}}} {
		if c.selectMainNet(path, historicalTime, historicalTime) == nil {
			t.Fatal("accepted a conflicting network or genesis")
		}
	}
}

func TestMainNetHistoricalStartup(t *testing.T) {
	dir := t.TempDir()
	headers := headerFile(t, historicalHeaders(t))
	want := common.HexToHash("d5f2a2f5974b3517c16a6a0a4fb2f95ecf9af0b00c996cc604b572f59969e3a0")
	for _, phase := range []string{"initialize", "reopen"} {
		if !t.Run(phase, func(t *testing.T) {
			db, err := rawdb.NewLevelDBDatabase(dir, 16, 16, "", false)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			trie := triedb.NewDatabase(db, nil)
			defer trie.Close()
			c := Defaults
			if err := c.selectMainNet(headers, historicalTime, historicalTime); err != nil {
				t.Fatal(err)
			}
			if c.mainNetGenesis != want || c.NetworkId != ghost.MainNetChainID || len(c.Genesis.Alloc) != 0 {
				t.Fatal("unexpected genesis, allocation or network ID")
			}
			// Match the configuration reads in SetEthConfig and eth.New.
			c.NetworkId = *c.Genesis.GetNetworkID()
			c.Genesis.GetSupportedProtocolVersions()
			c.Genesis.GetEthashECIP1099Transition()
			if _, err := core.LoadCliqueConfig(db, c.Genesis); err != nil {
				t.Fatal(err)
			}
			profile, err := core.LoadChainConfig(db, c.Genesis)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.CheckMainNet(profile, db); err != nil {
				t.Fatal(err)
			}
			if _, hash, err := core.SetupGenesisBlock(db, trie, c.Genesis); err != nil || hash != want {
				t.Fatalf("got genesis %s, error %v", hash, err)
			}
			if Defaults.CheckMainNet(profile, db) == nil {
				t.Fatal("stored chain opened without local evidence")
			}
			modified := ghost.MainNetConfig()
			modified.EIP155Block = big.NewInt(1)
			if c.CheckMainNet(modified, db) == nil {
				t.Fatal("accepted a different stored fork schedule with the same block hash")
			}
			rawdb.WriteCanonicalHash(db, ghost.TestNetGenesisHash, 0)
			if c.CheckMainNet(profile, db) == nil {
				t.Fatal("accepted a different stored genesis")
			}
			rawdb.WriteCanonicalHash(db, want, 0)
			c.Genesis.Timestamp++
			if c.CheckMainNet(profile, db) == nil {
				t.Fatal("accepted a changed genesis")
			}
		}) {
			break
		}
	}
}
