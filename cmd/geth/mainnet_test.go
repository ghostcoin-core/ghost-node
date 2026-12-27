package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/cmd/utils"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/params/ghost"
	"github.com/urfave/cli/v2"
)

func TestGhostMainNetCLIRefusal(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "genesis.json")
	manual := ghost.TestNetGenesis()
	manual.Config = ghost.MainNetConfig()
	input, err := json.Marshal(manual)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, input, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"disabled", []string{"--ghost.mainnet=unused", "dumpconfig"}, "no launch time is frozen"},
		{"manual", []string{"init", file}, "cannot be initialized from a genesis file"},
		{"network", []string{fmt.Sprintf("--networkid=%d", ghost.MainNetChainID), "dumpconfig"}, "ID alone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := filepath.Join(dir, tc.name)
			cmd := runGeth(t, append([]string{"--datadir", data}, tc.args...)...)
			cmd.ExpectRegexp(tc.want)
			cmd.WaitExit()
			if cmd.ExitStatus() == 0 {
				t.Fatal("command succeeded")
			}
			if _, err := os.Stat(data); !os.IsNotExist(err) {
				t.Fatal("refusal must precede opening the data directory")
			}
		})
	}
}

func TestGhostMainNetSelection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		network uint64
		want    string
	}{
		{"default", nil, 0, ""},
		{"testnet", nil, ghost.TestNetChainID, ""},
		{"config", nil, ghost.MainNetChainID, "ID alone"},
		{"network", []string{fmt.Sprintf("--networkid=%d", ghost.MainNetChainID)}, 0, "ID alone"},
		{"missing directory", []string{"--ghost.mainnet=headers"}, 0, "--datadir"},
		{"empty directory", []string{"--ghost.mainnet=headers", "--datadir="}, 0, "--datadir"},
		{"default directory", []string{"--ghost.mainnet=headers", "--datadir=" + node.DefaultConfig.DataDir}, 0, "--datadir"},
		{"developer", []string{"--ghost.mainnet=headers", "--datadir=node", "--dev"}, 0, "developer mode"},
		{"developer PoW", []string{"--ghost.mainnet=headers", "--datadir=node", "--dev.pow"}, 0, "developer mode"},
		{"both", []string{"--ghost.mainnet=headers", "--datadir=node", "--networkid=0"}, 0, "--networkid"},
		{"before freeze", []string{"--ghost.mainnet=headers", "--datadir=node"}, 0, "no launch time"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := flag.NewFlagSet("geth", flag.ContinueOnError)
			dir := *utils.DataDirFlag
			for _, f := range []cli.Flag{utils.GhostMainNetFlag, &dir, utils.NetworkIdFlag, utils.DeveloperFlag, utils.DeveloperPoWFlag} {
				if err := f.Apply(set); err != nil {
					t.Fatal(err)
				}
			}
			if err := set.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			cfg := ethconfig.Defaults
			cfg.NetworkId = tc.network
			err := selectGhostNetwork(cli.NewContext(app, set, nil), &cfg)
			if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if cfg.NetworkId != tc.network || cfg.Genesis != nil {
				t.Fatal("selection changed network or genesis")
			}
		})
	}
}
