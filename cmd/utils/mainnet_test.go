package utils

import (
	"flag"
	"testing"

	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/params/ghost"
	"github.com/urfave/cli/v2"
)

func TestMainNetBootnodes(t *testing.T) {
	set := flag.NewFlagSet("geth", flag.ContinueOnError)
	for _, f := range []cli.Flag{GhostMainNetFlag, BootnodesFlag} {
		if err := f.Apply(set); err != nil {
			t.Fatal(err)
		}
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	var testnet, mainnet p2p.Config
	setBootstrapNodes(ctx, &testnet)
	if len(testnet.BootstrapNodes) == 0 || len(testnet.BootstrapNodes) != len(ghost.TestNetBootnodes) {
		t.Fatal("missing default test seeds")
	}
	if err := ctx.Set(GhostMainNetFlag.Name, "headers"); err != nil {
		t.Fatal(err)
	}
	setBootstrapNodes(ctx, &mainnet)
	if len(mainnet.BootstrapNodes) != 0 {
		t.Fatal("mainnet inherited test seeds")
	}
	// Use an existing syntactically valid peer. No network access.
	mainnet.BootstrapNodes = testnet.BootstrapNodes[:1]
	setBootstrapNodes(ctx, &mainnet)
	if len(mainnet.BootstrapNodes) != 1 {
		t.Fatal("configured seed ignored")
	}
	if err := ctx.Set(BootnodesFlag.Name, ""); err != nil {
		t.Fatal(err)
	}
	setBootstrapNodes(ctx, &mainnet)
	if len(mainnet.BootstrapNodes) != 0 {
		t.Fatal("explicit empty seed list ignored")
	}
}
