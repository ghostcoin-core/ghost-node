// Copyright 2026 The go-ethereum Authors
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

package main

import (
	"bytes"
	"testing"

	"github.com/ethereum/go-ethereum/eth/ethconfig"
)

func TestNodeRestoreConfig(t *testing.T) {
	found := false
	for _, flag := range app.Flags {
		for _, name := range flag.Names() {
			if name == "ghost.restore-mib" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("missing restore budget option")
	}
	for _, mib := range []uint64{0, 1024} {
		var cfg, back gethConfig
		cfg.Eth = ethconfig.Defaults
		cfg.Eth.GhostRestoreMiB = mib
		data, err := tomlSettings.Marshal(&cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := tomlSettings.NewDecoder(bytes.NewReader(data)).Decode(&back); err != nil || back.Eth.GhostRestoreMiB != mib {
			t.Fatalf("round trip %d got %d, err=%v", mib, back.Eth.GhostRestoreMiB, err)
		}
	}
}
