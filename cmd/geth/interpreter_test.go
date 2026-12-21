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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/eth"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
)

func TestNodeInterpreterFlagsRemoved(t *testing.T) {
	for _, flag := range app.Flags {
		for _, name := range flag.Names() {
			if name == "vm.evm" || name == "vm.ewasm" {
				t.Errorf("geth still accepts --%s", name)
			}
		}
	}
}

func TestNodeInterpreterConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	for _, tc := range []struct {
		settings string
		reject   bool
	}{
		{"", false},
		{"EVMInterpreter = ''\nEWASMInterpreter = ''", false},
		{"EVMInterpreter = 'other'", true},
		{"EWASMInterpreter = 'other'", true},
		{"EWASMInterpreter = ' '\nEVMInterpreter = 'other'", true},
	} {
		if err := os.WriteFile(path, []byte("[Eth]\n"+tc.settings+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var cfg gethConfig
		err := loadConfig(path, &cfg)
		if !tc.reject && err != nil {
			t.Fatalf("old defaults rejected: %v", err)
		}
		if tc.reject && (err == nil || !strings.Contains(err.Error(), "built-in interpreter")) {
			t.Fatalf("settings %q, expected interpreter refusal, got %v", tc.settings, err)
		}
	}
}

func TestNodeInterpreterProgrammatic(t *testing.T) {
	for _, cfg := range []ethconfig.Config{{EVMInterpreter: "other"}, {EWASMInterpreter: "other"}} {
		// No stack or database is needed for this check.
		if _, err := eth.New(nil, &cfg); err == nil || !strings.Contains(err.Error(), "built-in interpreter") {
			t.Fatalf("expected interpreter refusal, got %v", err)
		}
	}
}
