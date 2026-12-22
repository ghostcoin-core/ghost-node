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

//go:build linux

package install

import (
	"os/exec"
	"testing"
)

// The offline command has a separate module so its dependencies are never
// linked into the node or installer. Include its checks in the installer
// tests, including the scoped installer checks.
func TestOfflineRecoveryModule(t *testing.T) {
	for _, args := range [][]string{
		{"vet", "-mod=readonly", "./..."},
		{"test", "-mod=readonly", "-count=1", "./..."},
	} {
		cmd := exec.Command("go", args...)
		cmd.Dir = "recovery"
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go %v: %v\n%s", args, err, out)
		}
	}
}
