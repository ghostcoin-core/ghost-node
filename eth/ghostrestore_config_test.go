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

package eth

import (
	"testing"

	"github.com/ethereum/go-ethereum/eth/ethconfig"
)

func TestNodeRestoreOptIn(t *testing.T) {
	for _, tc := range []struct {
		module           bool
		mib              uint64
		enabled, invalid bool
	}{
		{true, ethconfig.Defaults.GhostRestoreMiB, false, false},
		{false, 0, false, false},
		{false, 1024, false, true},
		{true, 1, false, true},
		{true, 1024, true, false},
	} {
		s, err := newRestoreService(nil, nil, nil, tc.module, tc.mib)
		if (s != nil) != tc.enabled || (err != nil) != tc.invalid {
			t.Errorf("%+v got enabled=%v, err=%v", tc, s != nil, err)
		}
	}
}
