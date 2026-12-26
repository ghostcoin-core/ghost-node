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

package rawdb

import (
	"bytes"
	"errors"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func TestGhostTreePageRootCopy(t *testing.T) {
	key := ghostTreePageRootKey(1, 12, 2)
	fail := errors.New("read error")
	for _, test := range []struct {
		name              string
		key               []byte
		size              int
		readErr, valueErr error
	}{
		{"complete", key, common.HashLength, nil, nil},
		{"short", key, common.HashLength - 1, nil, nil},
		{"long", key, common.HashLength + 1, nil, nil},
		{"gap", ghostTreePageRootKey(1, 12, 3), common.HashLength, nil, nil},
		{"other tree", ghostTreePageRootKey(1, 13, 2), common.HashLength, nil, nil},
		{"read error", key, common.HashLength, fail, nil},
		{"value error", key, common.HashLength, nil, fail},
	} {
		t.Run(test.name, func(t *testing.T) {
			value := bytes.Repeat([]byte{0x5a}, test.size)
			probe := &leafProbe{key: test.key, value: value, err: test.readErr, valueErr: test.valueErr}
			r := GhostTreeLeafRange{it: probe, prefix: key[:len(key)-4]}
			var got, want [4]common.Hash
			end := 2
			if test.readErr == nil && test.valueErr == nil && bytes.Equal(test.key, key) && len(value) == common.HashLength {
				end = 3
				want[2] = common.BytesToHash(value)
			}
			next, err := r.copyPageRoots(got[:], 2, 3)
			clear(value) // The iterator's borrowed storage may now be reused.
			if got != want || next != end || probe.releases != 1 {
				t.Fatalf("next %d, releases %d, values %x", next, probe.releases, got)
			}
			wantErr := test.readErr
			if wantErr == nil {
				wantErr = test.valueErr
			}
			if !errors.Is(err, wantErr) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
