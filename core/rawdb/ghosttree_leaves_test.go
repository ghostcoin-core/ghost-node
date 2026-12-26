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
	"math"
	"testing"
)

type leafProbe struct {
	key, value       []byte
	err, valueErr    error
	values, releases int
}

func (p *leafProbe) Next() bool    { return p.key != nil }
func (p *leafProbe) Key() []byte   { return p.key }
func (p *leafProbe) Value() []byte { p.values++; p.err = p.valueErr; return p.value }
func (p *leafProbe) Error() error  { return p.err }
func (p *leafProbe) Release()      { p.releases++ }

func TestGhostTreeLeafRangeNext(t *testing.T) {
	const max = math.MaxUint32
	expected := ghostTreeLeafKey(1, math.MaxUint64, max)
	prefix := expected[:len(expected)-4]
	earlier := ghostTreeLeafKey(1, math.MaxUint64, max-1)
	other := ghostTreeLeafKey(1, 0, max)
	stop := errors.New("read error")
	for _, tt := range []struct {
		name              string
		key               []byte
		position          uint32
		readErr, valueErr error
		want              bool
	}{
		{"last", expected, max, nil, nil, true},
		{"empty", nil, max, nil, nil, false},
		{"earlier", earlier, max, nil, nil, false},
		{"missing", expected, max - 1, nil, nil, false},
		{"other tree", other, max, nil, nil, false},
		{"short key", prefix, max, nil, nil, false},
		{"long key", append(bytes.Clone(expected), 0), max, nil, nil, false},
		{"iterator error", nil, max, stop, nil, false},
		{"key error", expected, max, stop, nil, false},
		{"value error", expected, max, nil, stop, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			probe := &leafProbe{key: tt.key, value: []byte("value"), err: tt.readErr, valueErr: tt.valueErr}
			r := GhostTreeLeafRange{it: probe, prefix: prefix}
			b, err := r.Next(tt.position)
			if tt.readErr != nil || tt.valueErr != nil {
				if !errors.Is(err, stop) {
					t.Fatalf("wrong error: %v", err)
				}
			} else if err != nil || tt.want != (b != nil) || tt.want && !bytes.Equal(b, probe.value) {
				t.Fatalf("wrong value: %x, error %v", b, err)
			}
			if (tt.want || tt.valueErr != nil) != (probe.values == 1) {
				t.Fatalf("read value %d times", probe.values)
			}
			r.Release()
			r.Release()
			if probe.releases != 1 {
				t.Fatalf("released %d times", probe.releases)
			}
		})
	}
}
