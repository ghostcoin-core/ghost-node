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

//go:build race || invariants

package ghosttree

import "testing"

// Pebble's invalidating iterator randomly copies each key and value on
// some opens. The same read can pay for none, one or several such copies.
// Compare the per-read allocation floor with the same growth threshold.
func init() {
	bucketReadAllocs = func(read func()) float64 {
		floor := testing.AllocsPerRun(1, read)
		for i := 1; i < 16; i++ {
			floor = min(floor, testing.AllocsPerRun(1, read))
		}
		return floor
	}
}
