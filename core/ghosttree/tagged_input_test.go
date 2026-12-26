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

package ghosttree

import (
	"bytes"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

// Compare the streaming writer with a single contiguous serialization.
// A tag uses its byte length, and no separator is written between inputs.
func TestTaggedInputBytes(t *testing.T) {
	data := make([]byte, 4097)
	for i := range data {
		data[i] = byte(i)
	}
	for _, tag := range []string{"", TagEmptyLeaf, TagCoinNode, TagDataNode, TagBlockLookupSlot, TagBlockLookupDigest,
		string(data[:32]), string(data[:134]), string(data[:135]), string(data[:136]), string(data[:255]), string(data[:256])} {
		for _, n := range []int{0, 1, 2, 31, 32, 65, 128, 135, 136, 137, 272, 4097} {
			buf := append([]byte{byte(len(tag))}, tag...)
			buf = append(buf, data[:n]...)
			want := crypto.Keccak256Hash(buf)
			if n == 0 && K(tag) != want {
				t.Fatalf("tag length %d: no inputs", len(tag))
			}
			for _, cut := range []int{0, n / 2, n} {
				got := K(tag, nil, data[:cut], []byte{}, data[cut:n], nil)
				if got != want || !bytes.Equal(data[:n], buf[len(tag)+1:]) {
					t.Fatalf("tag length %d, input length %d, split %d", len(tag), n, cut)
				}
			}
		}
	}
}
