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

package core

import (
	"errors"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
)

func TestPublicRootCursor(t *testing.T) {
	var roots ghostPublicRoots
	if err := roots.finish(); err != nil {
		t.Fatal(err)
	}
	payment := types.NewTx(&types.GhostBindingTx{})
	apply := func() error {
		_, err := applyGhostBindingTx(nil, nil, nil, nil, common.Hash{}, common.Hash{}, payment, nil, nil, &roots)
		return err
	}
	if err := apply(); !errors.Is(err, ghostpriv.ErrPublicRootMissing) {
		t.Fatalf("missing root: %v", err)
	}

	// A rejected root with a zero count must not install even an empty slice.
	tx := types.NewTx(&types.GhostPublicRootTx{Payload: make([]byte, types.GhostPublicRootFixedSize)})
	install := func() error {
		_, err := applyGhostPublicRoot(params.AllEthashProtocolChanges, nil, nil, nil, common.Hash{}, common.Hash{}, tx, nil, &roots, nil)
		return err
	}
	if err := install(); !errors.Is(err, ghostpriv.ErrPublicRootLength) || roots.bindings != nil || roots.next != 0 {
		t.Fatalf("empty root: %v, cursor %+v", err, roots)
	}
	if err := apply(); !errors.Is(err, ghostpriv.ErrPublicRootMissing) {
		t.Fatalf("after refused root: %v", err)
	}
	roots.bindings = []types.GhostBinding{{1}}
	if err := install(); !errors.Is(err, ghostpriv.ErrPublicRootRepeated) {
		t.Fatalf("second root: %v", err)
	}
	if err := roots.finish(); !errors.Is(err, ghostpriv.ErrPublicRootCount) {
		t.Fatalf("unconsumed root: %v", err)
	}
	roots.next++
	if err := roots.finish(); err != nil {
		t.Fatal(err)
	}
	if err := apply(); !errors.Is(err, ghostpriv.ErrPublicRootCount) || roots.next != 1 {
		t.Fatalf("exhausted root: %v, cursor %+v", err, roots)
	}
}
