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

package vm

import (
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/params/types/ctypes"
)

// The optional registrations must consult the current configuration even
// for ordinary transfers and for addresses present in the base table.
type lookupConfig struct {
	ctypes.ChainConfigurator
	flags  uint
	seen   []uint64
	height *big.Int
}

func lookupRule(n uint64) *uint64                   { return &n }
func (*lookupConfig) GetEIP198Transition() *uint64  { return lookupRule(198) }
func (*lookupConfig) GetEIP2565Transition() *uint64 { return lookupRule(2565) }
func (*lookupConfig) GetEIP152Transition() *uint64  { return lookupRule(152) }

func (c *lookupConfig) IsEnabled(fn func() *uint64, n *big.Int) bool {
	id := *fn()
	if n != c.height {
		id = 0
	}
	c.seen = append(c.seen, id)
	switch id {
	case 198:
		return c.flags&1 != 0
	case 2565:
		return c.flags&2 != 0
	case 152:
		return c.flags&4 != 0
	default:
		return false
	}
}

func TestPrecompileLookup(t *testing.T) {
	for start := range 2 {
		t.Run(fmt.Sprint(start), func(t *testing.T) {
			t.Parallel()
			cfg := new(lookupConfig)
			evm := &EVM{chainConfig: cfg}
			mod := common.BytesToAddress([]byte{5})
			blake := common.BytesToAddress([]byte{9})
			outside := common.Address{1}
			for i := range 8 {
				cfg.flags = uint(i ^ start)
				cfg.height = big.NewInt(int64(i + 1))
				evm.Context.BlockNumber = cfg.height
				evm.Context.Time = uint64(i + 100)
				want := make(map[common.Address]PrecompiledContract)
				for a, p := range basePrecompiledContracts {
					want[a] = p
				}
				order := []uint64{198, 152}
				if cfg.flags&1 != 0 {
					want[mod] = &bigModExp{eip2565: cfg.flags&2 != 0}
					order = []uint64{198, 2565, 152}
				}
				if cfg.flags&4 != 0 {
					want[blake] = &blake2F{}
				}
				checkCalls := func() {
					t.Helper()
					if !slices.Equal(cfg.seen, order) {
						t.Fatalf("flags %d, calls %v, want %v", cfg.flags, cfg.seen, order)
					}
					cfg.seen = cfg.seen[:0]
				}
				got := PrecompiledContractsForConfig(cfg, cfg.height, &evm.Context.Time)
				checkCalls()
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("flags %d, different public table", cfg.flags)
				}
				// Mutating a returned table or optional contract must not
				// affect later lookups, including those on a second EVM.
				if p, ok := got[mod].(*bigModExp); ok {
					p.eip2565 = !p.eip2565
				}
				clear(got)
				active := evm.ActivePrecompiles()
				checkCalls()
				seen := make(map[common.Address]bool)
				for _, a := range active {
					if seen[a] || want[a] == nil {
						t.Fatalf("flags %d, duplicate or inactive address %v", cfg.flags, a)
					}
					seen[a] = true
				}
				if len(active) != len(want) {
					t.Fatalf("incomplete active set for flags %d", cfg.flags)
				}
				addresses := append(slices.Clone(active), mod, blake, outside, common.Address{})
				clear(active)
				for _, a := range addresses {
					p, ok := evm.precompile(a)
					checkCalls()
					w, present := want[a]
					if ok != present || !reflect.DeepEqual(p, w) {
						t.Fatalf("flags %d, lookup %v got %T/%t want %T/%t", cfg.flags, a, p, ok, w, present)
					}
					if m, ok := p.(*bigModExp); ok {
						m.eip2565 = !m.eip2565
					}
				}
				if !reflect.DeepEqual(PrecompiledContractsForConfig(cfg, cfg.height, &evm.Context.Time), want) {
					t.Fatalf("lookup leaked into public table for flags %d", cfg.flags)
				}
				checkCalls()
			}
		})
	}
}

func BenchmarkPrecompileLookup(b *testing.B) {
	evm := &EVM{chainConfig: params.AllEthashProtocolChanges}
	evm.Context.BlockNumber = big.NewInt(1)
	for _, test := range []struct {
		name    string
		address common.Address
		active  bool
	}{
		{"transfer", common.Address{1}, false},
		{"base", common.BytesToAddress([]byte{2}), true},
		{"optional", common.BytesToAddress([]byte{5}), true},
	} {
		b.Run(test.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, ok := evm.precompile(test.address); ok != test.active {
					b.Fatal("unexpected activation")
				}
			}
		})
	}
	b.Run("active", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if len(evm.ActivePrecompiles()) != 11 {
				b.Fatal("unexpected active set")
			}
		}
	})
}
