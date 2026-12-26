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

package ghostpriv

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/core/types"
)

// Keep the inputs after the call so aliasing is observable even on success.
type retainingRootVerifier struct {
	Verifier
	calls int
	in    *PublicRootInputs
	proof []byte
	err   error
}

func (v *retainingRootVerifier) VerifyPublicRoot(in *PublicRootInputs, proof []byte) error {
	v.calls++
	v.in, v.proof = in, proof
	return v.err
}

func checkRootFixture(t testing.TB, n int) (*BlockEnv, *types.Transaction, []types.GhostBinding) {
	t.Helper()
	bindings := make([]types.GhostBinding, n)
	for i := range bindings {
		binary.BigEndian.PutUint64(bindings[i][:], uint64(i+1))
	}
	r := PublicRoot{Version: PublicRootVersion, ChainID: 17, Proof: []byte{9, 11}, Bindings: bindings}
	wire, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := types.NewGhostPublicRootTx(wire)
	if err != nil {
		t.Fatal(err)
	}
	return &BlockEnv{ChainID: big.NewInt(17)}, tx, bindings
}

func TestPublicRootForBlockOwnership(t *testing.T) {
	env, tx, bindings := checkRootFixture(t, 3)
	wire := tx.GhostPublicRootEnvelope()
	want := slices.Clone(bindings)
	expected := NewPublicRootInputs(17, env.Genesis, want)
	decoded, err := DecodePublicRoot(wire)
	if err != nil {
		t.Fatal(err)
	}
	public, block := new(retainingRootVerifier), new(retainingRootVerifier)
	checked, err := CheckPublicRoot(env, public, wire, bindings)
	if err != nil {
		t.Fatal(err)
	}
	got, err := CheckPublicRootForBlock(env, block, tx, bindings)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(checked, decoded) || !slices.Equal(got, want) || cap(got) != len(want) {
		t.Fatal("different decoded root or block bindings")
	}
	if len(decoded.Proof) != ProofSize || cap(decoded.Proof) != ProofSize || cap(checked.Proof) != ProofSize {
		t.Fatal("public proof size or capacity changed")
	}
	for _, v := range []*retainingRootVerifier{public, block} {
		if v.calls != 1 || !reflect.DeepEqual(v.in, expected) || !bytes.Equal(v.proof, decoded.Proof) || cap(v.proof) != ProofSize {
			t.Fatal("different inputs, proof or verifier calls")
		}
	}
	// Mutate each retained result after both checks, then check every other owner.
	block.proof[0], block.proof[ProofSize-1], block.in.Bindings[0][0] = 1, 2, 3
	if public.proof[0] != 9 || public.proof[ProofSize-1] != 0 || !reflect.DeepEqual(public.in, expected) {
		t.Fatal("the two calls shared verifier state")
	}
	public.proof[0], public.in.Bindings[0][0] = 4, 5
	if !bytes.Equal(tx.GhostPublicRootEnvelope(), wire) || wire[1+offRootProof] != 9 || !slices.Equal(bindings, want) {
		t.Fatal("verifier changed the transaction, envelope or supplied bindings")
	}
	wire[1+offRootProof], wire[1+offRootBindings], bindings[0][0] = 6, 7, 8
	if !slices.Equal(got, want) || !slices.Equal(decoded.Bindings, want) || !slices.Equal(checked.Bindings, want) ||
		decoded.Proof[0] != 9 || checked.Proof[0] != 9 || checked.Proof[ProofSize-1] != 0 {
		t.Fatal("decoded proof or bindings alias a caller or verifier")
	}
	got[0][0], decoded.Proof[0] = 13, 14
	again, err := CheckPublicRootForBlock(env, block, tx, want)
	if err != nil || !slices.Equal(again, want) || block.proof[0] != 9 || block.proof[ProofSize-1] != 0 || checked.Proof[0] != 9 {
		t.Fatal("later check observed mutations", err)
	}
}

func TestPublicRootForBlockDirectVerifierCopy(t *testing.T) {
	original := []byte{4, 5, 6, 7}
	v := new(retainingRootVerifier)
	if err := VerifyPublicRoot(v, &PublicRootInputs{}, original[:2]); err != nil {
		t.Fatal(err)
	}
	if v.calls != 1 || cap(v.proof) != 2 || !bytes.Equal(v.proof, original[:2]) {
		t.Fatal("changed proof, capacity or call count")
	}
	v.proof[0] = 1
	if original[0] != 4 {
		t.Fatal("direct verifier call retained caller storage")
	}
}

func TestPublicRootForBlockErrors(t *testing.T) {
	env, tx, bindings := checkRootFixture(t, 3)
	payload := tx.GhostPublicRootEnvelope()[1:]
	raw := func(data []byte) *types.Transaction { return types.NewTx(&types.GhostPublicRootTx{Payload: data}) }
	version := slices.Clone(payload)
	binary.BigEndian.PutUint16(version[offRootVersion:], PublicRootVersion+1)
	zero := slices.Clone(payload[:offRootBindings])
	binary.BigEndian.PutUint16(zero[offRootCount:], 0)
	wrong := slices.Clone(bindings)
	wrong[1], wrong[2] = wrong[2], wrong[1]
	reject := errors.New("refused")
	for _, test := range []struct {
		name     string
		tx       *types.Transaction
		env      *BlockEnv
		bindings []types.GhostBinding
		want     error
	}{
		{"nil", nil, nil, nil, ErrPublicRootLength},
		{"other", types.NewTx(&types.LegacyTx{}), nil, nil, ErrPublicRootLength},
		{"empty", raw(zero), nil, nil, ErrPublicRootLength},
		{"short", raw(payload[:len(payload)-1]), nil, nil, ErrPublicRootLength},
		{"version", raw(version), nil, nil, ErrPublicRootVersion},
		{"no chain", tx, nil, nil, ErrPublicRootChainID},
		{"chain", tx, &BlockEnv{ChainID: big.NewInt(18)}, nil, ErrPublicRootChainID},
		{"count", tx, env, wrong[:2], ErrPublicRootCount},
		{"order", tx, env, wrong, ErrPublicRootBinding},
		{"unsupported", tx, env, bindings, ErrPublicRootUnsupported},
		{"refused", tx, env, bindings, ErrPublicRootProof},
	} {
		t.Run(test.name, func(t *testing.T) {
			var wire []byte
			if test.tx != nil {
				wire = test.tx.GhostPublicRootEnvelope()
			}
			v := &retainingRootVerifier{err: reject}
			var verifier Verifier = v
			if test.want == ErrPublicRootUnsupported {
				verifier = rejectAll{}
			}
			got, err := CheckPublicRootForBlock(test.env, verifier, test.tx, test.bindings)
			if got != nil || !errors.Is(err, test.want) {
				t.Fatalf("got %v, %v", got, err)
			}
			if test.want == ErrPublicRootProof {
				if v.calls != 1 || !errors.Is(err, reject) {
					t.Fatal("lost verifier error or call")
				}
			} else if v.calls != 0 {
				t.Fatal("verifier ran before all guards passed")
			}
			root, ref := CheckPublicRoot(test.env, verifier, wire, test.bindings)
			if root != nil || ref == nil || ref.Error() != err.Error() {
				t.Fatalf("public check returned %v, %v", root, ref)
			}
		})
	}
}

func BenchmarkCheckPublicRootForBlock(b *testing.B) {
	for _, n := range []int{1, 64, 713} {
		env, tx, bindings := checkRootFixture(b, n)
		verifier := new(retainingRootVerifier)
		b.Run(fmt.Sprintf("envelope/%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := CheckPublicRoot(env, verifier, tx.GhostPublicRootEnvelope(), bindings); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("block/%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := CheckPublicRootForBlock(env, verifier, tx, bindings); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
