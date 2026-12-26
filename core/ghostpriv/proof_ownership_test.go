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

package ghostpriv_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/state"
)

type retainingProofVerifier struct {
	proofs [][]byte
	err    error
}

func (v *retainingProofVerifier) VerifyReveal(in *ghostpriv.VerifyInputs, proof []byte) error {
	if err := stub.VerifyReveal(in, proof); err != nil {
		return err
	}
	v.proofs = append(v.proofs, proof)
	return v.err
}

func (v *retainingProofVerifier) VerifyBundle(in *ghostpriv.BundleInputs, proof []byte) error {
	if err := stub.VerifyBundle(in, proof); err != nil {
		return err
	}
	v.proofs = append(v.proofs, proof)
	return v.err
}

func checkProofOwnership(t *testing.T, wire []byte, st *state.StateDB, class error,
	check func(ghostpriv.Verifier) ([]byte, error),
	apply func(*state.StateDB, ghostpriv.Verifier) error,
) {
	t.Helper()
	saved := bytes.Clone(wire)
	v := new(retainingProofVerifier)
	checked, err := check(v)
	if err != nil || len(checked) != ghostpriv.ProofSize || cap(checked) != len(checked) || len(v.proofs) != 1 {
		t.Fatalf("check: %v, proof %d/%d, %d calls", err, len(checked), cap(checked), len(v.proofs))
	}
	want := bytes.Clone(checked)
	first, second := st.Copy(), st.Copy()
	for _, dst := range []*state.StateDB{first, second} {
		if err := apply(dst, v); err != nil {
			t.Fatal(err)
		}
	}
	if len(first.Logs()) == 0 || !reflect.DeepEqual(first.Logs(), second.Logs()) || first.IntermediateRoot(true) != second.IntermediateRoot(true) {
		t.Fatal("repeated settlement changed receipts or state")
	}
	v.err = errors.New("verifier refused")
	failed := st.Copy()
	if err := apply(failed, v); !errors.Is(err, class) || !errors.Is(err, v.err) {
		t.Fatalf("verifier error: %v", err)
	}
	if len(failed.Logs()) != 0 || failed.IntermediateRoot(true) != st.Copy().IntermediateRoot(true) {
		t.Fatal("refusal changed receipts or state")
	}
	if len(v.proofs) != 4 {
		t.Fatalf("got %d verifier calls, want 4", len(v.proofs))
	}
	// All callback arguments remain live. Changing one after return must
	// leave the next argument, public result and caller's envelope intact.
	for i, p := range v.proofs {
		if cap(p) != len(want) || !bytes.Equal(p, want) {
			t.Fatalf("changed proof %d or shared capacity", i)
		}
		p[0] ^= 1
		p[len(p)-1] ^= 1
		if !bytes.Equal(checked, want) || !bytes.Equal(wire, saved) {
			t.Fatalf("proof %d shares storage with the result or envelope", i)
		}
	}
}

func TestAppliedProofOwnership(t *testing.T) {
	useStub(t)
	s := newBundleChain(t, 4*ghostpriv.GasPriv, nil)
	env, st := s.env(t)
	a := s.reveal("owned one", bundleTo(1), u256(ghostAmount(1, 10)))
	b := s.reveal("owned two", bundleTo(2), u256(ghostAmount(2, 10)))
	t.Run("coin", func(t *testing.T) {
		wire := envelope(t, a)
		checkProofOwnership(t, wire, st, ghostpriv.ErrRevealProof, func(v ghostpriv.Verifier) ([]byte, error) {
			r, _, err := ghostpriv.CheckReveal(st, env, v, wire)
			if err != nil {
				return nil, err
			}
			return r.Proof, nil
		}, func(dst *state.StateDB, v ghostpriv.Verifier) error {
			return ghostpriv.ApplyReveal(dst, env, v, wire)
		})
	})
	bundle := s.bundle(a, b)
	for _, name := range []string{"bundle", "packing"} {
		t.Run(name, func(t *testing.T) {
			apply := ghostpriv.ApplyBundle
			if name == "packing" {
				apply = ghostpriv.ApplyBundleForPacking
			}
			wire := bundleEnvelope(t, bundle)
			checkProofOwnership(t, wire, st, ghostpriv.ErrBundleProof, func(v ghostpriv.Verifier) ([]byte, error) {
				r, err := ghostpriv.CheckBundle(env, v, wire)
				if err != nil {
					return nil, err
				}
				return r.Proof, nil
			}, func(dst *state.StateDB, v ghostpriv.Verifier) error {
				skips, err := apply(dst, env, v, wire)
				if len(skips) != 0 {
					t.Fatal("unexpected skips")
				}
				return err
			})
		})
	}
	t.Run("standalone bundle root", func(t *testing.T) {
		v := new(retainingProofVerifier)
		proof := make([]byte, ghostpriv.ProofSize, ghostpriv.ProofSize+1)
		copy(proof, bundle.Proof)
		if err := ghostpriv.VerifyBundleRoot(v, bundle.Inputs(s.f.chainID, s.f.genesis.Hash()), proof); err != nil {
			t.Fatal(err)
		}
		if len(v.proofs) != 1 || cap(v.proofs[0]) != len(proof) || !bytes.Equal(v.proofs[0], proof) {
			t.Fatal("wrong proof passed to verifier")
		}
		v.proofs[0][0] ^= 1
		if v.proofs[0][0] == proof[0] {
			t.Fatal("verifier shares public input")
		}
	})
	f, dataEnv, dataState, root, fee := dataRevealChain(t, "owned data")
	for _, tc := range []struct {
		name    string
		purpose byte
	}{{"data", ghostpriv.PurposeReveal}, {"revoke", ghostpriv.PurposeRevoke}} {
		t.Run(tc.name, func(t *testing.T) {
			r := f.newDataReveal(root, testDataMarker("owned data"), tc.purpose, common.Address{0x7e}, fee)
			wire := dataEnvelope(t, r)
			checkProofOwnership(t, wire, dataState, ghostpriv.ErrDataRevealProof, func(v ghostpriv.Verifier) ([]byte, error) {
				x, got, err := ghostpriv.CheckDataReveal(dataState, dataEnv, v, wire)
				if err != nil {
					return nil, err
				}
				if got != tc.purpose {
					t.Fatal("purpose changed")
				}
				return x.Proof, nil
			}, func(dst *state.StateDB, v ghostpriv.Verifier) error {
				return ghostpriv.ApplyDataReveal(dst, dataEnv, v, wire)
			})
		})
	}
}

func TestPolicyRevealProofOwnership(t *testing.T) {
	useStub(t)
	s := newPolicyScenario(t, 5)
	for _, tc := range []struct {
		name   string
		tenths int64
	}{{"zero", 0}, {"funded", 3}} {
		t.Run(tc.name, func(t *testing.T) {
			r := s.reveal(t, "ownership "+tc.name, u256(ghostAmount(tc.tenths, 10)))
			wire := policyEnvelope(t, r)
			checkProofOwnership(t, wire, s.st, ghostpriv.ErrPolicyRevealProof, func(v ghostpriv.Verifier) ([]byte, error) {
				checked, _, err := ghostpriv.CheckPolicyReveal(s.st, s.env, v, wire)
				if err != nil {
					return nil, err
				}
				return checked.Proof, nil
			}, func(dst *state.StateDB, v ghostpriv.Verifier) error {
				if err := ghostpriv.ApplyPolicyReveal(dst, s.env, v, wire); err != nil {
					return err
				}
				slot, open := ghostpriv.ReadEscrowSlot(dst, r.Marker)
				if open == r.Out.IsZero() || open && (!slot.Open || !slot.Remaining.Eq(r.Out) || slot.Policy != r.Policy) {
					t.Fatal("incorrect escrow balance after reveal")
				}
				return nil
			})
		})
	}
}
