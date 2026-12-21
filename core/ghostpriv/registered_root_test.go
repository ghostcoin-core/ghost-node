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

//go:build cgo && ghostrelease && (linux || darwin)

package ghostpriv_test

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"os"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/types"
)

// registeredPayment imports an actual registry transaction. The identity
// comes from the resulting state, never from the prover.
func registeredPayment(t *testing.T) (*publicChain, *types.Transaction, *ghostpriv.PublicRootInputs) {
	t.Helper()
	useDefault(t)
	s := newPublicChain(t)
	state, err := s.chain.State()
	if err != nil {
		t.Fatal(err)
	}
	tx := s.bindingTx(addrA, types.GhostRecordedMLDSAKeyHash(state, addrA), 1, pubTo(1), big.NewInt(1000000))
	hash, ok := tx.GhostBindingTxHash(s.f.genesis.Hash())
	if !ok {
		t.Fatal("missing binding transaction hash")
	}
	binding, _, err := ghostpriv.CheckBindingForBlock(state, types.GhostSchemeMLDSA44, carried(tx), hash, 2)
	if err != nil || binding != carried(tx) {
		t.Fatalf("registered binding: %v", err)
	}
	other := types.NewGhostBinding(addrA, types.GhostRecordedKeyIdentity(state, addrA), hash)
	if _, err := ghostpriv.CheckBinding(state, other, hash); !errors.Is(err, ghostpriv.ErrPublicKeyIdentity) {
		t.Fatalf("a registry identity was accepted in place of the public root key hash: %v", err)
	}
	return s, tx, ghostpriv.NewPublicRootInputs(s.f.chainID, s.f.genesis.Hash(), []types.GhostBinding{binding})
}

// TestRegisteredPublicRootInputs writes only public test data. The fixed test
// account signs the actual transaction hash under the account context.
func TestRegisteredPublicRootInputs(t *testing.T) {
	_, tx, in := registeredPayment(t)
	_, pub, _ := testAccount(seedA)
	hash := carried(tx).TxHash()
	sig := make([]byte, mldsa44.SignatureSize)
	if err := mldsa44.SignTo(keyA, hash[:], []byte(types.GhostAccountTxContext), false, sig); err != nil {
		t.Fatal(err)
	}
	if !mldsa44.Verify(keyA.Public().(*mldsa44.PublicKey), hash[:], []byte(types.GhostAccountTxContext), sig) {
		t.Fatal("binding signature rejected")
	}
	request := append(in.RootInputs(), pub...)
	request = append(request, sig...)
	if len(request) != ghostpriv.RootBindingSize+ghostpriv.PublicBindingSize+mldsa44.PublicKeySize+mldsa44.SignatureSize {
		t.Fatal("wrong public fixture size")
	}
	if path := os.Getenv("GHOST_REGISTERED_REQUEST"); path != "" {
		if err := os.WriteFile(path, request, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// The optional slow jobs supply an uncompressed, freshly generated test
// fixture. In CI, verify the same public example from the repository.
func releaseRootBytes(t *testing.T, variable, saved string, limit int64) []byte {
	t.Helper()
	path := os.Getenv(variable)
	compressed := path == ""
	if compressed {
		path = saved
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var r io.Reader = f
	if compressed {
		reader, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		r = reader
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(data)) > limit || len(data) == 0 {
		t.Fatalf("invalid release fixture of %d bytes: %v", len(data), err)
	}
	return data
}

// TestProductionBundleBlock accepts no injected verifier or fixture key.
// The fixture carries a copy of the checked key only for comparison.
func TestProductionBundleBlock(t *testing.T) {
	useDefault(t)
	data := releaseRootBytes(t, "GHOST_RELEASE_BUNDLE", "testdata/production_bundle_root.bin.gz", bundleFixtureHead+ghostpriv.ProofSize)
	b := decodeBundleRoot(t, data)
	sum := sha256.Sum256(b.key)
	if hex.EncodeToString(sum[:]) != "b6c6f3118c1c1d601f4d4d37b070dabfcb2bfec05c5665608ae71f128fc146cf" {
		t.Fatal("the proof generator used a different bundle root key")
	}
	checkBundleBlock(t, b, false)
}

// TestRegisteredPublicRootBlock uses the release verifier's compiled key.
func TestRegisteredPublicRootBlock(t *testing.T) {
	proof := releaseRootBytes(t, "GHOST_REGISTERED_PROOF", "testdata/registered_public_root.bin.gz", ghostpriv.ProofSize)
	s, tx, in := registeredPayment(t)
	if len(proof) == 0 || len(proof) > ghostpriv.ProofSize {
		t.Fatalf("public root does not fit the block field: %d", len(proof))
	}
	if err := ghostpriv.VerifyPublicRoot(nil, in, proof); err != nil {
		t.Fatalf("release verifier rejected registered payment: %v", err)
	}
	other := s.bindingTx(addrA, carried(tx).KeyIdentity(), 1, pubTo(2), big.NewInt(1000000))
	changed := ghostpriv.NewPublicRootInputs(s.f.chainID, s.f.genesis.Hash(), []types.GhostBinding{carried(other)})
	if err := ghostpriv.VerifyPublicRoot(nil, changed, proof); !errors.Is(err, ghostpriv.ErrProofRejected) {
		t.Fatalf("changed payment: %v", err)
	}
	root := &ghostpriv.PublicRoot{
		Version: ghostpriv.PublicRootVersion, ChainID: s.f.chainID, Bindings: []types.GhostBinding{carried(tx)}, Proof: proof,
	}
	blocks, _ := s.build(t, func(b *core.BlockGen) {
		b.AddTx(rootTx(t, root))
		b.AddTx(tx)
	})
	s.f.insert(s.chain, blocks[1:])
	if s.chain.CurrentBlock().Hash() != blocks[1].Hash() {
		t.Fatal("registered payment block did not become the head")
	}
	state, err := s.chain.State()
	if err != nil {
		t.Fatal(err)
	}
	if state.GetNonce(addrA) != 2 || state.GetBalance(pubTo(1)).ToBig().Cmp(tx.Value()) != 0 {
		t.Fatal("registered payment was not applied exactly once")
	}
}
