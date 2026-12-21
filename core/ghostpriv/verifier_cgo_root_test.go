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

//go:build cgo && (ghostrelease || ghostproofs) && (linux || darwin)

package ghostpriv_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/ghosttree"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/holiman/uint256"
)

// rootFixtureEnv names the folder the root fixture generator wrote:
//
//	bash build/check-verifier-fixtures.sh roots
//
// The tests of the linked root verifiers fail without it: the real root
// proofs are made at test time, never committed.
const rootFixtureEnv = "GHOST_ROOT_FIXTURE_DIR"

// Lengths of the bundle root fixture's fields before the proof: the key, the
// chain parameters, F, the coin's value and the version 2 reveal statement of
// ghost_proofs.h.
const (
	rootFixtureParams    = 42
	rootFixtureStatement = 576
	bundleFixtureHead    = ghostpriv.RootKeySize + rootFixtureParams + 32 + 32 + rootFixtureStatement
	publicFixtureHead    = ghostpriv.RootKeySize + 8 + ghostpriv.PublicBindingSize
)

// bundleRootFixture carries the bundle root of one version 2
// reveal (ghostverifier/examples/rootfixture.rs): the bundle root key, the
// chain, the spent coin's F and value, the reveal and the shrink proof.
type bundleRootFixture struct {
	key     []byte
	chainID uint64
	genesis common.Hash
	f       common.Hash
	value   *uint256.Int
	reveal  *ghostpriv.Reveal
	proof   []byte
}

// publicRootFixture is the real test-shape public root of one transaction:
// the public root key, the chain id, the binding and the shrink proof.
type publicRootFixture struct {
	key     []byte
	chainID uint64
	binding types.GhostBinding
	proof   []byte
}

func readRootFixture(t *testing.T, name string, head int) []byte {
	t.Helper()
	dir := os.Getenv(rootFixtureEnv)
	if dir == "" {
		t.Fatalf("%s is not set: run `bash build/check-verifier-fixtures.sh roots`", rootFixtureEnv)
	}
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("root fixture: %v", err)
	}
	if len(b) <= head || len(b) > head+ghostpriv.ProofSize {
		t.Fatalf("root fixture %s of %d bytes, want %d and a proof of at most %d", name, len(b), head, ghostpriv.ProofSize)
	}
	return b
}

func loadBundleRoot(t *testing.T) *bundleRootFixture {
	t.Helper()
	return decodeBundleRoot(t, readRootFixture(t, "bundle_root.bin", bundleFixtureHead))
}

func decodeBundleRoot(t *testing.T, b []byte) *bundleRootFixture {
	t.Helper()
	if len(b) <= bundleFixtureHead || len(b) > bundleFixtureHead+ghostpriv.ProofSize {
		t.Fatalf("invalid bundle fixture length %d", len(b))
	}
	key, rest := b[:ghostpriv.RootKeySize], b[ghostpriv.RootKeySize:]
	params, rest := rest[:rootFixtureParams], rest[rootFixtureParams:]
	if v := binary.BigEndian.Uint16(params[8:10]); v != ghostpriv.RevealVersion {
		t.Fatalf("bundle root fixture of version %d", v)
	}
	fx := &bundleRootFixture{
		key:     key,
		chainID: binary.BigEndian.Uint64(params[:8]),
		genesis: common.BytesToHash(params[10:42]),
		f:       common.BytesToHash(rest[:32]),
		value:   new(uint256.Int).SetBytes(rest[32:64]),
		proof:   rest[64+rootFixtureStatement:],
	}
	s := rest[64 : 64+rootFixtureStatement]
	r := &ghostpriv.Reveal{
		Version:      ghostpriv.RevealVersion,
		RemainderTag: ghosttree.LookupTag(s[560:576]),
		ChainID:      fx.chainID,
		Root:         common.BytesToHash(s[0:32]),
		Marker:       common.BytesToHash(s[32:64]),
		Remainder:    common.BytesToHash(s[64:96]),
		Recipient:    common.BytesToAddress(s[476:496]),
		Out:          new(uint256.Int).SetBytes(s[496:528]),
		Fee:          new(uint256.Int).SetBytes(s[528:560]),
	}
	copy(r.Note[:], s[96:476])
	fx.reveal = r
	return fx
}

func loadPublicRoot(t *testing.T) *publicRootFixture {
	t.Helper()
	b := readRootFixture(t, "public_root.bin", publicFixtureHead)
	fx := &publicRootFixture{
		key:     b[:ghostpriv.RootKeySize],
		chainID: binary.BigEndian.Uint64(b[ghostpriv.RootKeySize:]),
		proof:   b[publicFixtureHead:],
	}
	copy(fx.binding[:], b[ghostpriv.RootKeySize+8:publicFixtureHead])
	return fx
}

// linkedRootVerifier is the linked verifier with the keys the fixture wrote.
func linkedRootVerifier(t *testing.T, b *bundleRootFixture, p *publicRootFixture) *ghostpriv.RootVerifier {
	t.Helper()
	v, err := ghostpriv.NewRootVerifier(b.key, p.key)
	if err != nil {
		t.Fatalf("the fixture's keys: %v", err)
	}
	return v
}

func flipped(b []byte, at int) []byte {
	c := common.CopyBytes(b)
	c[at] ^= 1
	return c
}

// The two fixed plain openings in the Rust fixture, before and after payment.
func fixtureOpening(first byte, value *uint256.Int) (coin, common.Hash) {
	fill := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	r, b := fill(first+1), fill(first+2)
	salt := bytes.Repeat([]byte{first + 3}, ghostpriv.SaltSize)
	fingerprint := ghosttree.K("ghost/coin-fingerprint/v2", fill(first), r, b, salt, ghostpriv.CoinV2[:], fill(0), fill(0))
	return coin{f: fingerprint, value: value, note: testNote(1)}, ghosttree.K("ghost/coin-marker/v2", r, b, salt)
}

// The public salt in the signed payload must match the salt inside F.
// The commitment alone cannot check this because it takes F as an input.
func fixtureCommit(f *fixture, c coin) *types.Transaction {
	f.t.Helper()
	salt := bytes.Repeat([]byte{0x24}, ghostpriv.SaltSize)
	tx := f.commitTxWithSalt(keyA, 0, c, salt)
	parsed, err := ghostpriv.ParseCommit(tx.Data(), tx.Value())
	if err != nil || parsed.Salt == nil || !bytes.Equal(parsed.Salt[:], salt) || parsed.Commitment() != c.commitment() {
		f.t.Fatalf("signed commit does not match the fixture opening (%v)", err)
	}
	return tx
}

// TestRootFixtureInputs builds the real block-one commit before asking the
// test prover for a bundle. The fixed opening is shared with rootfixture.rs.
// The file contains chain ID, genesis hash, fee and parent coin root in
// big-endian fields of 8, 32, 32 and 32 bytes.
func TestRootFixtureInputs(t *testing.T) {
	f := newFixture(t, 5*ghostpriv.GasPriv, nil)
	c, _ := fixtureOpening(0x21, uint256.MustFromBig(oneGhost))
	req := binary.BigEndian.AppendUint64(nil, f.chainID)
	req = append(req, f.genesis.Hash().Bytes()...)
	f.generate(2, func(i int, g *core.BlockGen) {
		switch i {
		case 0:
			g.AddTx(fixtureCommit(f, c))
		case 1:
			fee := genWindowFee(t, g).Total.Bytes32()
			req = append(req, fee[:]...)
			req = append(req, genParentRoot(g).Bytes()...)
		}
	})
	if len(req) != 104 {
		t.Fatal("missing fixture inputs")
	}
	if path := os.Getenv("GHOST_ROOT_FIXTURE_REQUEST"); path != "" {
		if err := os.WriteFile(path, req, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestLinkedRootKeys checks that the linked root verifier takes only a key of
// each root's own path and length, and that the default verifier, which has
// no key, verifies no root: it fails both roots closed, a real one too.
func TestLinkedRootKeys(t *testing.T) {
	b, p := loadBundleRoot(t), loadPublicRoot(t)
	for _, c := range []struct {
		name           string
		bundle, public []byte
	}{
		{"keys swapped", p.key, b.key},
		{"bundle key short", b.key[:ghostpriv.RootKeySize-1], p.key},
		{"public key long", b.key, append(common.CopyBytes(p.key), 0)},
		{"no bundle key", nil, p.key},
		{"no public key", b.key, nil},
	} {
		if _, err := ghostpriv.NewRootVerifier(c.bundle, c.public); !errors.Is(err, ghostpriv.ErrRootKey) {
			t.Fatalf("%s: %v, want %v", c.name, err, ghostpriv.ErrRootKey)
		}
	}

	def := ghostpriv.DefaultVerifier()
	if _, ok := def.(ghostpriv.BundleVerifier); ok {
		t.Fatal("the default verifier verifies bundle roots without a key")
	}
	if _, ok := def.(ghostpriv.PublicRootVerifier); ok {
		t.Fatal("the default verifier verifies public roots without a key")
	}
	in := ghostpriv.NewBundleInputs(b.chainID, b.genesis, []*ghostpriv.Reveal{b.reveal})
	if err := ghostpriv.VerifyBundleRoot(def, in, b.proof); !errors.Is(err, ghostpriv.ErrBundleUnsupported) {
		t.Fatalf("default verifier, real bundle root: %v, want %v", err, ghostpriv.ErrBundleUnsupported)
	}
	pin := ghostpriv.NewPublicRootInputs(p.chainID, b.genesis, []types.GhostBinding{p.binding})
	if err := ghostpriv.VerifyPublicRoot(def, pin, p.proof); !errors.Is(err, ghostpriv.ErrPublicRootUnsupported) {
		t.Fatalf("default verifier, real public root: %v, want %v", err, ghostpriv.ErrPublicRootUnsupported)
	}
}

// TestLinkedRootBundle checks the linked bundle root verifier on a real
// test-shape root: it accepts the root for the inputs the node builds from
// the bundle, and refuses a changed proof byte, a changed key, inputs of a
// changed reveal, of the reveal twice, of another chain id or genesis, and
// the public root's proof.
func TestLinkedRootBundle(t *testing.T) {
	b, p := loadBundleRoot(t), loadPublicRoot(t)
	v := linkedRootVerifier(t, b, p)
	inputs := func(chainID uint64, genesis common.Hash, reveals ...*ghostpriv.Reveal) *ghostpriv.BundleInputs {
		return ghostpriv.NewBundleInputs(chainID, genesis, reveals)
	}
	in := inputs(b.chainID, b.genesis, b.reveal)
	if err := ghostpriv.VerifyBundleRoot(v, in, b.proof); err != nil {
		t.Fatalf("the real bundle root: %v", err)
	}
	// The proof as the field carries it, padded with zeros.
	bundle := &ghostpriv.Bundle{Version: ghostpriv.BundleVersion, ChainID: b.chainID, Proof: b.proof, Reveals: []*ghostpriv.Reveal{b.reveal}}
	decoded, err := ghostpriv.DecodeBundle(bundleEnvelope(t, bundle))
	if err != nil {
		t.Fatal(err)
	}
	if err := ghostpriv.VerifyBundleRoot(v, decoded.Inputs(b.chainID, b.genesis), decoded.Proof); err != nil {
		t.Fatalf("the real bundle root from its envelope: %v", err)
	}

	changedOut, changedNote, changedMarker := clone(b.reveal), clone(b.reveal), clone(b.reveal)
	changedOut.Out = new(uint256.Int).AddUint64(b.reveal.Out, 1)
	changedNote.Note[100] ^= 1
	changedMarker.Marker[0] ^= 1
	otherKey := linkedRootVerifierWith(t, flipped(b.key, 4*13), p.key)
	for _, c := range []struct {
		name     string
		verifier ghostpriv.Verifier
		in       *ghostpriv.BundleInputs
		proof    []byte
	}{
		{"proof byte 0", v, in, flipped(b.proof, 0)},
		{"proof byte in the middle", v, in, flipped(b.proof, len(b.proof)/2)},
		{"last proof byte", v, in, flipped(b.proof, len(b.proof)-1)},
		{"padding byte", v, in, append(common.CopyBytes(b.proof), 1)},
		{"key word", otherKey, in, b.proof},
		{"out", v, inputs(b.chainID, b.genesis, changedOut), b.proof},
		{"note", v, inputs(b.chainID, b.genesis, changedNote), b.proof},
		{"marker", v, inputs(b.chainID, b.genesis, changedMarker), b.proof},
		{"the reveal twice", v, inputs(b.chainID, b.genesis, b.reveal, b.reveal), b.proof},
		{"another chain id", v, inputs(b.chainID+1, b.genesis, b.reveal), b.proof},
		{"another genesis", v, inputs(b.chainID, common.Hash{0x0d}, b.reveal), b.proof},
		{"the public root's proof", v, in, p.proof},
	} {
		err := ghostpriv.VerifyBundleRoot(c.verifier, c.in, c.proof)
		if !errors.Is(err, ghostpriv.ErrBundleProof) || !errors.Is(err, ghostpriv.ErrProofRejected) {
			t.Fatalf("%s: %v, want %v", c.name, err, ghostpriv.ErrBundleProof)
		}
	}
}

func linkedRootVerifierWith(t *testing.T, bundleKey, publicKey []byte) *ghostpriv.RootVerifier {
	t.Helper()
	v, err := ghostpriv.NewRootVerifier(bundleKey, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestLinkedRootPublic checks the linked public root verifier on a real
// test-shape root: it accepts the root for the inputs the node builds from
// the binding, and refuses a changed proof byte, a changed key, a changed
// account, key identity or transaction hash, the binding twice, another
// chain id and the bundle root's proof.
func TestLinkedRootPublic(t *testing.T) {
	b, p := loadBundleRoot(t), loadPublicRoot(t)
	v := linkedRootVerifier(t, b, p)
	inputs := func(chainID uint64, bindings ...types.GhostBinding) *ghostpriv.PublicRootInputs {
		return ghostpriv.NewPublicRootInputs(chainID, b.genesis, bindings)
	}
	in := inputs(p.chainID, p.binding)
	if err := ghostpriv.VerifyPublicRoot(v, in, p.proof); err != nil {
		t.Fatalf("the real public root: %v", err)
	}
	changed := func(at int) types.GhostBinding {
		c := p.binding
		c[at] ^= 1
		return c
	}
	otherKey := linkedRootVerifierWith(t, b.key, flipped(p.key, 4*22))
	for _, c := range []struct {
		name     string
		verifier ghostpriv.Verifier
		in       *ghostpriv.PublicRootInputs
		proof    []byte
	}{
		{"proof byte 0", v, in, flipped(p.proof, 0)},
		{"last proof byte", v, in, flipped(p.proof, len(p.proof)-1)},
		{"key word", otherKey, in, p.proof},
		{"account", v, inputs(p.chainID, changed(0)), p.proof},
		{"key identity", v, inputs(p.chainID, changed(30)), p.proof},
		{"transaction hash", v, inputs(p.chainID, changed(83)), p.proof},
		{"the binding twice", v, inputs(p.chainID, p.binding, p.binding), p.proof},
		{"another chain id", v, inputs(p.chainID+1, p.binding), p.proof},
		{"the bundle root's proof", v, in, b.proof},
	} {
		err := ghostpriv.VerifyPublicRoot(c.verifier, c.in, c.proof)
		if !errors.Is(err, ghostpriv.ErrPublicRootProof) || !errors.Is(err, ghostpriv.ErrProofRejected) {
			t.Fatalf("%s: %v, want %v", c.name, err, ghostpriv.ErrPublicRootProof)
		}
	}
}

// TestLinkedRootBundleBlock checks a block carrying the real bundle root
// under the linked verifier: on a chain whose block 1 commits the bundled
// reveal's coin, block 2 carrying the bundle imports and applies the reveal;
// the same block 2 with one byte of the root proof changed is invalid, and
// under the default verifier, which has no root key, the good block 2 is
// invalid too.
func TestLinkedRootBundleBlock(t *testing.T) {
	b, p := loadBundleRoot(t), loadPublicRoot(t)
	restore := ghostpriv.SetVerifier(linkedRootVerifier(t, b, p))
	t.Cleanup(restore)

	checkBundleBlock(t, b, true)
}

// Exercise the same state transitions with a test key and with the release
// verifier. Only the test build has an unkeyed default.
func checkBundleBlock(t *testing.T, b *bundleRootFixture, testKeys bool) {
	t.Helper()
	f := newFixture(t, 5*ghostpriv.GasPriv, nil)
	if b.chainID != f.chainID || b.genesis != f.genesis.Hash() {
		t.Fatalf("the fixture is for chain %d, genesis %x; the test chain is chain %d, genesis %x",
			b.chainID, b.genesis, f.chainID, f.genesis.Hash())
	}
	c := coin{f: b.f, value: b.value, note: testNote(1)}
	bundle := &ghostpriv.Bundle{Version: ghostpriv.BundleVersion, ChainID: f.chainID, Proof: b.proof, Reveals: []*ghostpriv.Reveal{b.reveal}}
	good := bundleTx(t, bundle)
	bad, err := types.NewGhostBundleTx(flipped(bundleEnvelope(t, bundle), 1+types.GhostBundleHeaderSize+len(b.proof)/2))
	if err != nil {
		t.Fatal(err)
	}
	build := func(tx *types.Transaction, checked bool) []*types.Block {
		blocks, _ := f.generate(2, func(i int, g *core.BlockGen) {
			switch i {
			case 0:
				g.AddTx(fixtureCommit(f, c))
			case 1:
				if root := genParentRoot(g); root != b.reveal.Root {
					t.Fatalf("block 1's coin root %x is not the fixture reveal's %x", root, b.reveal.Root)
				}
				if fee := genWindowFee(t, g); !fee.Total.Eq(b.reveal.Fee) {
					t.Fatalf("the fixture reveal pays %v, the window fee of block 2 is %v", b.reveal.Fee, fee.Total)
				}
				g.SetCoinbase(bundleMiner)
				if checked {
					g.AddTx(tx)
				} else {
					g.AddUncheckedTx(tx)
				}
			}
		})
		return blocks
	}

	// The good block imports and applies the reveal.
	blocks := build(good, true)
	chain := f.newChain()
	f.insert(chain, blocks)
	st, err := chain.State()
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks[1].Transactions()) != 1 {
		t.Fatal("block 2 does not carry the bundle")
	}
	if !ghosttree.IsSpent(st, ghosttree.Coin, b.reveal.Marker) || !st.GetBalance(b.reveal.Recipient).Eq(b.reveal.Out) {
		t.Fatal("the real bundle was not applied")
	}

	// Check the state against the two known openings, independently of the
	// bundled statement. The marker and lookup index must name the same
	// appended leaf. The old coin is at position zero, its change at one.
	input, marker := fixtureOpening(0x21, uint256.MustFromBig(oneGhost))
	paid := uint256.NewInt(500_000_000_000_000_000)
	debit := new(uint256.Int).Add(paid, b.reveal.Fee)
	change, nextMarker := fixtureOpening(0x25, new(uint256.Int).Sub(input.value, debit))
	in, out := ghostpriv.Totals(st)
	if !in.Eq(input.value) || !out.Eq(debit) || !b.reveal.Out.Eq(paid) ||
		b.reveal.Recipient != common.BytesToAddress(bytes.Repeat([]byte{0x11}, 20)) {
		t.Fatal("incorrect payment or hidden value totals")
	}
	if marker != b.reveal.Marker || !ghosttree.IsSpent(st, ghosttree.Coin, marker) ||
		ghosttree.IsSpent(st, ghosttree.Coin, nextMarker) || ghosttree.CoinMarkerSetCount(st) != 2 {
		t.Fatal("expected only the original opening to be spent")
	}
	header := blocks[1].Header()
	proof, err := ghosttree.CoinMarkerWitness(st, 1)
	if err != nil || header.CoinMarkerRoot == nil || !ghosttree.VerifyCoinMarker(*header.CoinMarkerRoot, marker, 1, proof) {
		t.Fatalf("missing spent marker pointing at the new coin at position one (%v)", err)
	}
	lookup, err := ghosttree.LookupMembershipWitness(st, ghosttree.Coin, 1)
	if err != nil || header.CoinLookupRoot == nil ||
		!ghosttree.VerifyLookupMembership(ghosttree.Coin, *header.CoinLookupRoot, b.reveal.RemainderTag, 1, lookup) {
		t.Fatalf("missing lookup entry for the new coin (%v)", err)
	}
	page := ghosttree.PageRoot(ghosttree.Coin, []common.Hash{input.commitment(), change.commitment()})
	wantRoot := ghosttree.RootFromPageRoots(ghosttree.Coin, []common.Hash{page})
	if change.commitment() != b.reveal.Remainder || header.CoinTreeRoot == nil || *header.CoinTreeRoot != wantRoot {
		t.Fatal("the retained remainder does not open to the unspent balance")
	}

	insertBad := func(name string, blocks []*types.Block, want error) {
		t.Helper()
		chain := f.newChain()
		f.insert(chain, blocks[:1])
		if _, err := chain.InsertChain(blocks[1:]); !errors.Is(err, want) {
			t.Fatalf("%s: block 2 imported with %v, want %v", name, err, want)
		}
		if chain.CurrentBlock().Hash() != blocks[0].Hash() {
			t.Fatalf("%s: the head moved", name)
		}
	}
	insertBad("changed root proof byte", build(bad, false), ghostpriv.ErrBundleProof)

	changed := *b.reveal
	changed.Recipient[0] ^= 1
	altered := *bundle
	altered.Reveals = []*ghostpriv.Reveal{&changed}
	insertBad("changed recipient", build(bundleTx(t, &altered), false), ghostpriv.ErrBundleProof)

	// Replace the bundle by a longer branch retaining only the signed commit.
	// Both the payment and spend must disappear. Switch back by extending
	// the exact original bundle branch, then check the restored state.
	fork := func(n int, pay bool) []*types.Block {
		branch, _ := f.generate(n, func(i int, g *core.BlockGen) {
			if i == 0 {
				g.AddTx(fixtureCommit(f, c))
			} else if i == 1 && pay {
				g.SetCoinbase(bundleMiner)
				g.AddTx(good)
			}
		})
		if branch[0].Hash() != blocks[0].Hash() || (pay && branch[1].Hash() != blocks[1].Hash()) {
			t.Fatal("the fork does not share the expected blocks")
		}
		return branch
	}
	without := fork(3, false)
	f.insert(chain, without[1:])
	st, err = chain.State()
	if err != nil {
		t.Fatal(err)
	}
	in, out = ghostpriv.Totals(st)
	if chain.CurrentBlock().Hash() != without[2].Hash() || !in.Eq(input.value) || !out.IsZero() ||
		!st.GetBalance(b.reveal.Recipient).IsZero() || ghosttree.IsSpent(st, ghosttree.Coin, marker) ||
		ghosttree.CoinMarkerSetCount(st) != 1 || *without[2].Header().CoinTreeRoot != b.reveal.Root {
		t.Fatal("bundle effects survived replacement by the commit-only branch")
	}
	with := fork(4, true)
	f.insert(chain, with[2:])
	st, err = chain.State()
	if err != nil {
		t.Fatal(err)
	}
	in, out = ghostpriv.Totals(st)
	if chain.CurrentBlock().Hash() != with[3].Hash() || !in.Eq(input.value) || !out.Eq(debit) ||
		!st.GetBalance(b.reveal.Recipient).Eq(paid) || !ghosttree.IsSpent(st, ghosttree.Coin, marker) ||
		ghosttree.CoinMarkerSetCount(st) != 2 || *with[3].Header().CoinTreeRoot != wantRoot {
		t.Fatal("restored bundle was not applied exactly once")
	}

	if testKeys {
		ghostpriv.SetVerifier(nil)
		insertBad("default verifier", blocks, ghostpriv.ErrBundleUnsupported)
	}
}
