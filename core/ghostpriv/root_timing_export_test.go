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

package ghostpriv

import (
	"bytes"
	"crypto/sha256"
	"fmt"
)

// The digests ghost commits in proofs/keys/bundle-root-key.sha256 and
// proofs/keys/public-root-key.sha256 at the pinned revision, written here
// apart from the release build's own constants.
const (
	committedBundleRootKeyDigest = "b6c6f3118c1c1d601f4d4d37b070dabfcb2bfec05c5665608ae71f128fc146cf"
	committedPublicRootKeyDigest = "d00492b05e4513aed78b20a4291d2696bc8e112792490c3f423f398f2a5a93f5"
)

// NewTimingVerifier is a test-only adapter. The bundle benchmark does
// not write a public key or a public proof. Never install this verifier
// as the node's default. The same pinned digest is checked independently
// against the release build in TestProductionRootVerifier.
func NewTimingVerifier(key []byte) (*RootVerifier, error) {
	if err := checkRootKey(key, RootKeyBundle); err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(key)) != committedBundleRootKeyDigest {
		return nil, fmt.Errorf("%w: benchmark needs the production bundle key", ErrRootKey)
	}
	return &RootVerifier{bundleKey: bytes.Clone(key)}, nil
}
