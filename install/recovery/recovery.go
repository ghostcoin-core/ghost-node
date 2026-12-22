// Copyright 2026 The Ghost Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

// Package main checks recovery of the online release signer on a disconnected
// machine. Only the age recipient is shared with the key holder. The signer
// never signs caller-specified bytes or writes a private key to disk.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"filippo.io/age"
	"github.com/ethereum/go-ethereum/install/recovery/internal/local"
)

const (
	responseWindow = 30 * time.Minute
	domain         = "ghost-node/online-signer-backup-check/v1\n"
)

func unlock(blob []byte, code string) (*age.HybridIdentity, error) {
	i, err := age.NewScryptIdentity(code)
	if err != nil {
		return nil, local.Refused
	}
	i.SetMaxWorkFactor(local.MaxWork)
	raw, err := local.OpenBackup(blob, i)
	if err != nil {
		return nil, local.Refused
	}
	defer clear(raw)
	key, err := age.ParseHybridIdentity(string(raw))
	if err != nil {
		return nil, local.Refused
	}
	return key, nil
}

func prepare(dir, code string) error {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return local.Refused
	}
	lock, err := age.NewScryptRecipient(code)
	if err != nil {
		return local.Refused
	}
	lock.SetWorkFactor(local.MaxWork)
	raw := []byte(id.String())
	defer clear(raw)
	ciphertext, err := local.Seal(raw, lock)
	if err != nil {
		return local.Refused
	}
	if os.Mkdir(dir, 0700) != nil {
		return local.Refused
	}
	path := filepath.Join(dir, "identity.age")
	if local.Create(path, ciphertext) != nil {
		return local.Refused
	}
	written, err := local.ReadFile(path)
	if err != nil {
		return local.Refused
	}
	recovered, err := unlock(written, code)
	if err != nil || recovered.Recipient().String() != id.Recipient().String() {
		return local.Refused
	}
	// Publish the recipient last. No partial setup should invite a backup.
	return local.Create(filepath.Join(dir, "recipient.txt"), []byte(id.Recipient().String()+"\n"))
}

func trustedKey(path string) (ed25519.PublicKey, error) {
	input, err := local.ReadFile(path)
	if err != nil {
		return nil, local.Refused
	}
	b, rest := pem.Decode(input)
	if b == nil || b.Type != "PUBLIC KEY" || len(b.Headers) != 0 || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(b), input) {
		return nil, local.Refused
	}
	key, err := x509.ParsePKIXPublicKey(b.Bytes)
	pub, ok := key.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, local.Refused
	}
	return pub, nil
}

func message(pub ed25519.PublicKey, challenge []byte) []byte {
	return fmt.Appendf(nil, "%s%x\n%x\n", domain, sha256.Sum256(pub), challenge)
}

// Accept only a canonical PKCS#8 PEM matching the independently supplied
// Ed25519 key. Reject other formats instead of guessing what they contain.
func answer(pub ed25519.PublicKey, challenge, private []byte) ([]byte, error) {
	if len(challenge) != 32 {
		return nil, local.Refused
	}
	block, rest := pem.Decode(private)
	if block == nil {
		return nil, local.Refused
	}
	defer clear(block.Bytes)
	if block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(rest) != 0 || !bytes.HasPrefix(private, []byte("-----BEGIN PRIVATE KEY-----\n")) {
		return nil, local.Refused
	}
	canonical := pem.EncodeToMemory(block)
	defer clear(canonical)
	if !bytes.Equal(private, canonical) {
		return nil, local.Refused
	}
	obj, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	sk, ok := obj.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, local.Refused
	}
	defer clear(sk)
	if !sk.Public().(ed25519.PublicKey).Equal(pub) {
		return nil, local.Refused
	}
	msg := message(pub, challenge)
	sig := ed25519.Sign(sk, msg)
	if !ed25519.Verify(pub, msg, sig) {
		return nil, local.Refused
	}
	return sig, nil
}

func prove(pub ed25519.PublicKey, dir, exchange, code string) error {
	challenge, err := local.ReadFile(filepath.Join(exchange, "challenge"))
	if err != nil || len(challenge) != 32 {
		return local.Refused
	}
	identity, err := local.ReadFile(filepath.Join(dir, "identity.age"))
	if err != nil {
		return local.Refused
	}
	backup, err := local.ReadFile(filepath.Join(dir, "signer.age"))
	if err != nil {
		return local.Refused
	}
	id, err := unlock(identity, code)
	if err != nil {
		return local.Refused
	}
	raw, err := local.OpenBackup(backup, id)
	if err != nil {
		return local.Refused
	}
	defer clear(raw)
	sig, err := answer(pub, challenge, raw)
	if err != nil {
		return local.Refused
	}
	return local.Create(filepath.Join(exchange, "response"), sig)
}

func witness(pub ed25519.PublicKey, dir string, wait func(string) error, now func() time.Time) error {
	if os.Mkdir(dir, 0700) != nil {
		return local.Refused
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	started := now()
	if local.Create(filepath.Join(dir, "challenge"), nonce[:]) != nil {
		return local.Refused
	}
	digest := sha256.Sum256(message(pub, nonce[:]))
	if wait(hex.EncodeToString(digest[:])) != nil {
		return local.Refused
	}
	sig, err := local.ReadFile(filepath.Join(dir, "response"))
	elapsed := now().Sub(started)
	// The transfer medium cannot replace the original challenge in memory.
	if err != nil || elapsed < 0 || elapsed >= responseWindow || !ed25519.Verify(pub, message(pub, nonce[:]), sig) {
		return local.Refused
	}
	return nil
}
