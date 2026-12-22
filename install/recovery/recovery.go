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
	"encoding/base32"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"filippo.io/age"
)

// Never propagate library errors containing input (including secret identities).
var refused = errors.New("recovery check failed")

const (
	maxFile        = 16 << 10
	maxWork        = 18
	responseWindow = 30 * time.Minute
	domain         = "ghost-node/online-signer-backup-check/v1\n"
)

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(b) == 0 || int64(len(b)) > limit {
		clear(b)
		return nil, refused
	}
	return b, nil
}

func readFile(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxFile {
		return nil, refused
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, refused
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return nil, refused
	}
	return readLimited(f, maxFile)
}

// Never replace an existing file. Flush before reporting success. A partial
// file from an interrupted write is invalid and cannot be used for recovery.
func create(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return refused
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return refused
	}
	return nil
}

func seal(data []byte, r age.Recipient) ([]byte, error) {
	var out bytes.Buffer
	w, err := age.Encrypt(&out, r)
	if err != nil {
		return nil, refused
	}
	if _, err = w.Write(data); err != nil || w.Close() != nil {
		return nil, refused
	}
	return out.Bytes(), nil
}

func openBackup(ciphertext []byte, i age.Identity) ([]byte, error) {
	if len(ciphertext) > maxFile {
		return nil, refused
	}
	r, err := age.Decrypt(bytes.NewReader(ciphertext), i)
	if err != nil {
		return nil, refused
	}
	// Read through authenticated EOF, including the last chunk.
	return readLimited(r, 4096)
}

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func newCode() string {
	var b [32]byte
	rand.Read(b[:])
	defer clear(b[:])
	return encoding.EncodeToString(b[:])
}

func unlock(blob []byte, code string) (*age.HybridIdentity, error) {
	i, err := age.NewScryptIdentity(code)
	if err != nil {
		return nil, refused
	}
	i.SetMaxWorkFactor(maxWork)
	raw, err := openBackup(blob, i)
	if err != nil {
		return nil, refused
	}
	defer clear(raw)
	key, err := age.ParseHybridIdentity(string(raw))
	if err != nil {
		return nil, refused
	}
	return key, nil
}

func prepare(dir, code string) error {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return refused
	}
	lock, err := age.NewScryptRecipient(code)
	if err != nil {
		return refused
	}
	lock.SetWorkFactor(maxWork)
	raw := []byte(id.String())
	defer clear(raw)
	ciphertext, err := seal(raw, lock)
	if err != nil {
		return refused
	}
	if os.Mkdir(dir, 0700) != nil {
		return refused
	}
	path := filepath.Join(dir, "identity.age")
	if create(path, ciphertext) != nil {
		return refused
	}
	written, err := readFile(path)
	if err != nil {
		return refused
	}
	recovered, err := unlock(written, code)
	if err != nil || recovered.Recipient().String() != id.Recipient().String() {
		return refused
	}
	// Publish the recipient last. No partial setup should invite a backup.
	return create(filepath.Join(dir, "recipient.txt"), []byte(id.Recipient().String()+"\n"))
}

func trustedKey(path string) (ed25519.PublicKey, error) {
	input, err := readFile(path)
	if err != nil {
		return nil, refused
	}
	b, rest := pem.Decode(input)
	if b == nil || b.Type != "PUBLIC KEY" || len(b.Headers) != 0 || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(b), input) {
		return nil, refused
	}
	key, err := x509.ParsePKIXPublicKey(b.Bytes)
	pub, ok := key.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, refused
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
		return nil, refused
	}
	block, rest := pem.Decode(private)
	if block == nil {
		return nil, refused
	}
	defer clear(block.Bytes)
	if block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(rest) != 0 || !bytes.HasPrefix(private, []byte("-----BEGIN PRIVATE KEY-----\n")) {
		return nil, refused
	}
	canonical := pem.EncodeToMemory(block)
	defer clear(canonical)
	if !bytes.Equal(private, canonical) {
		return nil, refused
	}
	obj, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	sk, ok := obj.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, refused
	}
	defer clear(sk)
	if !sk.Public().(ed25519.PublicKey).Equal(pub) {
		return nil, refused
	}
	msg := message(pub, challenge)
	sig := ed25519.Sign(sk, msg)
	if !ed25519.Verify(pub, msg, sig) {
		return nil, refused
	}
	return sig, nil
}

func prove(pub ed25519.PublicKey, dir, exchange, code string) error {
	challenge, err := readFile(filepath.Join(exchange, "challenge"))
	if err != nil || len(challenge) != 32 {
		return refused
	}
	identity, err := readFile(filepath.Join(dir, "identity.age"))
	if err != nil {
		return refused
	}
	backup, err := readFile(filepath.Join(dir, "signer.age"))
	if err != nil {
		return refused
	}
	id, err := unlock(identity, code)
	if err != nil {
		return refused
	}
	raw, err := openBackup(backup, id)
	if err != nil {
		return refused
	}
	defer clear(raw)
	sig, err := answer(pub, challenge, raw)
	if err != nil {
		return refused
	}
	return create(filepath.Join(exchange, "response"), sig)
}

func witness(pub ed25519.PublicKey, dir string, wait func(string) error, now func() time.Time) error {
	if os.Mkdir(dir, 0700) != nil {
		return refused
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	started := now()
	if create(filepath.Join(dir, "challenge"), nonce[:]) != nil {
		return refused
	}
	digest := sha256.Sum256(message(pub, nonce[:]))
	if wait(hex.EncodeToString(digest[:])) != nil {
		return refused
	}
	sig, err := readFile(filepath.Join(dir, "response"))
	elapsed := now().Sub(started)
	// The transfer medium cannot replace the original challenge in memory.
	if err != nil || elapsed < 0 || elapsed >= responseWindow || !ed25519.Verify(pub, message(pub, nonce[:]), sig) {
		return refused
	}
	return nil
}
