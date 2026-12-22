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

// Command authority keeps independent offline keys separate from the online
// recovery program and from all node builds. Each backup holds just one key.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/ethereum/go-ethereum/install/internal/approval"
	"github.com/ethereum/go-ethereum/install/recovery/internal/local"
)

const (
	classical   = "ed25519"
	postQuantum = "slh-dsa"
	recovery    = "ghost-node/offline-authority-recovery/v1"
	window      = 30 * time.Minute
)

var denied = errors.New("offline authorization refused")

type pair struct {
	root string
	ed   ed25519.PublicKey
	slh  slhdsa.PublicKey
}

func readLine(file string) (string, error) {
	b, err := local.ReadFile(file)
	if err != nil || b[len(b)-1] != '\n' || bytes.ContainsAny(b[:len(b)-1], "\r\n \t") {
		return "", denied
	}
	return string(b[:len(b)-1]), nil
}

func parsePair(line string) (pair, error) {
	left, right, ok := strings.Cut(line, ".")
	if !ok {
		return pair{}, denied
	}
	a, err := base64.StdEncoding.Strict().DecodeString(left)
	if err != nil || base64.StdEncoding.EncodeToString(a) != left {
		return pair{}, denied
	}
	pub, err := approval.ParseKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: a}))
	if err != nil {
		return pair{}, denied
	}
	b, err := base64.StdEncoding.Strict().DecodeString(right)
	pq := slhdsa.PublicKey{ID: slhdsa.SHAKE_128s}
	if err != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != right || pq.UnmarshalBinary(b) != nil {
		return pair{}, denied
	}
	return pair{line, pub, pq}, nil
}

func readPair(file string) (pair, error) {
	line, err := readLine(file)
	if err != nil {
		return pair{}, denied
	}
	return parsePair(line)
}

func join(online, ed, slh, output string) error {
	a, err := readLine(ed)
	if err != nil {
		return denied
	}
	b, err := readLine(slh)
	if err != nil {
		return denied
	}
	keys, err := parsePair(a + "." + b)
	if err != nil {
		return denied
	}
	raw, err := local.ReadFile(online)
	if err != nil {
		return denied
	}
	pub, err := approval.ParseKey(raw)
	if err != nil || pub.Equal(keys.ed) {
		return denied
	}
	return local.Create(output, []byte(keys.root+"\n"))
}

// No caller-provided seeds. Each device draws its own random key and paper
// code. The two private encodings intentionally have different lengths.
func generate(role string) (private, public []byte, err error) {
	switch role {
	case classical:
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, denied
		}
		defer clear(key)
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return nil, nil, denied
		}
		return key.Seed(), der, nil
	case postQuantum:
		pub, key, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHAKE_128s)
		if err != nil {
			return nil, nil, denied
		}
		data, err := pub.MarshalBinary()
		if err != nil {
			return nil, nil, denied
		}
		raw, err := key.MarshalBinary()
		if err != nil {
			return nil, nil, denied
		}
		return raw, data, nil
	default:
		return nil, nil, denied
	}
}

func unseal(path, code string) ([]byte, error) {
	ciphertext, err := local.ReadFile(path)
	if err != nil {
		return nil, denied
	}
	id, err := age.NewScryptIdentity(code)
	if err != nil {
		return nil, denied
	}
	id.SetMaxWorkFactor(local.MaxWork)
	return local.OpenBackup(ciphertext, id)
}

func prepare(role, dir, code string) error {
	if os.Mkdir(dir, 0700) != nil {
		return denied
	}
	private, public, err := generate(role)
	if err != nil {
		return denied
	}
	defer clear(private)
	recipient, err := age.NewScryptRecipient(code)
	if err != nil {
		return denied
	}
	recipient.SetWorkFactor(local.MaxWork)
	encrypted, err := local.Seal(private, recipient)
	path := filepath.Join(dir, role+".age")
	if err != nil || local.Create(path, encrypted) != nil {
		return denied
	}
	restored, err := unseal(path, code)
	defer clear(restored)
	if err != nil || !bytes.Equal(restored, private) {
		return denied
	}
	return local.Create(filepath.Join(dir, role+".pub"), []byte(base64.StdEncoding.EncodeToString(public)+"\n"))
}

func (p *pair) verify(role string, data, signature []byte, context string) bool {
	switch role {
	case classical:
		return ed25519.Verify(p.ed, data, signature)
	case postQuantum:
		return len(signature) == approval.SignatureSize-ed25519.SignatureSize && slhdsa.Verify(&p.slh, slhdsa.NewMessage(data), signature, []byte(context))
	default:
		return false
	}
}

// Only the two internal callers construct a message. Never take raw bytes
// to sign from an operator. Verify each result against the independent pin.
func (p *pair) sign(role, backup, code string, data []byte, context string) ([]byte, error) {
	private, err := unseal(backup, code)
	if err != nil {
		return nil, denied
	}
	defer clear(private)
	var sig []byte
	switch role {
	case classical:
		if len(private) != ed25519.SeedSize {
			return nil, denied
		}
		key := ed25519.NewKeyFromSeed(private)
		defer clear(key)
		if !key.Public().(ed25519.PublicKey).Equal(p.ed) {
			return nil, denied
		}
		sig = ed25519.Sign(key, data)
	case postQuantum:
		key := slhdsa.PrivateKey{ID: slhdsa.SHAKE_128s}
		if len(private) != 64 || key.UnmarshalBinary(private) != nil || !key.PublicKey().Equal(p.slh) {
			return nil, denied
		}
		sig, err = slhdsa.SignRandomized(&key, rand.Reader, slhdsa.NewMessage(data), []byte(context))
	default:
		return nil, denied
	}
	if err != nil || !p.verify(role, data, sig, context) {
		return nil, denied
	}
	return sig, nil
}

func (p *pair) challenge(nonce []byte) []byte {
	return fmt.Appendf(nil, "%s\n%s\n%x\n", recovery, p.root, nonce)
}

func (p *pair) respond(role, backup, code, dir string) error {
	nonce, err := local.ReadFile(filepath.Join(dir, "challenge"))
	if err != nil || len(nonce) != 32 {
		return denied
	}
	signature, err := p.sign(role, backup, code, p.challenge(nonce), recovery)
	if err != nil {
		return denied
	}
	return local.Create(filepath.Join(dir, role+".response"), signature)
}

// A receipt shows that both keys signed a particular recovery challenge.
// It cannot prove physical separation or who actually restored a backup.
func (p *pair) recovered(receipt []byte) bool {
	if len(receipt) != 32+approval.SignatureSize {
		return false
	}
	message := p.challenge(receipt[:32])
	return p.verify(classical, message, receipt[32:32+ed25519.SignatureSize], recovery) &&
		p.verify(postQuantum, message, receipt[32+ed25519.SignatureSize:], recovery)
}

func (p *pair) witness(dir, receipt string, wait func(string) error, now func() time.Time) error {
	if os.Mkdir(dir, 0700) != nil {
		return denied
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	start := now()
	if local.Create(filepath.Join(dir, "challenge"), nonce[:]) != nil || wait(fmt.Sprintf("%x", sha256.Sum256(p.challenge(nonce[:])))) != nil {
		return denied
	}
	// The nonce lives in memory. Never re-read it from removable media.
	out := bytes.Clone(nonce[:])
	for _, role := range []string{classical, postQuantum} {
		b, err := local.ReadFile(filepath.Join(dir, role+".response"))
		if err != nil {
			return denied
		}
		out = append(out, b...)
	}
	if !p.recovered(out) {
		return denied
	}
	elapsed := now().Sub(start)
	if elapsed < 0 || elapsed >= window {
		return denied
	}
	return local.Create(receipt, out)
}
