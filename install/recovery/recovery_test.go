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

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/ethereum/go-ethereum/install/recovery/internal/local"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func reject(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("unexpected success")
	}
}
func fresh(t *testing.T) (ed25519.PublicKey, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	must(t, err)
	return pub, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestRecovery(t *testing.T) {
	root := t.TempDir()
	private := filepath.Join(root, "private")
	code := local.NewCode()
	must(t, prepare(private, code))
	recipientFile, err := local.ReadFile(filepath.Join(private, "recipient.txt"))
	must(t, err)
	recipient, err := age.ParseHybridRecipient(strings.TrimSuffix(string(recipientFile), "\n"))
	must(t, err)
	identity, err := local.ReadFile(filepath.Join(private, "identity.age"))
	must(t, err)
	_, err = unlock(identity, local.NewCode())
	reject(t, err)
	recovered, err := unlock(identity, code)
	must(t, err)
	if recovered.Recipient().String()+"\n" != string(recipientFile) {
		t.Fatal("incorrect recipient")
	}
	pub, raw := fresh(t)
	sealed, err := local.Seal(raw, recipient)
	must(t, err)
	if bytes.Contains(sealed, raw) || bytes.Contains(identity, []byte(recovered.String())) {
		t.Fatal("unprotected output")
	}
	must(t, local.Create(filepath.Join(private, "signer.age"), sealed))
	dir := filepath.Join(root, "round")
	var sig []byte
	must(t, witness(pub, dir, func(digest string) error {
		if len(digest) != 64 {
			t.Fatal("missing challenge digest")
		}
		must(t, prove(pub, private, dir, code))
		sig, err = local.ReadFile(filepath.Join(dir, "response"))
		must(t, err)
		if len(sig) != ed25519.SignatureSize {
			t.Fatal("bad response length")
		}
		c, err := local.ReadFile(filepath.Join(dir, "challenge"))
		must(t, err)
		if ed25519.Verify(pub, c, sig) {
			t.Fatal("signed raw input")
		}
		return nil
	}, time.Now))
	reject(t, witness(pub, dir, func(string) error { t.Fatal("existing exchange reused"); return nil }, time.Now))
	replay := filepath.Join(root, "retry")
	reject(t, witness(pub, replay, func(string) error { return local.Create(filepath.Join(replay, "response"), sig) }, time.Now))
	for _, path := range []string{"identity.age", "signer.age", "recipient.txt"} {
		file := filepath.Join(private, path)
		st, err := os.Stat(file)
		must(t, err)
		if st.Mode().Perm()&0077 != 0 {
			t.Fatal("unexpected file permissions")
		}
		reject(t, local.Create(file, []byte("refuse replacement")))
	}
	other, err := age.GenerateHybridIdentity()
	must(t, err)
	_, err = local.OpenBackup(sealed, other)
	reject(t, err)
	for _, data := range [][]byte{raw, sealed[:len(sealed)-1], append(bytes.Clone(sealed), 0)} {
		b, err := local.OpenBackup(data, recovered)
		reject(t, err)
		if b != nil {
			t.Fatal("released incomplete data")
		}
	}
}

func TestSignerAndMessage(t *testing.T) {
	pub, key := fresh(t)
	other, _ := fresh(t)
	c := make([]byte, 32)
	rand.Read(c)
	sig, err := answer(pub, c, key)
	must(t, err)
	if !ed25519.Verify(pub, message(pub, c), sig) {
		t.Fatal("wrong proof")
	}
	_, err = answer(other, c, key)
	reject(t, err)
	_, err = answer(pub, c[1:], key)
	reject(t, err)
	for _, data := range [][]byte{nil, key[:len(key)-1], append(bytes.Clone(key), key...), append([]byte("prefix\n"), key...), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})} {
		out, err := answer(pub, c, data)
		reject(t, err)
		if out != nil {
			t.Fatal("unexpected signature")
		}
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	must(t, err)
	path := filepath.Join(t.TempDir(), "public")
	data := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	must(t, local.Create(path, data))
	checked, err := trustedKey(path)
	must(t, err)
	if !pub.Equal(checked) {
		t.Fatal("different public key")
	}
	must(t, os.WriteFile(path, append(data, data...), 0600))
	_, err = trustedKey(path)
	reject(t, err)
}

func TestFreshWitness(t *testing.T) {
	pub, key := fresh(t)
	for _, tc := range []struct {
		name    string
		elapsed time.Duration
		replace bool
		accept  bool
	}{
		{"within window", responseWindow - time.Second, false, true},
		{"expiry", responseWindow, false, false},
		{"backward clock", -time.Second, false, false},
		{"changed challenge", time.Second, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "exchange")
			at := time.Unix(0, 0)
			err := witness(pub, dir, func(string) error {
				c, err := local.ReadFile(filepath.Join(dir, "challenge"))
				must(t, err)
				if tc.replace {
					c[0] ^= 1
					must(t, os.WriteFile(filepath.Join(dir, "challenge"), c, 0600))
				}
				sig, err := answer(pub, c, key)
				must(t, err)
				at = at.Add(tc.elapsed)
				return local.Create(filepath.Join(dir, "response"), sig)
			}, func() time.Time { return at })
			if (err == nil) != tc.accept {
				t.Fatal("wrong witness decision")
			}
		})
	}
}

func TestInputBoundaries(t *testing.T) {
	t.Setenv("CI", "true")
	reject(t, run([]string{"prepare", filepath.Join(t.TempDir(), "unused")}))
	reject(t, run([]string{"prove", "key", "dir", "exchange", "not-a-code-option"}))
	reject(t, run(nil))
	d := t.TempDir()
	file := filepath.Join(d, "oversize")
	must(t, local.Create(file, make([]byte, local.MaxFile+1)))
	_, err := local.ReadFile(file)
	reject(t, err)
	_, err = local.ReadFile(d)
	reject(t, err)
	link := filepath.Join(d, "link")
	if os.Symlink(file, link) == nil {
		_, err = local.ReadFile(link)
		reject(t, err)
		reject(t, local.Create(link, []byte{1}))
	}
}

// Exercise the actual format used by the server-side tools on disposable
// material only. Never read an operator key, even in a local integration run.
func TestBackupInteroperation(t *testing.T) {
	binary := os.Getenv("AGE_TEST_BINARY")
	if binary == "" {
		t.Skip("set AGE_TEST_BINARY to an absolute age 1.4 executable")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("expected an absolute path")
	}
	d := t.TempDir()
	private := filepath.Join(d, "offline")
	code := local.NewCode()
	must(t, prepare(private, code))
	key, err := exec.Command("openssl", "genpkey", "-algorithm", "ed25519").Output()
	must(t, err)
	defer clear(key)
	export := exec.Command("openssl", "pkey", "-pubout")
	export.Stdin = bytes.NewReader(key)
	pub, err := export.Output()
	must(t, err)
	known := filepath.Join(d, "trusted.pem")
	must(t, local.Create(known, pub))
	pinned, err := trustedKey(known)
	must(t, err)
	encrypt := exec.Command(binary, "--encrypt", "--recipients-file", filepath.Join(private, "recipient.txt"))
	encrypt.Stdin = bytes.NewReader(key)
	backup, err := encrypt.Output()
	must(t, err)
	clear(key)
	must(t, local.Create(filepath.Join(private, "signer.age"), backup))
	exchange := filepath.Join(d, "test")
	must(t, witness(pinned, exchange, func(string) error {
		return prove(pinned, private, exchange, code)
	}, time.Now))
}
