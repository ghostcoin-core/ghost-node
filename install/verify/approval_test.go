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
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/ethereum/go-ethereum/install/internal/approval"
)

func TestOfflineApproval(t *testing.T) {
	newKey := func() ed25519.PrivateKey {
		_, sk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return sk
	}
	b64 := func(sk ed25519.PrivateKey) string {
		block, _ := pem.Decode(keyPEM(t, sk.Public()))
		return base64.StdEncoding.EncodeToString(block.Bytes)
	}
	root, old, next := newKey(), newKey(), newKey()
	pq, sk, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHAKE_128s)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := pq.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	pin := "." + base64.StdEncoding.EncodeToString(encoded)
	trusted := b64(root) + pin
	authorize := func(file []byte, context string) []byte {
		sig, err := slhdsa.SignDeterministic(&sk, slhdsa.NewMessage(file), []byte(context))
		if err != nil {
			t.Fatal(err)
		}
		return append(ed25519.Sign(root, file), sig...)
	}
	const domain = "ghost-node/installer-approval/v1"
	now := time.Unix(1800000000, 0)
	body := func(key ed25519.PrivateKey) string {
		return fmt.Sprintf("release_build=123\nupdate_root=%s\nupdate_issued=%d\n%s", trusted, now.Unix(), keyPEM(t, key.Public()))
	}
	installer := func(s string) []byte {
		return []byte("installer_source() {\n\tcat <<'GHOST_INSTALLER'\n" + s + "GHOST_INSTALLER\n}\n")
	}
	for _, key := range []ed25519.PrivateKey{old, next} {
		text := body(key)
		release := installer(text)
		online, offline := ed25519.Sign(key, release), authorize(release, domain)
		for _, at := range []time.Time{now, now.Add(approval.Lifetime - time.Second)} {
			got, err := approval.Check(trusted, release, online, offline, []byte(text), at)
			if err != nil || !bytes.Equal(got, keyPEM(t, key.Public())) {
				t.Fatalf("valid approval: %v", err)
			}
		}
		for _, at := range []time.Time{now.Add(-time.Second), now.Add(approval.Lifetime)} {
			if _, err := approval.Check(trusted, release, online, offline, nil, at); err == nil {
				t.Fatal("out-of-window approval")
			}
		}
		if _, err := approval.Check(trusted, release, online, offline, []byte(text+"# changed\n"), now); err == nil {
			t.Fatal("different running body")
		}
		if _, err := approval.Check(trusted, release, online, nil, nil, now); err == nil {
			t.Fatal("single signer")
		}
		if _, err := approval.Check(b64(next)+pin, release, online, offline, nil, now); err == nil {
			t.Fatal("wrong local root")
		}
		newer := append(bytes.Clone(release), '\n')
		if _, err := approval.Check(trusted, newer, ed25519.Sign(key, newer), offline, nil, now); err == nil {
			t.Fatal("approval on different bytes")
		}
	}
	release := installer(body(next))
	valid := authorize(release, domain)
	t.Run("verified first install", func(t *testing.T) {
		dir := t.TempDir()
		pinFile, file := filepath.Join(dir, "authority"), filepath.Join(dir, "installer")
		store := func(path string, data []byte) {
			t.Helper()
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		store(pinFile, []byte(trusted+"\n"))
		store(file, release)
		store(file+".sig", ed25519.Sign(next, release))
		store(file+".root.sig", valid)
		digest := fmt.Sprintf("%x", sha256.Sum256(release))
		check := func(build, sum string, ok bool) {
			t.Helper()
			var output bytes.Buffer
			err := checkFiles([]string{"--verified-installer", pinFile, build, sum, file}, &output, now)
			if (err == nil) != ok || (ok && !bytes.Equal(output.Bytes(), release)) || (!ok && output.Len() != 0) {
				t.Fatalf("bootstrap verification: allowed=%v returned %d bytes, error %v", ok, output.Len(), err)
			}
		}
		check("123", digest, true)
		check("122", digest, false)
		check("123", "", false)
		check("123", strings.Repeat("0", 64), false)
		store(pinFile, []byte(b64(old)+pin))
		check("123", digest, false)
		store(pinFile, []byte(trusted))
		store(file+".root.sig", valid[:64])
		check("123", digest, false)
		store(file+".root.sig", append(bytes.Clone(valid), 0))
		check("123", digest, false)
	})
	wrongPQ := bytes.Clone(valid)
	wrongPQ[len(wrongPQ)-1] ^= 1
	wrongEd := bytes.Clone(valid)
	wrongEd[0] ^= 1
	for _, proof := range [][]byte{valid[:64], valid[64:], valid[:len(valid)-1], append(bytes.Clone(valid), 0), wrongEd, wrongPQ, authorize(release, "")} {
		if _, err := approval.Check(trusted, release, ed25519.Sign(next, release), proof, nil, now); err == nil {
			t.Fatal("an incomplete, altered or cross-context approval passed")
		}
	}
	for _, local := range []string{b64(root), trusted + "=", trusted + "\n", b64(root) + ".AAAA", trusted + ".other"} {
		if _, err := approval.Check(local, release, ed25519.Sign(next, release), valid, nil, now); err == nil {
			t.Fatal("invalid hybrid authority accepted")
		}
	}
	if _, err := approval.Check(trusted, release, ed25519.Sign(old, release), authorize(release, domain), nil, now); err == nil {
		t.Fatal("superseded key accepted")
	}
	for _, text := range []string{
		body(root), strings.Replace(body(next), trusted, b64(old)+pin, 1),
		body(next) + "release_build=124\n", body(next) + "update_issued=1800000001\n",
		strings.Replace(body(next), "123", "0", 1), strings.Replace(body(next), "123", "0123", 1),
		strings.Replace(body(next), "1800000000", "18446744073709551615", 1),
	} {
		file := installer(text)
		key := next
		if text == body(root) {
			key = root
		}
		if _, err := approval.Check(trusted, file, ed25519.Sign(key, file), authorize(file, domain), nil, now); err == nil {
			t.Fatal("malformed approval accepted")
		}
	}
}
