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
	"github.com/ethereum/go-ethereum/install/internal/approval"

	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"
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
	trusted := b64(root)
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
		online, offline := ed25519.Sign(key, release), ed25519.Sign(root, release)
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
		if _, err := approval.Check(b64(next), release, online, offline, nil, now); err == nil {
			t.Fatal("wrong local root")
		}
		newer := append(bytes.Clone(release), '\n')
		if _, err := approval.Check(trusted, newer, ed25519.Sign(key, newer), offline, nil, now); err == nil {
			t.Fatal("approval on different bytes")
		}
	}
	release := installer(body(next))
	if _, err := approval.Check(trusted, release, ed25519.Sign(old, release), ed25519.Sign(root, release), nil, now); err == nil {
		t.Fatal("superseded key accepted")
	}
	for _, text := range []string{
		body(root), strings.Replace(body(next), trusted, b64(old), 1),
		body(next) + "release_build=124\n", body(next) + "update_issued=1800000001\n",
		strings.Replace(body(next), "123", "0", 1), strings.Replace(body(next), "123", "0123", 1),
		strings.Replace(body(next), "1800000000", "18446744073709551615", 1),
	} {
		file := installer(text)
		key := next
		if text == body(root) {
			key = root
		}
		if _, err := approval.Check(trusted, file, ed25519.Sign(key, file), ed25519.Sign(root, file), nil, now); err == nil {
			t.Fatal("malformed approval accepted")
		}
	}
}
