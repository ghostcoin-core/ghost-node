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

// Package approval checks the offline authority and online release signatures
// shared by the Unix and Windows installers.
package approval

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The offline authority signs the exact installer, including its online
// release key, hashes, build and issue time. Only a locally pinned authority
// can authorize rotation. The new installer cannot supply its own trust.
const Lifetime = 30 * 24 * time.Hour

// Field requires exactly one unambiguous assignment in the signed installer.
func Field(script []byte, name string) (string, error) {
	var value string
	seen := false
	for _, line := range bytes.Split(script, []byte("\n")) {
		if rest, ok := strings.CutPrefix(string(line), name+"="); ok {
			if seen || rest == "" {
				return "", fmt.Errorf("ambiguous installer field %s", name)
			}
			value, seen = rest, true
		}
	}
	if !seen {
		return "", fmt.Errorf("missing installer field %s", name)
	}
	return value, nil
}

func number(script []byte, name string, maxLen int) (int64, error) {
	raw, err := Field(script, name)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 1 || len(raw) > maxLen || strconv.FormatInt(n, 10) != raw {
		return 0, fmt.Errorf("invalid installer field %s", name)
	}
	return n, nil
}

// Check returns the approved PEM key after authenticating the complete installer.
func Check(root string, script, releaseSig, rootSig, running []byte, now time.Time) ([]byte, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(root)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != root {
		return nil, errors.New("invalid local update authority")
	}
	authority, err := ParseKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: raw}))
	if err != nil || !ed25519.Verify(authority, script, rootSig) {
		return nil, errors.New("offline approval does not match this installer and local authority")
	}
	if pin, err := Field(script, "update_root"); err != nil || pin != root {
		return nil, errors.New("installer changes the local update authority")
	}
	if _, err = number(script, "release_build", 9); err != nil {
		return nil, err
	}
	issued, err := number(script, "update_issued", 10)
	if err != nil {
		return nil, err
	}
	start := time.Unix(issued, 0)
	if now.Before(start) || !now.Before(start.Add(Lifetime)) {
		return nil, errors.New("offline approval has expired or is not yet valid")
	}
	const begin = "-----BEGIN PUBLIC KEY-----\n"
	const end = "-----END PUBLIC KEY-----\n"
	a, b := bytes.Index(script, []byte(begin)), bytes.Index(script, []byte(end))
	if a < 0 || b <= a || bytes.Count(script, []byte(begin)) != 1 || bytes.Count(script, []byte(end)) != 1 {
		return nil, errors.New("expected exactly one release key")
	}
	keyFile := script[a : b+len(end)]
	key, err := ParseKey(keyFile)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(key, authority) {
		return nil, errors.New("release and approval keys must be distinct")
	}
	if !ed25519.Verify(key, script, releaseSig) {
		return nil, errors.New("installer does not match the release key")
	}
	if running != nil {
		const open = "installer_source() {\n\tcat <<'GHOST_INSTALLER'\n"
		const close = "\nGHOST_INSTALLER\n}"
		_, body, ok := bytes.Cut(script, []byte(open))
		program, _, done := bytes.Cut(body, []byte(close))
		if !ok || !done || len(running) == 0 || running[len(running)-1] != '\n' || !bytes.Equal(program, running[:len(running)-1]) {
			return nil, errors.New("running installer differs from the approved release")
		}
	}
	return keyFile, nil
}

// spkiPrefix is the DER of an ed25519 SubjectPublicKeyInfo up to the key's
// 32 bytes (RFC 8410).
var spkiPrefix = []byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}

// ParseKey returns the ed25519 key of a PEM "PUBLIC KEY" block holding
// nothing else.
func ParseKey(keyFile []byte) (ed25519.PublicKey, error) {
	block, rest := pem.Decode(keyFile)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("the key file is not one PEM PUBLIC KEY block")
	}
	der := block.Bytes
	if len(der) != len(spkiPrefix)+ed25519.PublicKeySize || !bytes.HasPrefix(der, spkiPrefix) {
		return nil, errors.New("the key file does not hold an ed25519 public key")
	}
	return ed25519.PublicKey(der[len(spkiPrefix):]), nil
}
