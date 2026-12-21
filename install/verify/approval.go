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
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/install/internal/approval"
)

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("oversize approval input")
	}
	return data, nil
}

// For an updated node, the caller gets the PEM key. For a first install
// or manual recovery, require an independently authenticated build and
// digest too and return the exact checked bytes. Never reopen the script.
func checkFiles(args []string, out io.Writer, now time.Time) error {
	var file, root, running, build, digest string
	switch args[0] {
	case "--approve":
		if len(args) != 3 && len(args) != 4 {
			return errors.New("usage: ghost-verify --approve <pinned-authority> <installer> [running-body]")
		}
		root, file = args[1], args[2]
		if len(args) == 4 {
			if args[3] == "" {
				return errors.New("empty running body path")
			}
			running = args[3]
		}
	case "--verified-installer":
		if len(args) != 5 {
			return errors.New("usage: ghost-verify --verified-installer <authority-file> <expected-build> <expected-sha256> <installer>")
		}
		pin, err := readLimited(args[1], 256)
		if err != nil {
			return err
		}
		root = strings.TrimSuffix(string(pin), "\n")
		build, digest, file = args[2], args[3], args[4]
	default:
		return errors.New("unknown installer check")
	}
	const maxInstaller = 1024 * 1024
	script, err := readLimited(file, maxInstaller)
	if err != nil {
		return err
	}
	online, err := readLimited(file+".sig", ed25519.SignatureSize)
	if err != nil {
		return err
	}
	offline, err := readLimited(file+".root.sig", approval.SignatureSize)
	if err != nil {
		return err
	}
	var body []byte
	if running != "" {
		body, err = readLimited(running, maxInstaller)
		if err != nil {
			return err
		}
	}
	key, err := approval.Check(root, script, online, offline, body, now)
	if err != nil {
		return err
	}
	if args[0] == "--verified-installer" {
		sum := sha256.Sum256(script)
		value, e := approval.Field(script, "release_build")
		if e != nil || value != build || hex.EncodeToString(sum[:]) != digest {
			return errors.New("installer differs from the expected build or digest")
		}
		_, err = out.Write(script)
	} else {
		_, err = out.Write(key)
	}
	return err
}
