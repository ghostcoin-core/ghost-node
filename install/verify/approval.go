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
	"errors"
	"io"
	"os"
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

func approveFiles(args []string) error {
	if len(args) != 2 && len(args) != 3 {
		return errors.New("usage: ghost-verify --approve <pinned-authority> <installer> [running-body]")
	}
	const maxInstaller = 1024 * 1024
	file := args[1]
	script, err := readLimited(file, maxInstaller)
	if err != nil {
		return err
	}
	online, err := readLimited(file+".sig", ed25519.SignatureSize)
	if err != nil {
		return err
	}
	offline, err := readLimited(file+".root.sig", ed25519.SignatureSize)
	if err != nil {
		return err
	}
	var body []byte
	if len(args) == 3 {
		body, err = readLimited(args[2], maxInstaller)
		if err != nil {
			return err
		}
	}
	key, err := approval.Check(args[0], script, online, offline, body, time.Now())
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(key)
	return err
}
