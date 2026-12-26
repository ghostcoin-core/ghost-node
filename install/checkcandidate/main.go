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

// Command checkcandidate checks only the offline authorization prior to
// publication. Its input is a private staging directory, never an installation.
package main

import (
	"bytes"
	"fmt"
	"os"
	"time"

	"github.com/ethereum/go-ethereum/install/internal/approval"
	"github.com/ethereum/go-ethereum/install/internal/handoff"
)

func run() error {
	if len(os.Args) == 3 {
		r := handoff.Release{Tag: os.Getenv("TAG"), Commit: os.Getenv("SHA"), Run: os.Getenv("CANDIDATE"), Artifact: os.Getenv("ARTIFACT")}
		switch os.Args[1] {
		case "stage":
			return r.Stage(os.Args[2], "install", os.Getenv("RELEASE_BUNDLE"), time.Now())
		case "verify":
			return r.VerifyStaged(os.Args[2], "install", os.Getenv("RELEASE_BUNDLE"), time.Now())
		}
	}
	if len(os.Args) != 2 {
		return fmt.Errorf("usage: checkcandidate <staged-installer>")
	}
	template, err := os.ReadFile("install/install.sh")
	if err != nil {
		return err
	}
	root, err := approval.Field(template, "update_root")
	if err != nil {
		return err
	}
	expected, err := os.ReadFile("install/release-key.pub")
	if err != nil {
		return err
	}
	script, err := os.ReadFile(os.Args[1])
	if err != nil {
		return err
	}
	detached, err := os.ReadFile(os.Args[1] + ".root.sig")
	if err != nil {
		return err
	}
	key, err := approval.Offline(root, script, detached, time.Now())
	if err != nil {
		return err
	}
	if !bytes.Equal(key, expected) {
		return fmt.Errorf("unapproved release key")
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
