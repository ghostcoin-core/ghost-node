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
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ethereum/go-ethereum/install/recovery/internal/local"
)

const usage = "usage: release-recovery prepare NEW-PRIVATE-DIR | witness TRUSTED-PUBLIC-KEY NEW-EXCHANGE-DIR | prove TRUSTED-PUBLIC-KEY PRIVATE-DIR EXCHANGE-DIR"

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "prepare":
		if len(args) != 2 {
			return errors.New(usage)
		}
	case "witness":
		if len(args) != 3 {
			return errors.New(usage)
		}
	case "prove":
		if len(args) != 4 {
			return errors.New(usage)
		}
	default:
		return errors.New(usage)
	}
	tty, err := local.Console()
	if err != nil {
		return err
	}
	defer tty.Close()
	if args[0] == "prepare" {
		code, err := local.ConfirmCode(tty)
		if err != nil {
			return err
		}
		if err := prepare(args[1], code); err != nil {
			return err
		}
		fmt.Fprintln(tty, "Recovery identity saved. Only recipient.txt may go to the signer. This is not a backup of the signer yet.")
		return nil
	}
	pub, err := trustedKey(args[1])
	if err != nil {
		return local.Refused
	}
	fmt.Fprintf(tty, "Expected Ed25519 public key (SHA-256 of raw bytes): %x\n", sha256.Sum256(pub))
	if args[0] == "prove" {
		code, err := local.ReadCode(tty)
		if err != nil {
			return err
		}
		if err := prove(pub, args[2], args[3], code); err != nil {
			return err
		}
		fmt.Fprintln(tty, "Return the exchange directory to the witness. Keep the backup media here.")
		return nil
	}
	wait := func(digest string) error {
		fmt.Fprintf(tty, "Challenge digest: %s\n", digest)
		fmt.Fprintln(tty, "Take the exchange directory to the recovery device. Return it here with the response within 30 minutes. Then press Enter.")
		if _, err := bufio.NewReader(io.LimitReader(tty, 16)).ReadString('\n'); err != nil {
			return local.Refused
		}
		return nil
	}
	if err := witness(pub, args[2], wait, time.Now); err != nil {
		return err
	}
	fmt.Fprintln(tty, "Verified both the challenge and the expected signing key. This does not approve a release or authorize deletion.")
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
