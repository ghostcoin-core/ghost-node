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
	"strings"
	"time"

	"golang.org/x/term"
)

const usage = "usage: release-recovery prepare NEW-PRIVATE-DIR | witness TRUSTED-PUBLIC-KEY NEW-EXCHANGE-DIR | prove TRUSTED-PUBLIC-KEY PRIVATE-DIR EXCHANGE-DIR"

func readCode(tty *os.File) (string, error) {
	fmt.Fprintln(tty, "Enter the recovery code from paper (hidden):")
	raw, err := term.ReadPassword(int(tty.Fd()))
	defer clear(raw)
	fmt.Fprintln(tty)
	if err != nil {
		return "", refused
	}
	code := strings.ReplaceAll(strings.TrimSpace(string(raw)), " ", "")
	if len(code) != encoding.EncodedLen(32) {
		return "", refused
	}
	decoded, err := encoding.DecodeString(code)
	defer clear(decoded)
	if err != nil || encoding.EncodeToString(decoded) != code {
		return "", refused
	}
	return code, nil
}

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
	// An operator must use a trusted local console. These checks do not
	// establish physical isolation, which the operator must verify separately.
	for _, name := range []string{"SSH_CLIENT", "SSH_TTY", "SSH_CONNECTION", "CI", "GITHUB_ACTIONS"} {
		if os.Getenv(name) != "" {
			return errors.New("use a local disconnected console, outside remote sessions and CI")
		}
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return refused
	}
	defer tty.Close()
	if !term.IsTerminal(int(tty.Fd())) {
		return refused
	}
	fmt.Fprintln(tty, "Use only on a disconnected computer with no terminal recording or screen sharing.")
	if args[0] == "prepare" {
		code := newCode()
		fmt.Fprintln(tty, "Write this code on paper. Keep it separate from all backup media. Never send it.")
		for i := 0; i < len(code); i += 4 {
			if _, err := fmt.Fprint(tty, code[i:i+4], " "); err != nil {
				return refused
			}
		}
		fmt.Fprintln(tty)
		check, err := readCode(tty)
		if err != nil || check != code {
			return errors.New("codes did not match, no backup was created")
		}
		if err := prepare(args[1], code); err != nil {
			return err
		}
		fmt.Fprintln(tty, "Recovery identity saved. Only recipient.txt may go to the signer. This is not a backup of the signer yet.")
		return nil
	}
	pub, err := trustedKey(args[1])
	if err != nil {
		return refused
	}
	fmt.Fprintf(tty, "Expected Ed25519 public key (SHA-256 of raw bytes): %x\n", sha256.Sum256(pub))
	if args[0] == "prove" {
		code, err := readCode(tty)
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
			return refused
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
