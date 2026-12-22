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

var usage = errors.New(`usage: offline-approval
  new ROLE NEW-DIR
  join ONLINE-PUB ED-PUB SLH-PUB NEW-PIN
  witness PIN NEW-EXCHANGE NEW-RECEIPT
  respond PIN ROLE BACKUP EXCHANGE
  review PIN REBUILD INSTALLER PREVIOUS-TAG TAG COMMIT
  approve PIN REBUILD INSTALLER PREVIOUS-TAG TAG COMMIT ROLE BACKUP NEW-SIGNATURE
  combine PIN REBUILD INSTALLER PREVIOUS-TAG TAG COMMIT ED-SIGNATURE SLH-SIGNATURE NEW-APPROVAL
ROLE is ed25519 or slh-dsa. Keep private files and paper codes on their own disconnected device.`)

func allowed(role string) bool { return role == classical || role == postQuantum }

func confirm(input io.Reader, tag string, digest [32]byte) bool {
	line, err := bufio.NewReader(io.LimitReader(input, 128)).ReadString('\n')
	return err == nil && line == fmt.Sprintf("approve %s %x\n", tag, digest)
}

func run(args []string) error {
	if len(args) == 0 {
		return usage
	}
	size := map[string]int{"new": 3, "join": 5, "witness": 4, "respond": 5, "review": 7, "approve": 10, "combine": 10}
	mode := args[0]
	if size[mode] != len(args) || (mode == "new" && !allowed(args[1])) || (mode == "respond" && !allowed(args[2])) || (mode == "approve" && !allowed(args[7])) {
		return usage
	}
	tty, err := local.Console()
	if err != nil {
		return err
	}
	defer tty.Close()
	switch mode {
	case "new":
		fmt.Fprintln(tty, "Generate only one approval key on this device. Keep the other on a separate device.")
		code, err := local.ConfirmCode(tty)
		if err != nil {
			return err
		}
		if err = prepare(args[1], args[2], code); err != nil {
			return err
		}
		fmt.Fprintln(tty, "Encrypted key written and read back. Share only the .pub file. Recover each backup before enrollment.")
		return nil
	case "join":
		if err := join(args[1], args[2], args[3], args[4]); err != nil {
			return err
		}
		p, err := readPair(args[4])
		if err != nil {
			return err
		}
		fmt.Fprintf(tty, "Verify both public keys independently before trusting the pair:\n%s\n", p.root)
		return nil
	}
	p, err := readPair(args[1])
	if err != nil {
		return err
	}
	fmt.Fprintf(tty, "Approval pair (SHA-256 of the line without newline): %x\n", sha256.Sum256([]byte(p.root)))
	switch mode {
	case "witness":
		wait := func(digest string) error {
			fmt.Fprintf(tty, "Recovery challenge digest: %s\n", digest)
			fmt.Fprintln(tty, "Obtain both responses from the backup devices and return them to this exchange within 30 minutes. Then press Enter.")
			_, err := bufio.NewReader(io.LimitReader(tty, 16)).ReadString('\n')
			return err
		}
		if err := p.witness(args[2], args[3], wait, time.Now); err != nil {
			return err
		}
		fmt.Fprintln(tty, "Verified both recovery responses. This receipt cannot approve an installer.")
		return nil
	case "respond":
		code, err := local.ReadCode(tty)
		if err != nil {
			return err
		}
		if err := p.respond(args[2], args[3], code, args[4]); err != nil {
			return err
		}
		fmt.Fprintln(tty, "Return only the response to the witness.")
		return nil
	}
	c, err := p.check(args[2], args[3], args[4], args[5], args[6], time.Now())
	if err != nil {
		return err
	}
	digest := sha256.Sum256(c.script)
	fmt.Fprintf(tty, "Matched the complete installer for %s after %s\nCommit %s\nIssued %s\nInstaller SHA-256 %x\n", args[5], args[4], args[6], c.start.UTC().Format(time.RFC3339), digest)
	switch mode {
	case "review":
		return nil
	case "approve":
		fmt.Fprintf(tty, "This will sign a release with %s. Check the pin, source, rebuild and publication record independently.\n", args[7])
		fmt.Fprintln(tty, "Type approve, the tag and the full installer digest separated by spaces to continue.")
		if !confirm(tty, args[5], digest) {
			return denied
		}
		code, err := local.ReadCode(tty)
		if err != nil {
			return err
		}
		if err := p.authorize(c, args[7], args[8], code, args[9], time.Now); err != nil {
			return err
		}
		fmt.Fprintln(tty, "One signature written. Transfer only this signature.")
		return nil
	case "combine":
		if err := p.combine(c, args[7], args[8], args[9], time.Now); err != nil {
			return err
		}
		fmt.Fprintln(tty, "Verified and combined both signatures. The online signature and independent publication approval are still required.")
		return nil
	}
	return usage
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
