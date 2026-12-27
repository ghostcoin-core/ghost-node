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

package ghostgenesis

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

var errUsage = errors.New("usage: ghost-genesis derive -tl <unix seconds> -headers <file>")

// Run runs the command with its arguments, without the program name, on
// Bitcoin mainnet headers.
func Run(args []string, stdout, stderr io.Writer) error {
	return runOn(mainnetChain(), args, stdout, stderr)
}

// runOn is run for headers of the chain c.
func runOn(c chain, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "derive" {
		return errUsage
	}
	fs := flag.NewFlagSet("derive", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tl := fs.Uint64("tl", 0, "T_L, in Unix seconds")
	path := fs.String("headers", "", "file of raw 80-byte Bitcoin block headers, in order")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *tl == 0 || *path == "" {
		return errUsage
	}
	headers, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	d, err := deriveOn(c, *tl, headers)
	if err != nil {
		return err
	}
	enc, err := d.Encoded()
	if err != nil {
		return err
	}
	bitcoin := Display(d.BitcoinHash)
	_, err = fmt.Fprintf(stdout, "bitcoin-block %x\nbitcoin-height %d\nconfirmations %d\nmedian-time-past %d\ngenesis-hash %x\ngenesis-block %x\n",
		bitcoin, d.BitcoinHeight, d.Confirmations, d.MedianTime, d.Block.Hash(), enc)
	return err
}
