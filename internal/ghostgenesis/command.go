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
	"time"

	"github.com/ethereum/go-ethereum/params/ghost"
)

var errUsage = errors.New("usage: ghost-genesis derive -tl <unix seconds> -headers <file> or ghost-genesis launch -headers <file>")

// Run runs the command with its arguments, without the program name, on
// Bitcoin mainnet headers.
func Run(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "launch" {
		return runLaunch(args[1:], ghost.MainNetLaunchTime, time.Now().Unix(), stdout, stderr)
	}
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
	return writeDerivation(c, *tl, headers, stdout)
}

// runLaunch uses only the cutoff compiled into the source release.
// Publication is verified separately and is never a consensus input.
func runLaunch(args []string, cutoff uint64, now int64, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("launch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("headers", "", "file of raw Bitcoin headers")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *path == "" {
		return errUsage
	}
	if cutoff == 0 {
		return errors.New("no mainnet launch time is frozen")
	}
	if now < 0 || uint64(now) < cutoff {
		return errors.New("the mainnet launch cutoff has not arrived")
	}
	headers, err := ReadSnapshot(*path)
	if err != nil {
		return err
	}
	return writeDerivation(mainnetChain(), cutoff, headers, stdout)
}

// ReadSnapshot applies the same file limits in the launch command and the node.
func ReadSnapshot(path string) ([]byte, error) {
	// Opening a pipe can wait for a writer. The input must be a saved file.
	if info, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("checking local Bitcoin headers: %w", err)
	} else if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular file of Bitcoin headers")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening local Bitcoin headers: %w", err)
	}
	defer f.Close()
	// Only the checkpoint through confirmation is needed. Bound the file
	// before allocating the parsed tree, including if the file grows.
	const limit = BitcoinHeaderSize * 100_000
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit || info.Size()%BitcoinHeaderSize != 0 {
		return nil, errors.New("expected a regular file with 1 to 100000 complete Bitcoin headers")
	}
	headers, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
	if err != nil {
		return nil, err
	}
	if int64(len(headers)) != info.Size() {
		return nil, errors.New("Bitcoin header file changed length")
	}
	return headers, nil
}

func writeDerivation(c chain, tl uint64, headers []byte, stdout io.Writer) error {
	d, err := deriveOn(c, tl, headers)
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
