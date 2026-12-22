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

// Command pack writes the release archive from the two built programs.
package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"

	"github.com/ethereum/go-ethereum/install/internal/releasearchive"
)

func run(args []string) error {
	if len(args) != 3 {
		return errors.New("usage: pack STAGE BUILD NEW-ARCHIVE")
	}
	build, err := strconv.Atoi(args[1])
	if err != nil || build < 0 || build > 999999999 || strconv.Itoa(build) != args[1] {
		return errors.New("invalid build number")
	}
	f, err := os.OpenFile(args[2], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	err = releasearchive.Write(f, args[0], build, runtime.GOOS == "windows")
	closed := f.Close()
	if err != nil {
		return err
	}
	return closed
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
