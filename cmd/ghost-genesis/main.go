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

// Command ghost-genesis derives the Ghost genesis block from the genesis
// Bitcoin-block rule (spec 06, section 8).
//
//	ghost-genesis derive -tl <unix seconds> -headers <file>
//	ghost-genesis launch -headers <file>
//
// Launch uses the compiled cutoff. Derive accepts a time for comparisons.
//
// The header file holds raw 80-byte Bitcoin mainnet block headers, the first
// of them the mainnet checkpoint pinned in the command and each other linked
// to an earlier one, possibly on competing branches. The command checks the
// header chain (the checkpoint, links, mainnet's difficulty rules for each
// header's bits, proof of work against them, timestamps above the median
// time past), reads the branch with the most
// work, selects the first block whose median time past is at or above T_L,
// requires it to be Confirmations deep, and prints the selected block, the
// genesis hash and the genesis block's RLP bytes. When the headers do not
// settle the choice it refuses and prints why. It reads only the file.
package main

import (
	"fmt"
	"os"

	"github.com/ethereum/go-ethereum/internal/ghostgenesis"
)

func main() {
	if err := ghostgenesis.Run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "ghost-genesis:", err)
		os.Exit(1)
	}
}
