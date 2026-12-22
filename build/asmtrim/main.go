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

// Command asmtrim extends Go's package-local filename rewrites to assembly
// includes from sibling directories. It runs during the build only.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Keep the toolchain's more specific rules first. In particular, do not
// replace the package or object directory rules with a cache-wide rule.
func trimAssembly(args []string, cache string) error {
	if len(args) == 1 && args[0] == "-V=full" {
		return nil
	}
	if !filepath.IsAbs(cache) || strings.ContainsAny(cache, ";\r\n") || strings.Contains(cache, "=>") {
		return fmt.Errorf("expected an absolute module cache without path rewrite separators")
	}
	at := -1
	for i, arg := range args {
		if strings.HasPrefix(arg, "-trimpath=") || (arg == "-trimpath" && at != -1) {
			return fmt.Errorf("unexpected assembler path flags")
		}
		if arg == "-trimpath" {
			at = i + 1
		}
	}
	if at < 0 || at >= len(args) || args[at] == "" {
		return fmt.Errorf("missing assembler path rules")
	}
	args[at] += ";" + filepath.Clean(cache) + "=>"
	return nil
}

func main() {
	if len(os.Args) < 2 || !filepath.IsAbs(os.Args[1]) {
		fmt.Fprintln(os.Stderr, "expected an absolute Go tool path")
		os.Exit(1)
	}
	tool, args := os.Args[1], os.Args[2:]
	if name := filepath.Base(tool); name == "asm" || name == "asm.exe" {
		if err := trimAssembly(args, os.Getenv("GOMODCACHE")); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	cmd := exec.Command(tool, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			os.Exit(exit.ExitCode())
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
