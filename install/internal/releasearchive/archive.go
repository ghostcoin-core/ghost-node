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

// Package releasearchive constructs a canonical compressed node archive.
// The release workflow and the offline rebuild use identical inputs.
// No owner name, timestamp, mode, path or extended attributes from the
// build machine enter the archive.
package releasearchive

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const maxBinary = 256 << 20

func header(name string, size, mode int64) *tar.Header {
	return &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: size,
		Format: tar.FormatUSTAR, ModTime: time.Unix(0, 0).UTC()}
}

func add(out *tar.Writer, dir, name string) error {
	path := filepath.Join(dir, name)
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > maxBinary {
		return fmt.Errorf("invalid release input %s", name)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return fmt.Errorf("changed release input %s", name)
	}
	if err = out.WriteHeader(header(name, st.Size(), 0755)); err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(f, st.Size()+1))
	if err != nil || n != st.Size() {
		return fmt.Errorf("cannot package %s", name)
	}
	return nil
}

// Write includes only the two programs and the canonical build file.
// Build zero is reserved for unpublished test builds.
func Write(w io.Writer, dir string, build int, windows bool) error {
	if build < 0 || build > 999999999 {
		return errors.New("invalid build number")
	}
	suffix := ""
	if windows {
		suffix = ".exe"
	}
	compressed := gzip.NewWriter(w)
	out := tar.NewWriter(compressed)
	for _, name := range []string{"geth", "ghost-dash"} {
		if err := add(out, dir, name+suffix); err != nil {
			return err
		}
	}
	payload := fmt.Sprintf("%d\n", build)
	if err := out.WriteHeader(header("release-build", int64(len(payload)), 0644)); err != nil {
		return err
	}
	if _, err := io.WriteString(out, payload); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return compressed.Close()
}
