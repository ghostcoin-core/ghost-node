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

package releasearchive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestArchiveContents(t *testing.T) {
	for _, windows := range []bool{false, true} {
		suffix := ""
		if windows {
			suffix = ".exe"
		}
		var first bytes.Buffer
		programs := []string{"geth" + suffix, "ghost-dash" + suffix}
		for i := 0; i < 2; i++ {
			dir := t.TempDir()
			stamp := time.Unix(int64(1700000000+i*3600), 0)
			for _, program := range programs {
				file := filepath.Join(dir, program)
				if err := os.WriteFile(file, []byte(program), []os.FileMode{0600, 0755}[i]); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(file, stamp, stamp); err != nil {
					t.Fatal(err)
				}
			}
			// Unrelated and stale files must have no effect.
			if err := os.WriteFile(filepath.Join(dir, "release-build"), []byte("999\n"), 0600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err := Write(&out, dir, 123, windows); err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				first = out
				continue
			}
			if !bytes.Equal(out.Bytes(), first.Bytes()) {
				t.Fatal("file metadata changed compressed output")
			}
			var changed bytes.Buffer
			if err := Write(&changed, dir, 124, windows); err != nil || bytes.Equal(changed.Bytes(), first.Bytes()) {
				t.Fatal("release number ignored")
			}
		}
		z, err := gzip.NewReader(&first)
		if err != nil {
			t.Fatal(err)
		}
		if z.Name != "" || !z.ModTime.IsZero() || z.Comment != "" || len(z.Extra) != 0 {
			t.Fatal("gzip metadata")
		}
		tr := tar.NewReader(z)
		for _, name := range append(programs, "release-build") {
			h, err := tr.Next()
			if err != nil {
				t.Fatal(err)
			}
			mode, content := int64(0755), name
			if name == "release-build" {
				mode, content = 0644, "123\n"
			}
			if h.Name != name || h.Mode != mode || h.Format != tar.FormatUSTAR || h.Typeflag != tar.TypeReg || h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" || h.ModTime.Unix() != 0 {
				t.Fatal("noncanonical archive header")
			}
			body, err := io.ReadAll(tr)
			if err != nil || string(body) != content {
				t.Fatal("member contents")
			}
		}
		if _, err := tr.Next(); err != io.EOF {
			t.Fatal("extra member")
		}
		if rest, err := io.ReadAll(z); err != nil || len(rest) != 0 {
			t.Fatal("trailing data or invalid checksum")
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRejectInvalidStage(t *testing.T) {
	dir := t.TempDir()
	if Write(io.Discard, dir, 0, false) == nil {
		t.Fatal("missing programs")
	}
	if err := os.WriteFile(filepath.Join(dir, "geth"), []byte("node"), 0600); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "ghost-dash")
	if err := os.Symlink("geth", f); err == nil {
		if Write(io.Discard, dir, 0, false) == nil {
			t.Fatal("linked input")
		}
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(f, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if Write(io.Discard, dir, 0, false) == nil {
		t.Fatal("empty program")
	}
	if err := os.WriteFile(f, []byte("dashboard"), 0600); err != nil {
		t.Fatal(err)
	}
	if Write(io.Discard, dir, -1, false) == nil || Write(io.Discard, dir, 1000000000, false) == nil {
		t.Fatal("bad build")
	}
	if Write(io.Discard, dir, 0, false) != nil {
		t.Fatal("unpublished test build")
	}
	if Write(io.Discard, dir, 0, true) == nil {
		t.Fatal("wrong platform")
	}
	if Write(io.Discard, dir, 999999999, false) != nil {
		t.Fatal("last build")
	}
	if Write(shortWriter{}, dir, 1, false) == nil {
		t.Fatal("write failure")
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, io.ErrShortWrite }
