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
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestAssemblyFilenames(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "separate module cache")
	const rules = "source=>example.org/mod@v1/pkg;object=>"
	got := []string{"-p", "pkg", "-trimpath", rules, "-I", "include", "entry.s"}
	want := []string{"-p", "pkg", "-trimpath", rules + ";" + cache + "=>", "-I", "include", "entry.s"}
	if err := trimAssembly(got, cache+string(os.PathSeparator)); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("assembler flags %q, error %v", got, err)
	}
	probe := []string{"-V=full"}
	if err := trimAssembly(probe, ""); err != nil || len(probe) != 1 || probe[0] != "-V=full" {
		t.Fatalf("version probe changed: %q, %v", probe, err)
	}
	for _, path := range []string{"", "relative", cache + ";other", cache + "=>other", cache + "\nother"} {
		if trimAssembly([]string{"-trimpath", rules}, path) == nil {
			t.Errorf("accepted path %q", path)
		}
	}
	for _, flags := range [][]string{
		nil, {"-trimpath"}, {"-trimpath", ""}, {"-trimpath=" + rules},
		{"-trimpath", rules, "-trimpath", "other"},
		{"-trimpath", rules, "-trimpath=other"},
	} {
		if trimAssembly(flags, cache) == nil {
			t.Errorf("accepted assembler flags %q", flags)
		}
	}
}

// An include outside its package must retain the same relative filename
// in both outputs, including when a cache directory contains a space.
func TestSharedInclude(t *testing.T) {
	if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		t.Skip("native release architectures are arm64 and amd64")
	}
	base := t.TempDir()
	tool := "ghost-asmtrim"
	if runtime.GOOS == "windows" {
		tool += ".exe"
	}
	run := func(cmd *exec.Cmd) {
		t.Helper()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", cmd, err, out)
		}
	}
	run(exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", filepath.Join(base, tool), "."))
	var previous []byte
	for _, name := range []string{"a", "another cache"} {
		dir := filepath.Join(base, name)
		for file, src := range map[string]string{
			"go.mod":          "module example.org/fixture\n\ngo 1.26.0\n",
			"main.go":         "package main\nimport \"example.org/fixture/pkg\"\nfunc main() { pkg.Entry() }\n",
			"pkg/entry.go":    "package pkg\nfunc Entry()\n",
			"pkg/entry.s":     "#include \"../common/shared.s\"\n",
			"common/shared.s": "#include \"textflag.h\"\nTEXT ·Entry(SB), NOSPLIT, $0-0\n RET\n",
		} {
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(src), 0600); err != nil {
				t.Fatal(err)
			}
		}
		binary := filepath.Join(dir, "fixture")
		cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", binary, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOENV=off", "GOPROXY=off", "GOWORK=off", "GOTOOLCHAIN=local",
			"PATH="+base+string(os.PathListSeparator)+os.Getenv("PATH"), "CGO_ENABLED=0",
			"GOCACHE="+filepath.Join(base, name+"-build"), "GOMODCACHE="+dir,
			"GOFLAGS=-modcacherw -toolexec=ghost-asmtrim")
		run(cmd)
		data, err := os.ReadFile(binary)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte("common/shared.s")) || bytes.Contains(data, []byte(filepath.ToSlash(dir))) {
			t.Fatal("expected a relative source filename")
		}
		if previous != nil && !bytes.Equal(previous, data) {
			t.Fatal("changing the cache location changed the executable")
		}
		previous = data
	}
}
