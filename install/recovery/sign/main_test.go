package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFileHandoff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "signatures.txt")
	const public = "YWJjZA=="
	if err := saveBundle(path, public); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != public {
		t.Fatal("changed public bundle")
	}
	if saveBundle(path, "other") == nil {
		t.Fatal("overwrote bundle")
	}
}
func TestNoHostedSigner(t *testing.T) {
	t.Setenv("CI", "true")
	if err := run([]string{"v1.2.3", "commit", "1", "2", "stage", "key", "signatures"}); err == nil || err.Error() != "use a local disconnected console, outside remote sessions and CI" {
		t.Fatalf("console check: %v", err)
	}
}
