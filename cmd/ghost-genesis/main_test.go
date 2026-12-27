package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/internal/ghostgenesis"
)

// Historical Bitcoin blocks 971712..971731, shared with the independent
// reference implementation. This timestamp is not a launch time.
func TestHistoricalGenesisCommand(t *testing.T) {
	read := func(file string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(string(data)), "")
	}
	headers, err := hex.DecodeString(read("historical.headers.hex"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "headers")
	if err := os.WriteFile(path, headers, 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	if err := ghostgenesis.Run([]string{"derive", "-tl", "1792160678", "-headers", path}, &out, &diag); err != nil {
		t.Fatal(err)
	}
	want := "bitcoin-block 000000000000000000016d36071ca9aa47d17c5115d3bd4093b8d5a0c3b42b96\n" +
		"bitcoin-height 971726\nconfirmations 6\nmedian-time-past 1792160678\n" +
		"genesis-hash d5f2a2f5974b3517c16a6a0a4fb2f95ecf9af0b00c996cc604b572f59969e3a0\n" +
		"genesis-block " + read("historical.genesis.hex") + "\n"
	if out.String() != want || diag.Len() != 0 {
		t.Fatalf("genesis differs from reference: %s %s", out.String(), diag.String())
	}
}
