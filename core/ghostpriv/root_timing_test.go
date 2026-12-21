// Copyright 2026 The Ghost Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

//go:build cgo && (ghostrelease || ghostproofs) && (linux || darwin)

package ghostpriv_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core/ghostpriv"
)

const (
	// The full benchmark writes three files. With this variable set
	// a missing or invalid file must never select the smaller fixture.
	rootProofDirEnv = "GHOST_ROOT_PROOF_DIR"

	timingItems   = 8 * 29
	rootsPerBlock = 4
	timingRounds  = 10
	rootBudget    = 3000 * time.Millisecond
)

// cpuModel is the machine's CPU model as /proc/cpuinfo names it.
func cpuModel() string {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "model name" {
				return strings.TrimSpace(v)
			}
		}
	}
	return "unknown (" + runtime.GOARCH + ")"
}

// Only the verifier's public inputs are timed. The benchmark reuses a
// batch of eight reveals. Its 232 slots do not represent executable spends.
func timingInputs(raw []byte) (*ghostpriv.BundleInputs, error) {
	if len(raw) != ghostpriv.RootBindingSize+timingItems*ghostpriv.BundleRevealPublicSize {
		return nil, fmt.Errorf("wrong benchmark input length: %d", len(raw))
	}
	in := &ghostpriv.BundleInputs{
		ChainID:       binary.BigEndian.Uint64(raw[:8]),
		Version:       ghostpriv.BundleVersion,
		RevealVersion: ghostpriv.RevealVersion,
		Count:         timingItems,
		Reveals:       string(raw[ghostpriv.RootBindingSize:]),
	}
	if !bytes.Equal(in.RootInputs(), raw) {
		return nil, fmt.Errorf("benchmark input versions do not match the node")
	}
	return in, nil
}

func timingFile(dir, name string, size int) ([]byte, error) {
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, int64(size)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) != size {
		return nil, fmt.Errorf("%s: want exactly %d bytes", name, size)
	}
	return raw, nil
}

func timingSample(t *testing.T) (ghostpriv.Verifier, *ghostpriv.BundleInputs, []byte) {
	t.Helper()
	dir := os.Getenv(rootProofDirEnv)
	if dir == "" {
		t.Log("small test fixture only")
		b, p := loadBundleRoot(t), loadPublicRoot(t)
		return linkedRootVerifier(t, b, p), ghostpriv.NewBundleInputs(b.chainID, b.genesis, []*ghostpriv.Reveal{b.reveal}), b.proof
	}
	read := func(name string, size int) []byte {
		t.Helper()
		data, err := timingFile(dir, name, size)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	v, err := ghostpriv.NewTimingVerifier(read("root_key.bin", ghostpriv.RootKeySize))
	if err != nil {
		t.Fatal(err)
	}
	in, err := timingInputs(read("root_inputs.bin", ghostpriv.RootBindingSize+timingItems*ghostpriv.BundleRevealPublicSize))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("production bundle key and %d public inputs", in.Count)
	return v, in, read("shrink_proof.bin", ghostpriv.ProofSize)
}

func TestFullTimingInputs(t *testing.T) {
	raw := make([]byte, ghostpriv.RootBindingSize+timingItems*ghostpriv.BundleRevealPublicSize)
	binary.BigEndian.PutUint64(raw, 42)
	binary.BigEndian.PutUint16(raw[8:], ghostpriv.RevealVersion)
	raw[10] = byte(ghostpriv.RevealVersion)
	raw[len(raw)-1] = 7
	in, err := timingInputs(raw)
	if err != nil || in.ChainID != 42 || in.RevealCount() != timingItems || !bytes.Equal(in.RootInputs(), raw) {
		t.Fatalf("input round trip: %v", err)
	}
	for _, bad := range [][]byte{nil, raw[:len(raw)-1], append(bytes.Clone(raw), 1)} {
		if _, err := timingInputs(bad); err == nil {
			t.Fatal("accepted a partial or overlong file")
		}
	}
	for _, offset := range []int{8, 9, 10} {
		bad := bytes.Clone(raw)
		bad[offset] ^= 1
		if _, err := timingInputs(bad); err == nil {
			t.Fatal("accepted wrong version")
		}
	}
	key := make([]byte, ghostpriv.RootKeySize)
	binary.LittleEndian.PutUint32(key, ghostpriv.RootKeyBundle)
	if _, err := ghostpriv.NewTimingVerifier(key); err == nil {
		t.Fatal("accepted a non-production key")
	}
	dir := t.TempDir()
	if _, err := timingFile(dir, "missing", 1); err == nil {
		t.Fatal("missing timing file accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "sample"), []byte{1, 2}, 0600); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1, 2, 3} {
		if _, err := timingFile(dir, "sample", size); (err == nil) != (size == 2) {
			t.Fatalf("file size check %d: %v", size, err)
		}
	}
}

// TestLinkedRootVerifierTiming times the four root verifications of one block
// through the linked verifier, for ten rounds, and reports the median and the
// worst against the 3,000 ms of spec 07 section 4. It fails, never skips, when
// no proof can be loaded.
func TestLinkedRootVerifierTiming(t *testing.T) {
	v, in, proof := timingSample(t)

	// Once outside the timing: the proof must verify, or the numbers mean nothing.
	if err := ghostpriv.VerifyBundleRoot(v, in, proof); err != nil {
		t.Fatalf("the saved root proof: %v", err)
	}
	times := make([]time.Duration, timingRounds)
	for i := range times {
		start := time.Now()
		for j := 0; j < rootsPerBlock; j++ {
			if err := ghostpriv.VerifyBundleRoot(v, in, proof); err != nil {
				t.Fatalf("round %d, root %d: %v", i, j, err)
			}
		}
		times[i] = time.Since(start)
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	median := (times[timingRounds/2-1] + times[timingRounds/2]) / 2
	worst := times[timingRounds-1]

	t.Logf("measured: %d root verifications per block, %d rounds, proof field of %d bytes", rootsPerBlock, timingRounds, len(proof))
	t.Logf("measured: median %d ms, worst %d ms against the %d ms budget", median.Milliseconds(), worst.Milliseconds(), rootBudget.Milliseconds())
	t.Logf("machine: %s, %d cores", cpuModel(), runtime.NumCPU())
}
