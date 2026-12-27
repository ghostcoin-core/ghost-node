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
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/ghostrules"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params/types/genesisT"
	"github.com/ethereum/go-ethereum/rlp"
)

// output is the parsed output of a derive run.
type output map[string]string

// deriveCmd runs the command on a header file of the fixtures' test chain
// and returns its parsed output.
func deriveCmd(t *testing.T, tl uint64, path string) (output, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err := runOn(normalChain(t), []string{"derive", "-tl", strconv.FormatUint(tl, 10), "-headers", path}, &stdout, &stderr)
	if err != nil {
		if stdout.Len() != 0 {
			t.Fatalf("a refused derivation printed %q", stdout.String())
		}
		return nil, err
	}
	out := make(output)
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		key, value, ok := strings.Cut(line, " ")
		if !ok {
			t.Fatalf("output line %q", line)
		}
		out[key] = value
	}
	return out, nil
}

// requireGenesis checks a derivation's output against the selected block the
// generator mined and against the golden genesis of the fixture, and returns
// the golden genesis block.
func requireGenesis(t *testing.T, name string, out output, want fixtureHeader, height int) *types.Block {
	t.Helper()
	display := Display(want.hash)
	if got := out["bitcoin-block"]; got != hex.EncodeToString(display[:]) {
		t.Errorf("selected Bitcoin block %s, want %x", got, display)
	}
	if got := out["bitcoin-height"]; got != strconv.Itoa(height) {
		t.Errorf("selected height %s, want %d", got, height)
	}
	if got := out["confirmations"]; got != strconv.Itoa(Confirmations) {
		t.Errorf("confirmations %s, want %d", got, Confirmations)
	}
	if got := out["median-time-past"]; got != strconv.Itoa(fixtureTL) {
		t.Errorf("median time past %s, want T_L %d", got, fixtureTL)
	}
	requirePinned(t, name+".genesis.hex", out["genesis-block"]+"\n")

	golden, err := os.ReadFile(filepath.Join(fixtureDir, name+".genesis.hex"))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := hex.DecodeString(strings.TrimSpace(string(golden)))
	if err != nil {
		t.Fatal(err)
	}
	block := new(types.Block)
	if err := rlp.DecodeBytes(enc, block); err != nil {
		t.Fatalf("golden genesis of %s: %v", name, err)
	}
	if got := out["genesis-hash"]; got != hex.EncodeToString(block.Hash().Bytes()) {
		t.Errorf("genesis hash %s, the golden block's is %x", got, block.Hash())
	}
	// The fields of the rule, read back from the golden block.
	h := block.Header()
	start := ghostrules.Launch30s().StartDifficulty
	switch {
	case h.Number.Sign() != 0 || h.ParentHash != (common.Hash{}):
		t.Errorf("genesis number %v, parent %x", h.Number, h.ParentHash)
	case !bytes.Equal(h.Extra, display[:]):
		t.Errorf("genesis extra data %x, want the Bitcoin block %x", h.Extra, display)
	case h.Time != fixtureTL+6000:
		t.Errorf("genesis time %d, want the median time past %d plus 6000", h.Time, fixtureTL)
	case h.Difficulty.Cmp(start) != 0:
		t.Errorf("genesis difficulty %v, want the preset's starting difficulty %v", h.Difficulty, start)
	case h.GasLimit != GenesisGasLimit:
		t.Errorf("genesis gas limit %d, want %d", h.GasLimit, GenesisGasLimit)
	case h.Root != types.EmptyRootHash:
		t.Errorf("genesis state root %x, want the empty root", h.Root)
	case h.CoinTreeRoot == nil || h.DataTreeRoot == nil || h.DataMarkerRoot == nil:
		t.Errorf("genesis without the coin and data tree roots and the data marker root")
	case len(block.Transactions()) != 0 || len(block.Uncles()) != 0:
		t.Errorf("genesis with a body")
	}
	return block
}

func TestDeriveGenesisNormal(t *testing.T) {
	path, _ := loadFixture(t, "normal")
	out, err := deriveCmd(t, fixtureTL, path)
	if err != nil {
		t.Fatal(err)
	}
	main := fixtures(t)["normal"].headers
	requireGenesis(t, "normal", out, main[20], 20)

	// One second later, block 20's median time past is below T_L, and block
	// 21 would be the selected block, with one confirmation too few.
	if _, err := deriveCmd(t, fixtureTL+1, path); !errors.Is(err, ErrTooFewConfirmations) {
		t.Errorf("T_L one second later: error %v, want %v", err, ErrTooFewConfirmations)
	}
	// An earlier T_L selects an earlier block and another genesis.
	earlier, err := deriveCmd(t, uint64(mainTime(13)), path)
	if err != nil {
		t.Fatal(err)
	}
	display := Display(main[18].hash)
	if earlier["bitcoin-block"] != hex.EncodeToString(display[:]) || earlier["genesis-hash"] == out["genesis-hash"] {
		t.Errorf("an earlier T_L selected %s with genesis %s", earlier["bitcoin-block"], earlier["genesis-hash"])
	}
}

func TestDeriveGenesisTooFewConfirmations(t *testing.T) {
	path, _ := loadFixture(t, "too_few_confirmations")
	_, err := deriveCmd(t, fixtureTL, path)
	if !errors.Is(err, ErrTooFewConfirmations) {
		t.Fatalf("error %v, want %v", err, ErrTooFewConfirmations)
	}
	display := Display(fixtures(t)["normal"].headers[20].hash)
	requirePinned(t, "too_few_confirmations.refused.txt", err.Error()+"\n")
	if want := fmt.Sprintf("block %x has 5, want %d", display, Confirmations); !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not name %q", err, want)
	}
}

func TestDeriveGenesisReorg(t *testing.T) {
	path, raw := loadFixture(t, "reorg")
	f := fixtures(t)
	main := f["normal"].headers
	reorg := f["reorg"].headers[fixtureMainLen:]

	// The main branch alone, the first headers of the file, selects its
	// block 20 with exactly the confirmations.
	mainOnly, err := deriveOn(normalChain(t), fixtureTL, raw[:fixtureMainLen*BitcoinHeaderSize])
	if err != nil {
		t.Fatal(err)
	}
	if mainOnly.BitcoinHash != main[20].hash {
		t.Fatalf("the main branch alone selected %x, want its block 20", Display(mainOnly.BitcoinHash))
	}

	// The whole file holds a heavier branch, which leaves the main branch
	// after block 10 and reaches T_L later: it selects that branch's block 25.
	out, err := deriveCmd(t, fixtureTL, path)
	if err != nil {
		t.Fatal(err)
	}
	selected := reorg[25-fixtureForkAt-1]
	block := requireGenesis(t, "reorg", out, selected, 25)
	if block.Hash() == mainOnly.Block.Hash() {
		t.Fatal("the heavier branch did not change the genesis")
	}

	// Cut back to the main branch's work, the branches tie and disagree: the
	// main branch selects its block 20, the other its block 25 with one
	// confirmation. The headers do not settle the choice.
	tied := raw[:(fixtureMainLen+25-fixtureForkAt)*BitcoinHeaderSize]
	if _, err := deriveOn(normalChain(t), fixtureTL, tied); !errors.Is(err, ErrTiedBranches) {
		t.Errorf("tied branches: error %v, want %v", err, ErrTiedBranches)
	}
	// With one more block the other branch is heavier but its block 25 is
	// two confirmations deep: refused, not the main branch's choice.
	short := raw[:(fixtureMainLen+26-fixtureForkAt)*BitcoinHeaderSize]
	if _, err := deriveOn(normalChain(t), fixtureTL, short); !errors.Is(err, ErrTooFewConfirmations) {
		t.Errorf("heavier branch, two confirmations: error %v, want %v", err, ErrTooFewConfirmations)
	}
}

// TestGenesisTimestampOffset checks that the genesis timestamp is the
// selected block's median time past plus the 6000 seconds of the spec, for
// every fixture and for a T_L that selects an earlier block.
func TestGenesisTimestampOffset(t *testing.T) {
	if GenesisOffset != 6000 {
		t.Fatalf("GenesisOffset %d, the spec gives 6000", GenesisOffset)
	}
	for _, c := range []struct {
		name string
		tl   uint64
	}{
		{"normal", fixtureTL},
		{"reorg", fixtureTL},
		{"normal", uint64(mainTime(13))},
	} {
		_, raw := loadFixture(t, c.name)
		d, err := deriveOn(normalChain(t), c.tl, raw)
		if err != nil {
			t.Fatalf("%s at T_L %d: %v", c.name, c.tl, err)
		}
		want := uint64(d.MedianTime) + 6000
		if d.Genesis.Timestamp != want {
			t.Errorf("%s at T_L %d: genesis timestamp %d, want MTP %d + 6000", c.name, c.tl, d.Genesis.Timestamp, d.MedianTime)
		}
		if got := d.Block.Time(); got != want {
			t.Errorf("%s at T_L %d: genesis header time %d, want MTP %d + 6000", c.name, c.tl, got, d.MedianTime)
		}
		if d.Block.Time() == uint64(d.MedianTime) {
			t.Errorf("%s at T_L %d: genesis header time is the bare median time past", c.name, c.tl)
		}
	}
}

func TestDerivedGenesisEmptyAlloc(t *testing.T) {
	for _, name := range []string{"normal", "reorg"} {
		t.Run(name, func(t *testing.T) {
			_, raw := loadFixture(t, name)
			d, err := deriveOn(normalChain(t), fixtureTL, raw)
			if err != nil {
				t.Fatal(err)
			}
			if d.Genesis.Alloc == nil || len(d.Genesis.Alloc) != 0 {
				t.Fatalf("genesis allocation %v, want an empty one", d.Genesis.Alloc)
			}
			if d.Block.Root() != types.EmptyRootHash {
				t.Fatalf("genesis state root %x, want the empty root", d.Block.Root())
			}
			// The state of the genesis holds no account at all.
			st, err := state.New(d.Block.Root(), state.NewDatabase(rawdb.NewMemoryDatabase()), nil)
			if err != nil {
				t.Fatal(err)
			}
			if accounts := st.RawDump(nil).Accounts; len(accounts) != 0 {
				t.Fatalf("genesis state holds %d accounts", len(accounts))
			}
		})
	}

	// The genesis builder refuses an allocation rather than minting one.
	g, err := genesisOf(fixtureAnchorParent(), fixtureTL)
	if err != nil {
		t.Fatal(err)
	}
	g.Alloc = genesisT.GenesisAlloc{}
	g.Alloc[common.Address{1}] = genesisT.GenesisAccount{Balance: big.NewInt(1)}
	if _, err := genesisBlock(g); err == nil {
		t.Fatal("a genesis with an allocation was built")
	}
}

// TestDeriveGenesisRefusesBadHeaders covers the header-chain checks and the
// refusals of the rule on the normal fixture's headers.
func TestDeriveGenesisRefusesBadHeaders(t *testing.T) {
	main := mainBranch(t, fixtureMainLen)
	raw := rawHeaders(main)
	without := func(i int) []byte {
		out := append([]byte{}, raw[:i*BitcoinHeaderSize]...)
		return append(out, raw[(i+1)*BitcoinHeaderSize:]...)
	}
	// Header 12 with a nonce that misses its target.
	badPoW := append([]byte{}, raw...)
	h12, _ := decodeBitcoinHeader(raw[12*BitcoinHeaderSize : 13*BitcoinHeaderSize])
	for nonce := h12.Nonce + 1; ; nonce++ {
		tampered := encodeBitcoinHeader(h12.Version, h12.PrevBlock, h12.MerkleRoot, h12.Time, h12.Bits, nonce)
		h, _ := decodeBitcoinHeader(tampered[:])
		if _, err := h.checkProofOfWork(fixturePowLimit(t)); err != nil {
			copy(badPoW[12*BitcoinHeaderSize:], tampered[:])
			break
		}
	}
	// Header 12 with bits of a zero target.
	badBits := append([]byte{}, raw...)
	zero := encodeBitcoinHeader(h12.Version, h12.PrevBlock, h12.MerkleRoot, h12.Time, 0, h12.Nonce)
	copy(badBits[12*BitcoinHeaderSize:], zero[:])
	// Header 15 with a timestamp at its parent's median time past.
	early := append([]byte{}, raw[:15*BitcoinHeaderSize]...)
	h15 := mineFixtureHeader(t, main[14].hash, "early 15", mainTime(9))
	early = append(early, h15.raw[:]...)

	// Header 12 with bits other than its parent's, mined to meet them.
	otherBits := append([]byte{}, raw[:12*BitcoinHeaderSize]...)
	h12other := mineHeader(t, main[11].hash, "main 12", h12.Time, 0x201fffff)
	otherBits = append(otherBits, h12other.raw[:]...)

	normal := normalChain(t)
	for _, c := range []struct {
		name    string
		chain   chain
		headers []byte
		want    error
	}{
		{"empty file", normal, nil, ErrHeaderFile},
		{"partial header", normal, raw[:len(raw)-1], ErrHeaderFile},
		{"missing link", normal, without(5), ErrHeaderLink},
		{"duplicate header", normal, append(append([]byte{}, raw...), raw[:BitcoinHeaderSize]...), ErrDuplicateHeader},
		{"proof of work", normal, badPoW, ErrProofOfWork},
		{"zero target", normal, badBits, ErrBits},
		{"bits change within a period", normal, otherBits, ErrDifficulty},
		{"median time past", normal, early, ErrMedianTime},
		{"T_L not reached", normal, raw[:18*BitcoinHeaderSize], ErrNotReached},
		// The headers start at a checkpoint on block 10, too late to know
		// the median time past of block 20's parent.
		{"starts too late", fixtureChain(t, main[10], 10), raw[10*BitcoinHeaderSize:], ErrStartsLate},
		{"not the checkpoint", normal, raw[10*BitcoinHeaderSize:], ErrCheckpoint},
	} {
		if _, err := deriveOn(c.chain, fixtureTL, c.headers); !errors.Is(err, c.want) {
			t.Errorf("%s: error %v, want %v", c.name, err, c.want)
		}
	}
	// The usage is checked before anything is read.
	var stdout, stderr bytes.Buffer
	if err := Run([]string{"derive", "-headers", "unused"}, &stdout, &stderr); !errors.Is(err, errUsage) {
		t.Errorf("no T_L: error %v, want the usage", err)
	}
}

// TestGenesisDataMarkerRoot checks that the golden genesis blocks carry the
// root of the empty data marker set, and that their headers are in the
// Ghost layout the strict decoder takes.
func TestGenesisDataMarkerRoot(t *testing.T) {
	want := common.HexToHash("0ef484d17824d5fefb2533c70af81a3267af1169dd091395ad7607762aeee0a3")
	for _, name := range []string{"normal", "reorg"} {
		golden, err := os.ReadFile(filepath.Join(fixtureDir, name+".genesis.hex"))
		if err != nil {
			t.Fatal(err)
		}
		enc, err := hex.DecodeString(strings.TrimSpace(string(golden)))
		if err != nil {
			t.Fatal(err)
		}
		block := new(types.Block)
		if err := rlp.DecodeBytes(enc, block); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		h := block.Header()
		if h.DataMarkerRoot == nil || *h.DataMarkerRoot != want {
			t.Errorf("%s: data marker root %v, want %x", name, h.DataMarkerRoot, want)
		}
		headerRLP, err := rlp.EncodeToBytes(h)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := types.DecodeGhostHeader(headerRLP); err != nil {
			t.Errorf("%s: header is not in the Ghost layout: %v", name, err)
		}
	}
}

func TestFrozenLaunch(t *testing.T) {
	const cutoff = 1792160678
	read := func(suffix string) string {
		b, err := os.ReadFile(filepath.Join(fixtureDir, "historical."+suffix+".hex"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(string(b)), "")
	}
	headers, err := hex.DecodeString(read("headers"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "headers")
	if err := os.WriteFile(path, headers, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-headers", path}
	var out, reference bytes.Buffer
	if err := runLaunch(args, cutoff, cutoff, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := Run([]string{"derive", "-tl", "1792160678", "-headers", path}, &reference, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), reference.Bytes()) || !strings.HasSuffix(out.String(), "genesis-block "+read("genesis")+"\n") {
		t.Fatal("launch result differs from the public reference")
	}
	for _, tc := range []struct {
		name  string
		at    uint64
		now   int64
		input []string
	}{
		{"unset", 0, cutoff, args},
		{"early", cutoff, cutoff - 1, args},
		{"negative clock", cutoff, -1, args},
		{"missing headers", cutoff, cutoff, nil},
		{"override", cutoff, cutoff, append(args, "-tl", "1")},
		{"extra", cutoff, cutoff, append(args, "extra")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out.Reset()
			if err := runLaunch(tc.input, tc.at, tc.now, &out, io.Discard); err == nil || out.Len() != 0 {
				t.Fatal("expected refusal without an output block")
			}
		})
	}
	out.Reset()
	if err := os.WriteFile(path, headers[:len(headers)-BitcoinHeaderSize], 0600); err != nil {
		t.Fatal(err)
	}
	if err := runLaunch(args, cutoff, cutoff, &out, io.Discard); !errors.Is(err, ErrTooFewConfirmations) || out.Len() != 0 {
		t.Fatalf("expected five-confirmation refusal, got %v", err)
	}
}

func TestLaunchCommandUsesFrozenTime(t *testing.T) {
	var out bytes.Buffer
	err := Run([]string{"launch", "-headers", "unused"}, &out, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "no mainnet launch time is frozen") || out.Len() != 0 {
		t.Fatalf("unscheduled command should refuse before file access, got %v", err)
	}
}

func TestLaunchSnapshotLimits(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadSnapshot(dir); err == nil {
		t.Fatal("accepted a directory")
	}
	path := filepath.Join(dir, "headers")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int64{0, BitcoinHeaderSize - 1, BitcoinHeaderSize * 100001} {
		if err := os.Truncate(path, size); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadSnapshot(path); err == nil {
			t.Fatalf("accepted snapshot length %d", size)
		}
	}
}
