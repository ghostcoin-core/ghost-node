package ethconfig

import (
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/internal/ghostgenesis"
	"github.com/ethereum/go-ethereum/params/ghost"
	"github.com/ethereum/go-ethereum/params/types/ctypes"
)

var (
	errMainNetUnscheduled = fmt.Errorf("Ghost mainnet (chain ID %d) is disabled in this revision: no launch time is frozen", ghost.MainNetChainID)
	errMainNetBuild       = fmt.Errorf("Ghost mainnet (chain ID %d) requires a release build without checkpoint overrides", ghost.MainNetChainID)
)

// SelectMainNet derives genesis from the operator's local, independently
// validated Bitcoin headers. The time and checkpoint come from this build.
// The historical derivation command's -tl argument is never read here.
func (c *Config) SelectMainNet(path string) error {
	if _, err := consensusParams(ghost.MainNetConfig().GetChainID()); err != nil {
		return err
	}
	return c.selectMainNet(path, ghost.MainNetLaunchTime, time.Now().Unix())
}

func (c *Config) selectMainNet(path string, launch uint64, now int64) error {
	if launch == 0 {
		return errMainNetUnscheduled
	}
	if now < 0 || uint64(now) < launch {
		return errors.New("the announced Ghost launch time has not arrived")
	}
	if c.Genesis != nil || c.NetworkId != 0 && c.NetworkId != ghost.MainNetChainID {
		return errors.New("mainnet cannot be combined with another genesis or network")
	}
	// Opening a pipe can wait for a writer. The input must be a saved file.
	if info, err := os.Stat(path); err != nil {
		return fmt.Errorf("checking local Bitcoin headers: %w", err)
	} else if !info.Mode().IsRegular() {
		return errors.New("expected a regular file of Bitcoin headers")
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("opening local Bitcoin headers: %w", err)
	}
	defer f.Close()
	// Only the checkpoint through confirmation is needed. Bound the file
	// before allocating the parsed tree, including if the file grows.
	const limit = 80 * 100_000
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit || info.Size()%80 != 0 {
		return errors.New("expected a regular file with 1 to 100000 complete Bitcoin headers")
	}
	headers, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
	if err != nil {
		return err
	}
	if int64(len(headers)) != info.Size() {
		return errors.New("Bitcoin header file changed length")
	}
	d, err := ghostgenesis.Derive(launch, headers)
	if err != nil {
		return fmt.Errorf("deriving Ghost mainnet genesis: %w", err)
	}
	if err := ghost.CheckProfile(d.Genesis.Config); err != nil {
		return err
	}
	if core.GenesisToBlock(d.Genesis, nil).Hash() != d.Block.Hash() {
		return errors.New("derived genesis disagrees with node encoding")
	}
	c.Genesis, c.NetworkId, c.mainNetGenesis = d.Genesis, ghost.MainNetChainID, d.Block.Hash()
	return nil
}

// CheckMainNet binds the derived block to the active and stored profiles.
// The genesis hash alone does not commit to a chain ID or fork schedule.
func (c *Config) CheckMainNet(chain ctypes.ChainConfigurator, db ethdb.Reader) error {
	if c.mainNetGenesis == (common.Hash{}) {
		if c.NetworkId == ghost.MainNetChainID || ghost.UsesMainNet(chain) ||
			(c.Genesis != nil && ghost.UsesMainNet(c.Genesis.Config)) {
			return errors.New("Ghost mainnet requires --ghost.mainnet with verified local Bitcoin headers")
		}
		return nil
	}
	if c.NetworkId != ghost.MainNetChainID || c.Genesis == nil ||
		!reflect.DeepEqual(chain, ghost.MainNetConfig()) || !reflect.DeepEqual(c.Genesis.Config, ghost.MainNetConfig()) {
		return errors.New("mainnet requires the exact frozen network and chain configuration")
	}
	if stored := rawdb.ReadCanonicalHash(db, 0); stored != (common.Hash{}) && stored != c.mainNetGenesis {
		return errors.New("stored chain differs from the Bitcoin-derived mainnet genesis")
	}
	if len(c.Genesis.Alloc) != 0 || core.GenesisToBlock(c.Genesis, nil).Hash() != c.mainNetGenesis {
		return errors.New("mainnet genesis changed after derivation")
	}
	return nil
}
