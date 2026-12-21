package ghostpir

import (
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/ghosttree"
)

var (
	ErrRestoreBusy     = errors.New("ghostpir: a restore query or rebuild is running")
	ErrRestoreCapacity = errors.New("ghostpir: restore snapshot exceeds memory budget")
)

// Budget the old and replacement snapshots together. The reservation includes
// the history records, witnesses, sorted indexes, hints, expanded cells, grid
// padding and build scratch. The fixed allowance covers the small tables,
// sentinels and worker scratch even at an empty anchor. This limits admitted
// work, not the RSS of the Go process or the node's other caches.
const (
	fixedMiB  = 64
	maxMiB    = 1 << 20
	recordKiB = 96
)

func recordBudget(memoryMiB uint64) (uint64, error) {
	if memoryMiB <= fixedMiB || memoryMiB > maxMiB {
		return 0, fmt.Errorf("ghostpir: restore budget must be %d to %d MiB", fixedMiB+1, maxMiB)
	}
	return (memoryMiB - fixedMiB) * 1024 / recordKiB, nil
}

type restoreHistory interface {
	RestoreCount(ghosttree.Kind, common.Hash) (uint64, error)
}

// admitSnapshot reads four bounded counts before reading any page or opening
// state. A single full tree already exceeds the largest supported budget, so
// the first tree or list for each kind suffices even after rollover.
func admitSnapshot(h restoreHistory, anchor common.Hash, memoryMiB uint64) (map[ghosttree.Kind]uint64, error) {
	left, err := recordBudget(memoryMiB)
	if err != nil {
		return nil, err
	}
	counts := make(map[ghosttree.Kind]uint64, 4)
	for _, kind := range []ghosttree.Kind{ghosttree.Coin, ghosttree.Data, ghosttree.CoinMarkers, ghosttree.DataMarkers} {
		n, err := h.RestoreCount(kind, anchor)
		if err != nil {
			return nil, err
		}
		if n > left || n >= uint64(1)<<ghosttree.Release.Depth {
			return nil, fmt.Errorf("%w: %d MiB, %d %v records with room for %d", ErrRestoreCapacity, memoryMiB, n, kind, left)
		}
		counts[kind] = n
		left -= n
	}
	return counts, nil
}
