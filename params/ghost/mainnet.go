package ghost

import (
	"slices"

	"github.com/ethereum/go-ethereum/params/types/coregeth"
	"github.com/ethereum/go-ethereum/params/types/ctypes"
	"github.com/ethereum/go-ethereum/params/vars"
)

// MainNetChainID reserves a separate chain and peer network for the launch
// candidate. The draft number is not an announcement or a live network.
const MainNetChainID = TestNetChainID + 1

// MainNetLaunchTime is T_L in section 8 of the consensus specification.
// Zero keeps the network disabled. Only a reviewed source change for an
// announced and frozen launch may set it. There is no runtime override.
const MainNetLaunchTime uint64 = 0

// MainNetConfig returns a fresh copy of the block-zero rules.
func MainNetConfig() *coregeth.CoreGethChainConfig {
	c := profileChainConfig(MainNetChainID)
	// The CLI reads GetSupportedProtocolVersions before opening the chain.
	// Materialize its default now so that read cannot change the profile.
	c.SupportedProtocolVersions = slices.Clone(vars.DefaultProtocolVersions)
	return c
}

// UsesMainNet recognizes either reserved ID even on a mismatched profile.
func UsesMainNet(c ctypes.ChainConfigurator) bool {
	if c == nil {
		return false
	}
	id, network := c.GetChainID(), c.GetNetworkID()
	return (id != nil && id.IsUint64() && id.Uint64() == MainNetChainID) ||
		(network != nil && *network == MainNetChainID)
}
