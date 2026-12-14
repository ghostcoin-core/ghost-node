#!/bin/sh
# The faucet's signer: the Ghost node's own geth, run apart from the node with
# no peers, no HTTP and no chain of its own, answering only on its IPC socket
# (mode 0600 in this user's directory). Set FAUCET_ADDRESS, FAUCET_KEYSTORE and
# FAUCET_PASSWORD to unlock a dedicated low-balance faucet account instead of
# the node's mining Etherbase.
set -eu
node_dir="${GHOST_NODE_DIR:-$HOME/.ghost-node}"
here="$HOME/.ghost-faucet/signer"
umask 077
mkdir -p "$here"
if [ -n "${FAUCET_ADDRESS:-}" ]; then
  case "$FAUCET_ADDRESS" in
    0x[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]) ;;
    *) echo "ghost-faucet-signer: invalid FAUCET_ADDRESS" >&2; exit 1 ;;
  esac
  account="$FAUCET_ADDRESS"
  keystore="${FAUCET_KEYSTORE:-$HOME/.ghost-faucet/keystore}"
  password="${FAUCET_PASSWORD:-$HOME/.ghost-faucet/password}"
else
  account=$(sed -n 's/^Etherbase = "\(0x[0-9a-fA-F]\{40\}\)"$/\1/p' "$node_dir/config.toml")
  [ -n "$account" ] || { echo "ghost-faucet-signer: no FAUCET_ADDRESS set and no Etherbase in $node_dir/config.toml" >&2; exit 1; }
  keystore="$node_dir/data/keystore"
  password="$node_dir/password"
  echo "ghost-faucet-signer: warning: unlocking node Etherbase; set FAUCET_ADDRESS, FAUCET_KEYSTORE and FAUCET_PASSWORD to isolate faucet funds" >&2
fi
exec "$node_dir/bin/geth" \
  --config "$HOME/.ghost-faucet/signer.toml" \
  --datadir "$here/data" \
  --keystore "$keystore" \
  --ipcpath "$here/signer.ipc" \
  --nodiscover --maxpeers 0 --authrpc.port 0 --nat none \
  --verbosity 2 \
  --unlock "$account" --password "$password"
