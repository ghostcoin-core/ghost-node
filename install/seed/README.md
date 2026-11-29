# Ghost public test network seed updater and freshness check

Operator scripts for a host running Ghost public test network seed nodes
(`ghost-seed@1`, `ghost-seed@2`, `ghost-seed@3`) and an optional miner
(`ghost-miner`).

- `ghost-seed-update.sh`: verifies and installs the latest signed `ghost-node`
  release, performs rolling restarts, and rolls back automatically if a node
  fails health checks.
- `ghost-chain-fresh.sh`: checks that every configured node runs the latest
  installed `geth`, agrees on seed 1's genesis hash, and has a fresh chain head.

Both scripts support `vMAJOR.MINOR.PATCH` release tags (with `v0.0.0` rejected)
and legacy `build-N-sha12` tags, refusing downgrades (`semver -> legacy` or a
lower build number).

## Default layout

- Binary directory: `/opt/ghost-seed/bin` (`geth`, plus `geth.previous` kept
  after every update)
- Release state file: `/opt/ghost-seed/RELEASE`
- Data directories: `/var/lib/ghost-seed/seed1`, `seed2`, `seed3`, `miner`
- Pinned release public key: `/etc/ghost-seed/release-key.pub` (matching
  `install/release-key.pub`)
- Lock file: `/run/ghost-seed-update.lock`

Paths and timeouts can be overridden through `GHOST_SEED_*` environment
variables (`GHOST_SEED_REPO`, `GHOST_SEED_KEY`, `GHOST_SEED_KEY_B64`,
`GHOST_SEED_BIN`, `GHOST_SEED_STATE`, `GHOST_SEED_DATA`, `GHOST_SEED_LOCK`,
`GHOST_SEED_PLATFORM`, `GHOST_SEED_GETH`, `GHOST_CHAIN_MAX_AGE`, and poll timing
overrides).

## Normal updates

Check whether an update is available without changing anything (exits `0` if
current, `3` if an update is due):

```sh
sudo /usr/local/sbin/ghost-seed-update.sh --check
```

Apply a normal rolling update (no genesis change expected):

```sh
sudo /usr/local/sbin/ghost-seed-update.sh
```

Before installing, the updater verifies the ed25519 signature of `install.sh`
against the pinned release key, checks `release_build` and `archive_hashes` for
`v*` releases, verifies `ghost-verify`, checks the archive signature with both
`openssl` and `ghost-verify`, validates `SHA256SUMS` and tar member paths, and
confirms `geth version` reports the tag's commit.

During an unattended run (without `--allow-reset`), if a node starts on a
different genesis hash or moves stale chaindata aside to `chaindata.old-*`, the
updater refuses the reset, rolls back automatically, and logs that
`--allow-reset` is required.

## Intentional testnet genesis reset rollout

When shipping a signed release that intentionally resets the public test network
genesis, run the updater explicitly with `--allow-reset`:

```sh
sudo /usr/local/sbin/ghost-seed-update.sh --allow-reset
```

In reset mode:

1. Seed units (`ghost-seed@*`) are restarted before `ghost-miner`.
2. Every unit is checked for a consistent new genesis hash.
3. Once all units are restarted, the updater waits for every unit to run the
   new binary on the new genesis with at least one peer, and (when
   `ghost-miner` is active) to advance to block `>= 1` with a fresh timestamp
   (`< 300s`).
4. If the cluster does not come up healthy, the updater rolls back all affected
   units automatically.

## Rollback

### Automatic non-destructive rollback

When any restarted unit crashes, fails to open IPC, triggers an unexpected
genesis reset without `--allow-reset`, or fails post-reset verification, the
updater:

1. Stops all affected units.
2. Moves any newly created failed `chaindata` directory aside to
   `chaindata.failed-<UTC-timestamp>` (never deleting it).
3. Restores any `chaindata.old-*` directory moved aside during the run back to
   `chaindata`.
4. Restores `/opt/ghost-seed/bin/geth.previous` to `/opt/ghost-seed/bin/geth`.
5. Starts the affected units again and exits non-zero.

### Manual rollback

`/opt/ghost-seed/bin/geth.previous` is retained after every successful update
(overwritten on the next update). To roll back manually:

```sh
sudo systemctl stop ghost-miner 'ghost-seed@*'
sudo mv -f /opt/ghost-seed/bin/geth.previous /opt/ghost-seed/bin/geth
# If rolling back a genesis reset, also move each node's new chaindata aside
# and move its chaindata.old-* directory back to chaindata before starting.
sudo systemctl start 'ghost-seed@*' ghost-miner
```

## Freshness check

```sh
/usr/local/sbin/ghost-chain-fresh.sh
```

Prints one `ok` or `FAIL` line per check and exits `0` only when all checks
pass. Immediately after a fresh genesis reset, block `0` is tolerated while
`ghost-seed@1`'s process uptime is below `GHOST_CHAIN_MAX_AGE` (default `300s`);
remaining at block `0` past that grace period fails.

## Tests

```sh
go test -v ./install -run TestSeed
```
