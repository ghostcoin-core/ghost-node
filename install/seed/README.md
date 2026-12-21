# Ghost public test network seed updater and freshness check

Operator scripts for a host running Ghost public test network seed nodes
(`ghost-seed@1`, `ghost-seed@2`, `ghost-seed@3`) and an optional miner
(`ghost-miner`).

- `ghost-seed-update.sh`: verifies and installs the latest signed `ghost-node`
  release, performs rolling restarts, and rolls back automatically if a node
  fails health checks.
- `ghost-chain-fresh.sh`: checks that every configured node runs the latest
  installed `geth`, agrees on seed 1's genesis hash, and has a fresh chain head.

The updater recognizes legacy release tags to migrate an existing
installation. A new binary requires a numbered, co-signed release. It
refuses downgrades and rejects version zero. Before the first update, use
the [independent enrollment procedure](../../docs/emergency-release.md).
Install a trusted checker and the offline **public** key separately under
administrator control. Make both files and their parent directory writable
only by the administrator. Keep the approval private key offline.

## Default layout

- Binary directory: `/opt/ghost-seed/bin` (`geth`, plus `geth.previous` kept
  after every update)
- Release state file: `/opt/ghost-seed/RELEASE`
  containing the verified tag and SHA-256 hashes of the approved installer
  and installed executable, separated by spaces.
  A pre-existing tag alone permits migration to a higher numbered build.
  A missing state file requires independent enrollment of the existing release.
  The receipt advances before installing a new executable. A retry after an
  interrupted replacement needs the same approved installer or a newer build.
  On a failed rollout the updater restores the executable before its receipt.
  The updater flushes each filesystem in order with GNU `sync -f`. Recovery
  requires a matching saved binary and receipt. An unknown replacement
  executable cannot serve as the backup for a future restart.
- Data directories: `/var/lib/ghost-seed/seed1`, `seed2`, `seed3`, `miner`
- Independent authority in PEM format at `/etc/ghost-seed/update-root.pub`
- Trusted local checker at `/etc/ghost-seed/ghost-verify` with `--approve` support
- Lock file: `/run/ghost-seed-update.lock`

Paths and timeouts can be overridden through `GHOST_SEED_*` environment
variables (`GHOST_SEED_REPO`, `GHOST_SEED_UPDATE_ROOT`, `GHOST_SEED_AUTHORIZER`,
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

The local checker first verifies the offline approval and the authorized
online signature over the same installer. Approval lasts 30 days from the
signed issue time. The updater checks the build number, archive hash and
checker hash, validates the archive signature with both OpenSSL and the
pinned checker, checks `SHA256SUMS` and tar member paths, and verifies the
commit reported by `geth version`. A successful `--check` only compares the
installed version with the advertised release. It does not authenticate a
new download.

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
