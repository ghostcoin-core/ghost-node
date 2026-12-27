# Ghost node

This is the node for [Ghost](https://github.com/ghostcoin-core/ghost), a
proof-of-work chain using RandomX. The node is based on
[Core-Geth](https://github.com/etclabscore/core-geth) with its full history.
The reasons are in the Ghost repository's
[base client decision](https://github.com/ghostcoin-core/ghost/blob/main/docs/decisions/0001-base-client.md).

**This project is experimental.** Nothing here has been audited by an outside
firm and the Ghost network has not launched. The only shared network is a
public test network whose coins have no value. Do not run this node for
anything of value.

## Status

The fork point is chosen and recorded, the parts of Core-Geth that Ghost does
not use are removed or turned off, and every change is built reproducibly and
tested in CI. The node mines with RandomX on the public test network built
into it, on the internal test network and in developer mode, and refuses to
start on any other chain. The security catch-up on upstream fixes is still to
come.

- Fork point: [docs/decisions/0001-fork-point.md](docs/decisions/0001-fork-point.md)
- What is removed and turned off: [docs/removed-and-turned-off.md](docs/removed-and-turned-off.md)
- The public test network: [docs/public-testnet.md](docs/public-testnet.md)
- The internal test network: [docs/internal-network.md](docs/internal-network.md)
- [Mainnet startup and outstanding launch checks](docs/launch-readiness-evidence.md#3-genesis-derived-independently-by-two-operators). No launch time is set.

## Running a node

**Ghost is distributed as source.** [Verify a specific revision and build
your node](docs/source.md) on Linux or macOS. Keep the version you trust.
The standalone node needs no installer, dashboard, hosting account or
update service. There is no official mainnet installer. Do not run an old
download or pipe a website into a shell.

Until Ghost launches, the network built in is the **public test network**:
`geth` with no flags on an empty data directory writes its genesis, finds its
seed nodes and joins it. It is a test network, not the launch network: its
chain ID and network ID are 6777972, its coins have no value, and it may be
reset. A data directory that already holds a chain keeps it; the built-in
genesis is used only when the data directory holds none. `--bootnodes` or the
config file replace the built-in seed list. See
[docs/public-testnet.md](docs/public-testnet.md).

For development, use developer mode (`geth --dev`), or run the two-node
private internal test network with one command, `scripts/internal-net.sh`
(see [docs/internal-network.md](docs/internal-network.md)).

### Deferred installer instructions

The remaining installer and dashboard notes apply only to existing
installations and future separately approved binary releases. Skip to
[building](#building) for a standalone node.

#### Verify before running

On Linux or macOS (amd64 or arm64), follow the
[first installation and migration instructions](docs/emergency-release.md#first-installation-and-migration)
to authenticate the checker, approval keys, build number and installer
digest. Stop if these are unavailable. Older single-signature releases
do not provide this protection. Keep the verified file as `checked.sh`.

The [installer](install/install.sh) needs
only the tools a stock Mac or Linux computer has (`sh`, `curl`, `tar`,
`sha256sum` or `shasum`); no OpenSSL. It downloads the release for this
computer, its signature, and `ghost-verify`, a small static signature checker
([install/verify](install/verify)) that it runs only when its SHA-256 is the
one pinned in the script. The checker checks the release's signature against
the release key pinned in the script before anything is unpacked or run; on
any doubt about a download, a hash or the signature the script stops with
nothing installed and says why.

It installs the node in `~/.ghost-node`, writes a config with a new mining
address, and starts the node mining as a user service that also starts at boot
(a systemd user unit on Linux, a launchd agent on macOS). The node joins the
public test network and syncs. The config opens the node's HTTP RPC on
`127.0.0.1:8545` only, to the Ghost web apps. When it finishes it prints the
mining address and how to check on the node.

#### A public node for the Ghost Wallet

On Linux with Tailscale already installed, the verified file with `--public` also publishes the node as a public
node for the Ghost Wallet, with an HTTPS address of its own:

```sh
sh ./checked.sh --public
```

After the plain install it keeps the node running at boot and after logout
(`loginctl enable-linger`, with `sudo` if needed), adds the node's Tailscale name to `HTTPVirtualHosts` in
`~/.ghost-node/config.toml`, restarts the node, and publishes only its HTTP RPC
(eth, net, web3, ghost; still on `127.0.0.1`) with Tailscale Funnel at
`/ghost-rpc`. The ghost methods are the read-only coin tree lookups the wallet
needs to Summon; a config from an older install that lists only eth, net and
web3 gets ghost added.
It ends by printing the address, such as
`https://box.tail1234.ts.net/ghost-rpc`.

One step is yours: when the computer is not yet logged in to Tailscale, the
installer runs `sudo tailscale up`, which prints a login link. Open it in a
browser, sign in to your own free Tailscale account, and allow Funnel when it
asks; the installer waits until you have. If a public step fails, the node
stays installed and running, and running the line again is safe. Updates keep
a public node public. `--public` is not available on macOS for now.

#### Choosing when to upgrade

A normal install starts the node at login without scheduling software
updates. Review the release notes and run `~/.ghost-node/update` or choose
**Install latest update** in the dashboard to install the latest signed
release. To select a specific release, verify its installer as described
above. The signature and downgrade checks apply either way. An update
keeps your configuration and mining address.

For optional daily updates, run `GHOST_AUTO_UPDATE=1 sh ./checked.sh` at
installation. This enables a systemd user timer on Linux or a launchd agent
on macOS. Reinstalling without that setting removes the schedule.
`GHOST_NO_UPDATE=1` always takes precedence. A one-time update leaves
your schedule alone. See [migration](docs/emergency-release.md#first-installation-and-migration)
if you used the older installer.

#### Monitoring your node

The node comes with the **Ghost Node Dashboard** (`ghost-dash`, from the
ghost-node-dashboard repository), which shows the node, its mining and its
rewards in the browser and can pause mining. Each release archive carries it
next to `geth`, built from the commit pinned in
[build/dashboard-commit](build/dashboard-commit), so the release signature
covers it. The installer puts it in `~/.ghost-node/bin/ghost-dash` and runs it
as a service of its own (the systemd user unit `ghost-dashboard.service`, or
the launchd agent `com.ghostcoin.dashboard`) on `127.0.0.1:8580` only. Its
link signs the browser in with the key in `~/.ghost-node/dashboard-key`, made
on the first install and kept by re-runs and updates:

```text
http://127.0.0.1:8580/open?key=<the key>
```

The installer's closing lines print the link; on a first install they also
open it in the browser (with `open` on macOS, and on Linux with `xdg-open`
when there is a desktop session). To open it again later, run
`~/.ghost-node/dashboard`. Updates replace `ghost-dash` with the new release's
copy and restart it. While `~/.ghost-node/mining-paused` exists, which the
dashboard's pause control writes, the node's service starts it without
`--mine`, so the pause holds across re-runs, updates and their restarts.

The release key is `install/release-key.pub`, and `install.sh` pins the same
key; a test keeps the two equal. The `ghost-verify` hashes in the
repository's `install.sh` are all-zero placeholders, so that copy accepts no
release. Use the verified copy with the signed hashes filled in.

See [docs/public-testnet.md](docs/public-testnet.md#join-it) for how to check
that your node has synced and is on the same chain.

Windows nodes are not published yet: a Windows build has no reveal proof
verifier, so it would reject every block that holds a reveal and split off the
network. Until it has one, the Windows installers below refuse to install,
with nothing installed, and a node built without the verifier refuses to start
on a public network ([docs/windows-service.md](docs/windows-service.md)).

For reference, the two Windows launchers are
[install/install.ps1](install/install.ps1) and
[install/install.cmd](install/install.cmd), which do the same thing and need no
administrator rights: each downloads `ghost-setup-windows-<arch>.exe` from the
release with `curl.exe`, over https only, and runs it only when its SHA-256
(`Get-FileHash` or `certutil -hashfile`) is the one pinned in the script.
`ghost-setup` ([install/winsetup](install/winsetup)) then does what
`install.sh` does: it checks the release archive's ed25519 signature against
the same pinned release key before anything is unpacked, installs `geth.exe`
in `%USERPROFILE%\.ghost-node`, writes a config with a new mining address
(HTTP RPC on `127.0.0.1:8545`, open to the Ghost web apps), and starts the node
mining as the per-user service of `geth service`
([docs/windows-service.md](docs/windows-service.md)), a value in the current
user's Run key that starts it at every login. It prints the mining address and
how to check on the node. On any doubt about a download, a hash, the signature
or the archive it stops with nothing installed and says why.

The Windows installer remains disabled. Its setup code also defaults to
manual updates. Only an explicit `GHOST_AUTO_UPDATE=1` at installation
schedules a daily check at login. `GHOST_NO_UPDATE=1` overrides it.

A release that ships the node dashboard, `ghost-dash.exe`, gets it installed
beside `geth.exe` from the same signed archive, with a key of its own,
`%USERPROFILE%\.ghost-node\dashboard-key` (32 random bytes in hex, readable
only by you), written on the first install and kept on re-runs and updates.
The dashboard runs as its own scheduled task, `Ghost Dashboard`, which starts
it at every login as you, with no administrator rights, on
`http://127.0.0.1:8580/`. A first install opens that link in your browser;
re-runs and updates only print it. An update replaces `ghost-dash.exe` and
restarts the task.

The `ghost-setup` hashes pinned in the two scripts are all-zero
placeholders until the release publishes the setup executables, so for now
both lines refuse to install.

#### Settings

Each line takes these settings from the environment at install time; a value
the installer cannot use is refused with nothing installed.

- `GHOST_MINE_TO=0x...` mines straight to a wallet address of your own, such
  as the Ghost pop-up wallet's, instead of a newly generated mining key.
- `GHOST_HTTP_PORT=<port>` moves the node's HTTP RPC off `8545`.
- `GHOST_DASH_PORT=<port>` moves the dashboard off `8580` (Linux and macOS).
  A re-run or an update keeps the port the dashboard was installed with
  unless the setting is given again. When another program already holds the
  port, the installer stops with nothing installed and says so.
- `GHOST_NO_DASHBOARD=1` leaves the dashboard out (Linux and macOS): no
  `ghost-dash`, no key, no service and no link. Given on a re-run, it takes
  out a dashboard installed before and keeps its key.
- `GHOST_MINE_THREADS=<number>` sets how many CPU cores the node mines on, a
  whole number from 1 to 9999. By default it mines on half the computer's
  logical cores, rounded down and at least 1, so a laptop stays cool and quiet.
  The installer's closing lines say how many cores it mines on. A re-run or an
  update keeps the number unless the setting is given again, and a node
  installed before the setting existed gets the default on its next update.
  To change it, run the install line again with the setting:

  ```sh
  GHOST_MINE_THREADS=2 sh ./checked.sh
  ```

  ```powershell
  $env:GHOST_MINE_THREADS='2'; ./checked.ps1
  ```

  In CMD, run `set "GHOST_MINE_THREADS=2"` before the line above. On Linux and
  macOS the node runs with `--miner.threads`; on Windows `ghost-setup` keeps
  the number as `GETH_MINER_THREADS` in the user's environment, which geth reads
  as the same setting, so the node started at login uses it too.
- `GHOST_DASH_PORT=<port>` moves the Windows node dashboard off `8580`; a
  re-run or an update keeps the port unless the setting is given again. An
  install refuses a port another program already holds.
- `GHOST_NO_DASHBOARD=1` leaves the Windows node dashboard out, and takes out
  one installed before:

  ```powershell
  $env:GHOST_NO_DASHBOARD='1'; ./checked.ps1
  ```

## Building

For development, use the Go version in `go.mod`, the Rust version in
`rust-toolchain.toml` and a native C and C++ toolchain.

```sh
go run build/ci.go install ./cmd/geth
```

The command writes `build/bin/geth`. The `ghostrelease` build tag excludes
the fake proof-of-work modes used in tests. Different native compilers,
linkers and static C libraries can give different executables even with
the same Go and Rust versions.

### Check a release

Start from a clean, independently authenticated commit. For Linux, use a
native amd64 or arm64 machine with Docker and run the following command.

```sh
bash build/linux-release.sh node
```

This is the Linux release recipe. It builds the committed source in a fresh
checkout using the two image digests in
[`build/linux-release.dockerfile`](build/linux-release.dockerfile).
Review those digests alongside compiler or library updates. Dependency
downloads use the checked-in manifests and locks. Compilation runs
without network access. The script checks the architecture, revision,
UTC commit date and static link before copying the executable to
`build/bin/geth`. The `check` argument also builds the other commands
and runs the real-proof tests.

For macOS use the native release toolchain and run
`bash build/native-release.sh`. The same command builds the unpublished
Windows test executable on Windows. The script uses a fresh module cache.
Go's package-level path rules can leave the directory of a shared assembly
include in a binary. The [build helper](build/asmtrim/main.go) extends the
assembler's existing rules to remove the temporary module cache prefix.
It leaves assembly source and dependency files unchanged. The Windows
ARM64 test build omits Go's path-dependent link action ID and retains
the source commit and date. The release test compares the complete
executables from separate checkouts byte for byte.

Use the exact `toolchain` directive in `go.mod` for every release
program. The `go` directive is only a minimum. Run
`bash build/release-go.sh check` to verify the active Go installation.
The release jobs check both the compiler and the resulting binaries.

With the pinned Go toolchain installed locally, compare two builds of
both programs on the same target. On Linux this uses the Docker recipe
twice. The dashboard builds require clean standalone checkouts of the
revision in `build/dashboard-commit`. The script fetches that revision
and checks the embedded source revision and target in both copies.
It takes the helper and pin from the same node revision, with separate
Go build and module caches for each build. Each Linux and macOS node
build also starts with an empty Cargo home. The dashboard builds offline
from a fresh local checkout with line ending conversion disabled. That
keeps the bundled web files identical across checkout settings.
Set `EXPECTED_TARGET` to the native target (for example `linux-arm64`)
to require an exact match with an expected release label.

```sh
build/check-reproducible.sh geth.sha256 ghost-dash.sha256
```

Compare both digests with a separate operator's rebuild and the actual
candidate. Matching two local builds alone does not authenticate a release.

## Tests

```sh
go test ./...
```

The Ethereum execution test fixtures live in git submodules. Fetch them with
`git submodule update --init --recursive --depth 1` before running
`go test ./tests`.

## Contributing

All changes to `main` go through a pull request, and the CI jobs must pass.
Commit messages must be written as the project's own: no AI tool or vendor
names, no `Co-authored-by:` trailers and no "Generated with" lines.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Licence

The node keeps the licences of the code it comes from:

- the library code (everything outside the `cmd` directory) is under the
  [GNU Lesser General Public License v3.0](COPYING.LESSER);
- the programs (everything inside `cmd`) are under the
  [GNU General Public License v3.0](COPYING).

Ghost's own changes are released under the same terms as the files they
change. Ghost's other tools live in the separate
[ghost](https://github.com/ghostcoin-core/ghost) repository under MIT and
Apache 2.0, and talk to this node only over JSON-RPC and the external mining
interface. See [NOTICE](NOTICE) for where this code comes from.
