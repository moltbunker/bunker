# Bunker on Linux

Install the CLI, daemon, worker and owner signer under one unprivileged
account. The offline installer leaves the node profile, wallet and service
configuration alone. Choose the [owner CLI](#run-an-owner-node) for a
personal node or the [provider service](#host-agents-for-an-invited-deployer)
for an invited host. A provider needs no owner vault.

## Install a reviewed bundle

Use the Linux build for the machine's CPU. `uname -m` reports `aarch64` for
`arm64` and `x86_64` for `amd64`. You need `bunker-install`, `bundle.tar`
and independently trusted SHA-256 values for **both** files. You can
[build them from reviewed source](#build-offline) on a separate machine.
The accompanying `checksums.sha256` records what the builder produced.
Authenticate the checksums separately before using a transferred copy.

Run these commands from a private directory on the target, as the user
who will run Bunker. Set `INSTALLER_SHA256` and `BUNDLE_SHA256` to the two
trusted lowercase digests. Check the installer before executing it.

```sh
(
  set -eu
  umask 077
  printf '%s  bunker-install\n' "$INSTALLER_SHA256" | sha256sum -c -
  ./bunker-install install --bundle bundle.tar --sha256 "$BUNDLE_SHA256"
  ./bunker-install status --sha256 "$BUNDLE_SHA256"
)
```

After both checks succeed, add the current directory to this shell's path.

```sh
export PATH="$HOME/.local/bunker/current:$PATH"
bunker --help
bunkerd sandbox
```

The installer stores each release in `~/.local/bunker/releases/<sha256>`
and switches the `current` symlink in one rename. Binaries are regular
files owned by this account with mode `0500`. Keep the installer outside
that tree for subsequent checks and rollback. Use a private, executable
local filesystem with plain directories, no inherited ACLs and no
symlinked parents. To choose another installation root, pass the same
absolute `--root` to each installer command and adjust the path and unit.
The installer never modifies shell startup files or starts services.

## Run an owner node

Use a private foreground terminal. `setup` creates or unlocks the encrypted
owner vault at `~/.bunker-owner/owner.vault` and starts a local daemon.
Create the recovery kit once, keep the words offline and check them at
the terminal. To recover an existing identity on a fresh machine, run
`bunker kit restore` **before** setup.

```sh
bunker setup
bunker kit make
bunker kit check
bunker daemon status
bunker doctor
```

`bunker daemon stop`, `start` and `restart` manage CLI-created nodes.
The default profile is `~/.local/share/bunker/node`. To start another one,
use `bunker --node "$HOME/.bunker-lab" daemon start` with a fresh private
directory. Use that same `--node` on subsequent commands. For a service
managed by systemd, use systemd to start and stop it.

A running daemon can answer control requests even when Linux denies
worker isolation. Local clone execution needs the delegated cgroup and
namespace checks below. In `bunker doctor`, check **Sandbox**, **Worker**
and **Limits** on the daemon that will actually host the clones.
See [agent approvals](external-agent.md) and
[local BUNKER payment tests](wallet.md) for the separate owner decisions.

### Run a finished build locally

For three local clones, use a dedicated foreground daemon under a delegated
service. Run the [sandbox probe](#host-agents-for-an-invited-deployer)
in that same service so it can enable the delegated controllers before
the daemon starts. This example keeps the existing owner profile separate
and opens no network listener.

```sh
systemd-run --user --wait --collect --pipe \
  -p 'Delegate=cpu memory pids' -p DelegateSubgroup=control -p UMask=0077 \
  --working-directory="$HOME/.local/bunker/current" \
  /bin/sh -ec './bunkerd sandbox --require-host && exec ./bunkerd run --profile "$HOME/.bunker-clones" --agents'
```

In another terminal, use a reviewed build directory containing
`agent.wasm` and `receipt.json`. This example uses the
[shift-by-three agent](../sdk/c/README.md#let-an-agent-propose-a-new-program)
with public input `xyz`. Review the preview before signing the release
and activation at the terminal. The expected reply is `abc`.

```sh
profile="$HOME/.bunker-clones"
bunker --node "$profile" doctor
bunker --node "$profile" deploy ./build --input xyz --name shift --tier minimal --plan
bunker --node "$profile" deploy ./build --input xyz --name shift --tier minimal
bunker --node "$profile" ask shift xyz
bunker --node "$profile" monitor shift
bunker --node "$profile" retire shift
```

`monitor` reads the daemon's last clone checks without invoking the
agent. Add `--duration 5m --interval 10s` for repeated samples. Any
unhealthy sample fails the run, including a failure that later recovers.
For a remote deployment, `--nodes` also requires at least four hosts.

### Compare an editable project with a finished build

With the same daemon running, create a starter in a separate directory.
Choose `c`, `rust`, `typescript`, `javascript`, `python` or `go` (TinyGo).

```sh
bunker --node "$profile" new prover --lang c
```

Edit the single source file and its public test in `prover/bunker.json`.
Use an independently trusted [isolated builder](../runtime/builder/README.md)
to produce `agent.wasm` and `receipt.json` in a separate build directory.
Obtain each file's lowercase SHA-256 through your trusted review process.
Linux does not compile or execute the project source. A matching unsigned
receipt alone cannot establish what compiler ran or which source it used.

```sh
bunker --node "$profile" deploy ./prover --build ./build \
  --sha256 "$COMPONENT_SHA256" --receipt-sha256 "$RECEIPT_SHA256" --plan
```

The CLI checks both digests, the source bytes, recipe, route, public input
and expected reply. The project supplies the agent name and test input.
`--name` can override the name. An explicit `--input` must match the
project. Review the preview, then repeat without `--plan` to proceed with
the normal approvals. Add `--nodes` to both commands for remote placement.
The deployment uses the finished component and public test input. The
source stays on the reviewing computer.

## Host agents for an invited deployer

Use a separate provider profile on each host. The example uses
`~/.bunker-provider` and the [systemd user unit](../tools/linux/bunker-host.service).
It requires cgroup v2, a user service manager supporting
`DelegateSubgroup=control`, and permission to create user namespaces.
Check the installed daemon in a disposable delegated service first.

```sh
systemd-run --user --wait --collect --pipe \
  -p 'Delegate=cpu memory pids' -p DelegateSubgroup=control \
  "$HOME/.local/bunker/current/bunkerd" sandbox --require-host
```

The probe prints JSON. `--require-host` exits unsuccessfully if
`namespaces`, `delegated` or `worker` is false.
The interactive `systemd-run --wait` examples require a user session bus.
On a Colima VM with only a private manager socket, use the
[local service test](#verify-the-installed-service-locally) instead.

| Result | What to check |
| --- | --- |
| `namespaces=false` | If `apparmor=true`, run `bunkerd sandbox --profile` as the provider user. Ask the administrator to review the generated rule for this exact path. Keep the system-wide user namespace restriction enabled. |
| `delegated=false` | An ordinary shell usually lacks delegation. Check the user service, its `control` subgroup and the `cpu`, `memory` and `pids` controllers. |
| `worker=false` | Run `./bunker-install status --sha256 "$BUNDLE_SHA256"`. Check that the daemon and the pinned worker come from the same installation. |

For a first deployment, get the deployer's **public transport key** from
the `contact` event of `bunkerd run --profile "$profile" --agents --show-contact`
on the deploying machine. Stop that foreground process cleanly and reuse
the same profile for placement. Keep the deployer's owner signing key and
wallet on its machine.

Set `BUNKER_LISTEN` to one exact private address on this provider, such
as `/ip4/192.168.10.21/tcp/42000`, and `BUNKER_DEPLOYER_KEY` to the
verified 64-character public transport key. Plan private connectivity
for that TCP port and the next 512 TCP ports used by the clones.
From the reviewed source tree, create the user configuration once.
The subshell refuses to overwrite an existing unit or environment file.

```sh
(
  set -euC
  umask 077
  mkdir -p "$HOME/.config/systemd/user"
  printf 'BUNKER_LISTEN=%s\nBUNKER_DEPLOYER_KEY=%s\n' \
    "$BUNKER_LISTEN" "$BUNKER_DEPLOYER_KEY" > "$HOME/.config/bunker-host.env"
  cat tools/linux/bunker-host.service > "$HOME/.config/systemd/user/bunker-host.service"
)
```

After reviewing both files, start the unit and check that it answers.

```sh
systemctl --user daemon-reload
systemctl --user start bunker-host.service
systemctl --user status bunker-host.service
journalctl --user -u bunker-host.service -n 30 --no-pager
bunker --node "$HOME/.bunker-provider" daemon status
bunker --node "$HOME/.bunker-provider" doctor
```

The unit repeats the strict sandbox probe before starting the daemon.
The local journal includes the host's public contact. Keep operational
logs private. To start the unit with the user manager, enable it after
checking the first run. For unattended operation, verify that the user
manager stays available after logout and starts at boot.

Collect the verified contacts into a [signed host list](host-list.md).
Use four distinct providers for [signed placement](../protocol/wasm-replicas.md#clones-on-hosting-nodes).
Three hold active clones and one holds the cold spares. A single Docker
host can exercise the [local fleet tests](../tests/docker/README.md).
Those tests share a kernel and physical machine.

## Upgrade and roll back

Keep the current trusted digest as `PREVIOUS_SHA256`. Check the new
installer and bundle against their independent digests. Confirm that
the previous binary can read any state the new release writes. Protect
the stopped profile with a compatible backup before a migration.

1. Stop the CLI node with `bunker daemon stop` or the provider with
   `systemctl --user stop bunker-host.service`. Check the remaining hosts.
2. Repeat the installation commands with the new digests. The same bytes
   are safe to reinstall. An upgrade requires a higher numeric `X.Y.Z`.
   The installer checks the active release and any reused release before
   switching. A failed verification leaves the active link unchanged.
3. If AppArmor restricts user namespaces, review the profile for the
   **new resolved daemon path**. Repeat the delegated probe. Start the
   node with its original manager, check diagnostics and query an agent
   before updating another host.

To return to an earlier installed release, stop the node and run the
following with the original trusted bundle digest.

```sh
./bunker-install rollback --sha256 "$PREVIOUS_SHA256"
./bunker-install status --sha256 "$PREVIOUS_SHA256"
```

Recheck the path-specific sandbox policy and service before resuming.
Rollback only changes the program selection. It leaves profiles, signing
keys, agent data and payment history untouched. If an installed release
has been modified, preserve the affected tree and verify a clean install
in a fresh private directory before attempting recovery.

## Build offline

Use Go 1.26 with the node module dependencies already cached. Supply the
[static Linux worker](development.md#three-clones-on-linux) and the
[owner authority](../runtime/crypto/authority) for the same architecture.
For example, with the matching musl Rust target, linker and locked crates
already available on the build machine, build the signer and then package
the four programs. Run from the repository root with a fresh output path.

```sh
target=aarch64-unknown-linux-musl
cargo build --locked --offline --release -p bunker-authority --target "$target"
tools/linux/build.sh 2.0.0 arm64 .build/linux/worker/arm64/bunker-worker \
  "target/$target/release/bunker-authority" .build/linux-2.0.0-arm64
```

For amd64, use `x86_64-unknown-linux-musl`, the amd64 worker and
`amd64` in the build command. [build.sh](../tools/linux/build.sh) links
the worker digest into the daemon and the daemon and signer digests into
the CLI. It emits `bunker-install`, `bundle.tar`, `checksums.sha256` and
the four local binaries in `bin/`. Keep the build inputs under review.
Checksums establish byte identity with the approved build.

To package prebuilt binaries, supply a directory containing exactly
`bunker`, `bunkerd`, `bunker-authority` and `bunker-worker`. The packer
checks the CPU and static ELF format, then reads the three Go linker
pins from the unstripped CLI and daemon. It prints the tar's SHA-256.

```sh
(
  cd node
  GOWORK=off GOPROXY=off go run -mod=readonly ../tools/linux/main.go pack \
    --bin "$BIN_DIR" --out "$BUNDLE_PATH" --version 2.0.0 --arch arm64
)
```

Use absolute paths for `BIN_DIR` and the new `BUNDLE_PATH`. Run the
installer tests with disposable Linux binaries from the repository root.

```sh
(cd node && GOWORK=off GOPROXY=off go test -mod=readonly ../tools/linux/main.go ../tools/linux/main_test.go)
```

### Test upgrades in Docker

For an [offline installation test](../tests/docker/README.md#test-offline-installation),
prepare two reviewed builds with increasing version numbers and separate
output directories. For example, repeat the build above with `2.0.1` and
`.build/linux-2.0.1-arm64`. The lab uses a cached native Alpine or Debian
image without network access. It checks upgrades and rollback against the
same profile, exercises owner setup and rejects changed binaries. The
container deliberately lacks the delegation needed to run clones.

### Verify the installed service locally

The [service test](../tests/docker/linux_service.py) uses a running local
Colima VM with systemd user services, OpenSSL and the Linux isolation
requirements above. It sends named files over standard input, checks
the installer and tar against supplied digests, verifies the unit with
`systemd-analyze`, then starts its command with a disposable home and
loopback listener under a transient user unit. It checks daemon readiness,
diagnostics and shutdown before deleting its test directory. It leaves
service registration and AppArmor policy alone.

Set `release` to the reviewed build directory and use independent digests
for that build's installer and bundle. Define the following shell function
from the repository root.

```sh
release=.build/linux-2.0.1-arm64
check_bunker_service() {
  python3 -B tests/docker/linux_service.py --release "$release" \
    --installer-sha256 "$INSTALLER_SHA256" --sha256 "$BUNDLE_SHA256" "$@"
}
```

Choose one command per run according to the VM's existing policy.

| Command | Expected result |
| --- | --- |
| `check_bunker_service` | The fresh installation can create namespaces, run the provider and stop cleanly. |
| `check_bunker_service --expected-restriction` | AppArmor denies the fresh path. Worker and delegation checks pass, the strict probe fails, and the provider creates no profile or readiness event. |
| `check_bunker_service --test-host-sha256 "$HOST_SHA256"` | A matching daemon starts in the VM's vacant, already permitted test path. The launcher compares its bytes and the adjacent worker with the fresh installation. |

`HOST_SHA256` is the trusted digest of `$release/bin/bunkerd`. The
[test path](../tests/docker/README.md#use-a-vacant-apparmor-test-path)
is `~/bunker-vm/bunkerd.test` inside the VM. Its matching worker must
already be installed. The same path supports the four-provider fleet
with `--stage-test-host`. Run these tests sequentially.

Add owner recovery and a signed three-clone deployment in another transient service. Use
`lab` and `build` from the [Docker lab](../tests/docker/README.md#prepare-the-programs)
and verify the integration test digest separately. This requires a working
namespace policy. On a VM with the dedicated test path, also pass
`--test-host-sha256 "$HOST_SHA256"`. In that mode the installed CLI prepares
the draft, restarts its daemon and stops it. The matching foreground
service reopens the profile for signing, execution and retirement.

```sh
check_bunker_service --owner-test "$lab/cli.test" \
  --owner-test-sha256 "$CLI_TEST_SHA256" --build "$build"
```
