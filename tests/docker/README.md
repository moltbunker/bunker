# Linux installation and four-host lab on Colima

Use a local Colima VM, a cached native Linux image, reviewed binaries and
a tested WASM build. The containers run as UID 1000 with a read-only root
filesystem, temporary storage, no capabilities and no Docker socket.
The lab publishes no ports and mounts no host directories. Each identity
created by the tests is disposable.

| Check | Where it runs | What it checks |
| --- | --- | --- |
| [Offline installation](#test-offline-installation) | One container without network access | Upgrade, rollback, CLI lifecycle, owner recovery and refusal of changed programs |
| [Command tests](#run-both-command-test-suites) | One container without network access | Complete CLI and daemon unit suites, including the six SDK starters and offline approval fixtures |
| [Provider service](#check-the-provider-service) | A transient user service in the VM | Unit verification, Linux isolation, startup and shutdown, or refusal on a restricted path |
| Fleet with `--mode restricted` | Owner and four providers in separate containers | Missing delegation, refusal with three peers, signed release with four, simulated quote, cap, restart, fork and refund |
| Fleet with `--mode delegated` | Owner in Docker and four user services in the VM | Three live workers and a cold spare, failover while the owner is offline, handback and four concurrent agents |
| [Website package](#test-a-website-package) | Docker owner and four providers on the internal bridge | Folder packing, preview, byte verification, signature review, failover, recovery and retirement |

Each fleet gets a fresh internal bridge. Separate profiles and listeners
let the tests force individual outages. All hosts share one physical
machine and kernel.

## Prepare the programs

Run from the repository root with Python 3.11 or later, Go 1.26 and
cached modules. Use two reviewed [Linux builds](../../docs/linux.md#build-offline)
with increasing version numbers. The examples use arm64. On an amd64 VM,
set `arch=amd64` and use matching releases. Set `build` to the directory
containing `agent.wasm` and `receipt.json` from the
[shift-by-three example](../../sdk/c/README.md#let-an-agent-propose-a-new-program).
The [launcher](fleet.py) checks both files against the reviewed digests for
the public test `xyz` → `abc`.

Choose a cached Alpine or Debian image for the VM's native CPU. Set
`BUNKER_LAB_IMAGE` to its local reference to override the example.
The launchers require the full image ID and use `--pull never`.

```sh
arch=arm64
previous=.build/linux-2.0.0-$arch
release=.build/linux-2.0.1-$arch
worker="$release/bin/bunker-worker"
build=.build/mac-wasm/shift
image=$(docker --context colima image inspect "${BUNKER_LAB_IMAGE:-alpine:3.22}" --format '{{.Id}}')
lab=$(mktemp -d "$PWD/.build/docker.XXXXXXXX")
(
  set -e
  test -d "$lab"
  cp "$release/bin/bunker" "$release/bin/bunkerd" "$lab/"
  cd node
  export GOWORK=off GOPROXY=off GOOS=linux GOARCH="$arch" CGO_ENABLED=0
  go test -mod=readonly -buildvcs=false -tags=integration -c -o "$lab/cli.test" ./cmd/bunker
  go test -mod=readonly -buildvcs=false -c -o "$lab/cli-unit.test" ./cmd/bunker
  go test -mod=readonly -buildvcs=false -c -o "$lab/daemon.test" ./cmd/bunkerd
)
```

Keep the test binary outside the four-file release directory. Only the
installation test needs the previous build.

## Test a website package

Use the prepared lab and a matching Linux bundle. The website fixture
generates two pages, style and script assets, and a PNG over 1 MiB inside
the disposable owner container. It accepts no website folder from the
host. The preview and serving commands bind to loopback in that container.

```sh
cp "$release/bin/bunker-authority" "$lab/"
python3 -B tests/docker/fleet.py --website --mode restricted \
  --image "$image" --bin "$lab" --worker "$worker"
```

In restricted mode the owner and four providers run in separate containers.
The CLI must reject a modified image, a deployment with only three providers
and any attempt to serve without activation. The hosts lack the delegation
needed for live workers.

For a live deployment, use the [vacant test path](#use-a-vacant-apparmor-test-path)
with the reviewed daemon digest. Run this separately from other VM checks.

```sh
python3 -B tests/docker/fleet.py --website --mode delegated \
  --image "$image" --bin "$lab" --worker "$worker" \
  --stage-test-host --host-sha256 "$HOST_SHA256"
```

The owner stays in Docker and four isolated provider services run in the VM.
The fixture drives the packaged Linux signer in a pseudo-terminal using a
disposable owner. It checks the signed manifest from three different
providers and compares HTTP responses against the original bytes with the
source and package folders moved out of the way. It repeats these reads
after a cold spare takes over and after primary recovery and owner restart.
The final check retires the deployment and verifies that serving is refused.
Neither mode publishes a port or changes DNS.

## Test offline installation

The [installer lab](linux_install.py) uses the newer installer to check
both local bundles. It exercises a wrong checksum, a repeat install,
downgrade refusal, rollback and restart with the same profile. The native
run also checks terminal approvals, kit recovery, diagnostic export and
refusal to start a modified daemon. Docker denies delegation here, so
the strict hosting probe must fail.

```sh
python3 -B tests/docker/linux_install.py --image "$image" \
  --previous "$previous" --release "$release" --cli-test "$lab/cli.test" --build "$build" \
  --daemon-test "$lab/daemon.test"
```

The optional daemon tests cover placement, clone transfer and recovery,
signed term expiry and paid host cutoffs using disposable fixtures.
An emulator that cannot run the Linux process tests can use
`--package-only` in place of `--daemon-test`, `--cli-test` and `--build`.
This limits the run to installer checks. Run the full command
on the target CPU to verify the daemon and CLI.

## Run both command test suites

Use the two test binaries built without the integration tag. Set
`crate_cache` to the local directory of downloaded Cargo archives.
The [test runner](linux_tests.py) checks the paper fixture lock and each
archive checksum. It streams only the listed files into a temporary home.
Both `/tmp` and the working directory are temporary filesystems.

```sh
python3 -B tests/docker/linux_tests.py --image "$image" --release "$release" \
  --cli-test "$lab/cli-unit.test" --daemon-test "$lab/daemon.test" \
  --build "$build" --crate-cache "$crate_cache"
```

## Encrypted storage

Use the `release`, `image` and `arch` from [preparation](#prepare-the-programs).
The following checks require the local Colima engine, a cached Debian image,
Python 3.12 with `cryptography`, and the four matching packaged Linux binaries.
Use a fresh private build folder. The integration test executable includes
terminal helpers and TLS probes and belongs outside the installed bundle.

```sh
storage_lab=$(mktemp -d "$PWD/.build/storage.XXXXXXXX")
cp -R "$release/bin" "$storage_lab/"
(cd node && GOWORK=off GOPROXY=off GOOS=linux GOARCH="$arch" CGO_ENABLED=0 \
  go test -mod=readonly -tags=integration -c -o "$storage_lab/cli.test" ./cmd/bunker)
(cd node && GOWORK=off GOPROXY=off GOOS=linux GOARCH="$arch" CGO_ENABLED=0 \
  go test -mod=readonly -tags=integration -c -o "$storage_lab/retention.test" ./internal/agentstore)
python3 -B tests/docker/storage_fleet.py --bundle "$storage_lab" --image "$image" --retention
```

The [fleet](storage_fleet.py) runs three voters, an owner, a replacement
device and a test connector in unprivileged containers on an internal bridge.
It drives real CLI prompts, crashes the leader, commits a 100 MiB file with
two voters, replaces an original holder after replication, checks the
contents of all three databases, restarts the group and tests loss of
quorum. It verifies the restored export against the original digests and
checks secret expiry, pinning and revocation. Test state lives on private
tmpfs filesystems. The optional retention test restarts the voters with
test-only storage clocks for day 29 and day 31 after expiry, then starts
the packaged daemons again. System time and TLS clocks stay unchanged.
This exercises process restarts and blank replacements.
It does not simulate physical disk or power failure.

The [private guest test](storage_guest.py) uses the same Docker voters and
connector. The owner runs in a temporary delegated user service inside
Colima. This gives the worker its normal namespaces and cgroups without
privileged containers. Build the local `target/debug/bunker-validator`
first and put `wat2wasm` on PATH. The test converts only the two reviewed
[WAT programs](../fixtures/private/) and checks two saved state transitions
and one authorized tool request.

```sh
python3 -B tests/docker/storage_guest.py --bundle "$storage_lab" --image "$image" \
  --test-host-sha256 "$HOST_SHA256"
```

Use the [vacant test slot](#use-a-vacant-apparmor-test-path) with the verified
daemon digest above. Omit the hash only on a VM that already permits worker
namespaces at a fresh executable path. Both labs remove their own disposable
resources on exit and leave the input bundle alone.

## Check the provider service

Use the [service test](../../docs/linux.md#verify-the-installed-service-locally)
with independent digests for the installer and bundle. It runs directly
in the VM with a disposable home and loopback address. On a restricted VM,
`--expected-restriction` checks the fresh path's refusal. If the VM already
has the [dedicated test path](#use-a-vacant-apparmor-test-path), a separate
run with `--test-host-sha256` checks startup there. Neither mode changes
AppArmor policy.

## Run

```sh
python3 -B tests/docker/fleet.py --mode restricted --image "$image" \
  --bin "$lab" --worker "$worker" --build "$build"
```

The delegated run needs systemd user services, cgroup v2 with
`cpu`, `memory` and `pids` delegation, permitted user namespaces and the
pinned worker. For an existing reviewed installation, set `host_dir`
to the basename of its directory under the VM user's home and
`host_sha256` to the verified digest of that installation's `bunkerd`.
The launcher checks the daemon and compares the adjacent worker with
the local one before starting any services.

```sh
python3 -B tests/docker/fleet.py --mode delegated --image "$image" \
  --bin "$lab" --worker "$worker" --build "$build" \
  --host-dir "$host_dir" --host-sha256 "$host_sha256"
```

### Use a vacant AppArmor test path

For a VM already configured to permit namespaces at
`~/bunker-vm/bunkerd.test`, leave that path vacant. Its directory must
already contain a matching `bunker-worker` owned by the VM user with mode
`0500`. Set `HOST_SHA256` to the trusted digest of the local
`$release/bin/bunkerd`. Run only one test using this path at a time.

```sh
python3 -B tests/docker/fleet.py --mode delegated --image "$image" \
  --bin "$lab" --worker "$worker" --build "$build" \
  --stage-test-host --host-sha256 "$HOST_SHA256"
```

`--stage-test-host` and `--host-dir` are mutually exclusive. The launcher
verifies the supplied daemon before and after transfer, refuses an occupied
path and removes its temporary link after the test. The existing worker,
installed daemon and AppArmor rules stay in place.

### What a successful fleet run means

The [test driver](../../node/cmd/bunker/agents_docker_linux_test.go) uses
the [external approval commands](../../docs/external-agent.md) and a
throwaway signer. Four providers advertise distinct keys. The first
preparation is refused with one host down. The next one must survive a
retry byte for byte. Restricted providers accept enrollment and refuse
to produce a readiness proof or serve an unactivated agent.

The delegated run checks all three proofs before signing activation,
then sends requests through the CLI and an independent reader. The reader
uses the owner's preauthorized reader identity while the owner daemon is
stopped. Allow several minutes for failover and handback. After removal,
all four placement directories must be empty. The launcher stops its own
units and removes the disposable profiles, containers and bridge.
