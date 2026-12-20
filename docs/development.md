# Local development

[Architecture](architecture.md) · [Interface contracts](interfaces.md) · [Linux installation and upgrades](linux.md) · [Local Linux tests](../tests/docker/README.md)

Run commands from the project root. Use an unprivileged user with a writable build cache. Use disposable profiles and public test data for the local examples.

## Local agent compilation

See the [C SDK and Mac CLI](../sdk/c/README.md) for running a general stateless component, creating source proposals and compiling an approved file offline. The optional `make mac-wasm` target creates `.build/mac-wasm/bunker`. The kit also builds `.build/mac-wasm/bunkerd` for [signed local deployment](../protocol/wasm-replicas.md). Use a separate test profile for [paper-index build qualification](#qualify-an-offline-builder).

## Native builds

Go 1.26.0 or later with the 1.26 toolchain, Rust 1.93.0, Cargo, Make and a native linker are needed. The Rust worker schema uses protoc during its build. The local baseline used Go 1.26.3, Rust 1.93.0 and protoc 35.1. Use the checked-in Go sums and Cargo lockfile. On Apple silicon, keep the `builder_vm` build tag enabled for the CLI and daemon in this shell. Building the binaries does not install the compiler kit.

```sh
if [ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ]; then
  export GOFLAGS="-tags=builder_vm"
fi
make native
.build/bin/bunker version
.build/bin/bunkerd --version
target/debug/bunker-worker --version
make go-check rust-check
```

With a populated local dependency cache, set `GOPROXY=off`, `GOTOOLCHAIN=local` and `CARGO_NET_OFFLINE=true` to verify offline builds. A version check proves the executable starts.

### Local author and isolated validation checks

`make build-admission-check` runs the signed proposal, local attempt ledger, checkpoint, dependency and archive tests. Set `BUNKER_TEST_CRATE_CACHE` to the exact Cargo registry cache directory if the default differs. These checks require the 34 locked archives. There is no network fallback.

On Apple silicon, `make native reference isolation-probe` builds trusted fixtures, the validator and the worker. From `node/` run `GOWORK=off GOPROXY=off go test -mod=readonly -tags=integration -race -count=1 -run '^(TestSandboxedPaperValidator|TestValidationWire|TestSandboxedWorker)$' ./internal/runtime`. The test signs temporary copies ad hoc and starts the actual restricted processes. The fixture build target is only for reviewed local code.

Run on AC power with at least 2 GiB of available builder memory and 256 MiB of staging storage in addition to the scheduler's control reserve. The [builder reservation](../runtime/builder/README.md#capacity-before-measurement) also checks the actual volume and current pressure. A capacity refusal leaves a spent attempt.

The optional `make mac-builder-refusal` uses QEMU with HVF and an already cached, pinned ARM64 test kernel. It boots only the guest helper and the public fixture payload, with no compiler or network. A passing run demonstrates rejection of changes to either editable Rust source, damaged dependencies and missing tools. Successful agent builds require a separately trusted VM toolchain. The ordinary Mac runtime has no QEMU or guest OS dependency.

`make mac-builder-rust TOOLS=DIR` runs the real build: Rust 1.93.0 and the GNU linker inside the same VM, twice, through `qualify-build`. Prepare `DIR` once. `python3 -B runtime/builder/recipes/native.py --fetch` downloads four Rust archives and twelve Debian Trixie packages into `.build/mac-wasm`, about 150 MB. Each Rust archive must match its pinned hash, and each package must match both its pin and Debian's signed index. `python3 -B runtime/builder/recipes/native.py --media DIR` then lays out 103 plain files, 584 MB, with their `tools.list`. The check also needs `target/debug/bunker-validator`, the cached kernel and the local crate archives. A pass means both boots ran the SDK tests, the author's tests and the Wasm build, gave the same core, and the isolated validator packed and tested it. A second call must be refused as already spent. Both boots share one Mac and the same compiler bytes, so this is not an independent rebuild.

Use `make mac-builder-guard` with the same cached kernel and QEMU to check [controller loss](../runtime/builder/README.md#controller-failure-on-macos). A separate guest probe reports that it booted. The test kills the disposable controller and observes VM exit and cleanup. The reverse test kills a disposable guardian and requires the controller to stop a live VM in its private session. A separate [silent child check](../runtime/builder/README.md#guardian-loss) verifies cleanup despite a closed console. The suite also covers malformed handoffs, descriptor inheritance and cancellation.

### Measure local Mac builder media

The Mac CLI asks a [running local daemon](#foreground-node) to measure an operator-prepared public cache. Set `profile_dir` to that daemon’s profile directory. It never starts QEMU, sends credentials or consumes an attempt. Supply a canonical absolute directory with regular, single-link, non-executable files named `kernel`, `base.cpio`, `qemu-system-aarch64` and `tools.list`. The uncompressed base must be the [minimal init archive](../runtime/builder/README.md) with no Cargo probe. Place tools below the cache using the exact guest-relative paths.

Each inventory line contains the lowercase SHA-256, canonical decimal byte count, guest mode (`x` for executable or `r` for read-only) and guest-relative path. Separate fields with a single ASCII space and terminate each line with LF. Sort by path in ascending byte order. No comments, blank lines, source files, device entries or directory declarations. The operator must independently verify package provenance and approve the inventory hash.

```sh
bunker --node "$profile_dir" measure-builder "$CACHE" --kernel "$KERNEL_SHA256" --base "$BASE_SHA256" \
  --host "$QEMU_SHA256" --inventory "$INVENTORY_SHA256"
```

Compare the reported `image_sha256` and `toolchain_sha256` against the independent build review before using the corresponding author flags. A successful measurement establishes the byte identity of staged media only. Guest boot, real compilation, isolated rebuild and production admission remain separate requirements.

### Review a public build

On Apple silicon run `make mac-author-check` with the same local crate cache as [build admission](#local-author-and-isolated-validation-checks). This offline exercise uses a disposable encrypted owner vault, a temporary public source edit, explicit synthetic environment digests and a temporary SQLite controller. It does not need a guest OS or a compiler VM. The [subprocess test](../node/internal/build/author_cli_darwin_test.go) demonstrates the full pipe exchange, including the separate operator review, replay checks and restart.

For manual integration, run `.build/bin/bunker author-build --help` and check the [authorization profile](../protocol/build-approval.md) first. Select a [running local daemon](#foreground-node) with `--node "$profile_dir"` for `author-build`, `review-build` and `verify-build`. Use a trusted controller that owns the input pipe, bounds the output and authenticates the local author session. Use public files you have reviewed and local paths selected by the operator. Every command uses the following arguments in addition to its positional files.

```text
--public-source --index INDEX_FILE --lib LIB_FILE
--template-root ABSOLUTE_PROJECT_ROOT --cache ABSOLUTE_CRATE_CACHE
--owner OWNER --audience CONTROLLER --builder BUILDER
--image IMAGE --toolchain TOOLCHAIN --packer PACKER --harness HARNESS
```

All keys, IDs and SHA-256 digests are 64 lowercase hexadecimal characters. For a successor supply `--generation N --previous PREVIOUS_HEAD` on every command for that request. The first generation defaults to 1 with no predecessor. The operator must authenticate its own pins, including the previous checkpoint and tool measurements.

1. Start `bunker author-build MANIFEST` with the common arguments. Leave standard input connected to a dedicated anonymous pipe with only one reader. The first JSON line includes the agent ID, public author key, request hex, validity window, proposed head and the two operations. The default lifetime is 600 seconds. Use `--lifetime SECONDS` from 1 through 3600. The daemon keeps the temporary author key.
2. Store only the request hex in a regular file. Run `bunker review-build MANIFEST REQUEST --agent ID --author PUBLIC_KEY` with an independently reviewed copy of the inputs and the same trusted pins. Check both operation IDs, source, resource, timing, budget and role keys before approving. Retain the reviewed request digest and checkpoint separately from the received proposal.
3. On the trusted owner side run `bunker-authority approve-build VAULT OWNER research REVIEW_SHA256 REQUEST_HEX` with the digest from the independent review. Use the private owner passphrase pipe described under [independent plan approval](#independent-plan-approval). Never send the passphrase to the author.
4. Send only the successful lowercase approval hex plus LF into the original author's input pipe, then close it. The second JSON line contains `proposal_hex` and `proposal_sha256`. Keep the exact packet for retries. Restarting the daemon ends the session. A new review uses a new author key and requires new approval.
5. Put only the proposal hex in a regular file. Run `bunker verify-build MANIFEST PROPOSAL --agent ID --author PUBLIC_KEY --review REVIEW_SHA256 --head HEAD_SHA256` with the trusted inputs. A successful result verifies the paired proposal offline. It cannot change an enrolled controller's authority or consume a build attempt.

6. To change the stopped controller's build policy explicitly, run `make mac-builder-cli` on Apple silicon. Use `.build/bin/bunker-builder accept-build-head` with the proposal and pins from step 5. Select the stopped profile with `--profile ABSOLUTE_CONTROLLER_PROFILE` and omit `--node`. Supply the independently accepted owner, audience and head, even on a retry. The command accepts only an enrolled controller. It can install genesis or advance one generation, including after expiry. Opening the existing database begins a local boot generation. Retain the confirmed checkpoint outside the profile.

### Qualify an offline builder

The paper-index qualification command uses a separate build controller from the [single-file Mac workflow](architecture.md#agents-on-a-mac). For local testing, `make mac-builder-cli` builds `.build/bin/bunker-builder` and its pinned daemon `.build/bin/bunkerd-builder` on Apple silicon with cgo. Keep both programs together. This does not fetch or install any compiler. Use only independently approved local media, native executable pins and a dedicated, enrolled, stopped controller. Do not select the live desktop profile.

Run on AC power. The custom `node.toml` must allow at least one job, 4294967296 memory bytes and 536870912 storage bytes under `[limits]`. All desktop presets are smaller. Provision the private, hardened `paper/bunker-validator` with mode 0500 in that profile. Its SHA-256 must match both packer and harness. Use four disjoint, canonical local directories for the profile, [media](#measure-local-mac-builder-media), workspace and output. Workspace and output require mode 0700, no symlinks and empty ACLs throughout. The staging parent must be named `bunker-builder`.

Use `.build/bin/bunker-builder qualify-build MANIFEST PROPOSAL` with every verification flag from step 5, plus the following local settings.

```text
--profile PROFILE --media CACHE --workspace PATH_TO_BUNKER_BUILDER --output OUTPUT
--kernel KERNEL_SHA256 --base BASE_SHA256 --host QEMU_SHA256 --inventory INVENTORY_SHA256
```

The controller checks the policy, capacity, media and validator before charging a candidate. Each admitted attempt is spent even if the VM fails. A failed candidate stops the pair. A replay cannot launch another VM. A successful pair would publish only `component.wasm` and `validation.cbor` inside a new digest-named directory. These unsigned files authorize no deployment. `make mac-builder-rust` runs this command with a real compiler image. Independently trusted reproduction on a second machine still requires qualification.

### Two computers behind home routers

`python3 -B tests/nat/run.py` calls between two sites behind stand-in home routers and reports whether each call went direct or through a relay. It uses the stock go-libp2p host, not the node's transport, and runs every call in a throwaway container without a network. The [guide](../tests/nat/README.md) lists the site kinds, the results and what a lab can't show. The program has its own Go module, so the node's dependencies stay as they are. With `--node` the same sites run the real daemon: three daemons as meeting points, a test list that names them, and a call from the node at one site to the node at the other.

### Signed retention on Apple silicon

If this checkout has a verified private Go module cache in `.build/gomod`, select it from the workspace root before running the native checks. The following commands do not fetch dependencies.

```sh
export GOMODCACHE="$PWD/.build/gomod" GOTOOLCHAIN=local GOPROXY=off CARGO_NET_OFFLINE=true
(cd node && GOWORK=off go mod verify)
```

Run `make mac-retention-check` from this directory after populating the native dependency caches. Use `GOPROXY=off GOTOOLCHAIN=local CARGO_NET_OFFLINE=true` to enforce offline resolution. This target builds only reviewed repository fixtures. Never point it at submitted source. It needs loopback TCP and UDP sockets, CGO, local ad hoc signing and the macOS worker sandbox. No compiler VM is needed for this check.

The [test](../node/internal/provider/leases/transfer_darwin_test.go) uses a disposable owner vault, the actual CLI, three profiles, separate SQLite files and independent component stores. B loses its second chunk. C receives a corrupted first chunk. Only validated components become readable. The three supervised readiness probes must return p002 and p003. After the sender closes, both caches are reopened and checked again. A corrupt local worker pin must release the affected hold.

The following checks work without internet access. Start a [local daemon](#foreground-node) and set `profile_dir` in a second terminal to its printed profile path. Read the five release pins from independently trusted records and supply the lowercase hexadecimal COSE envelope as `approval.hex`.

```sh
.build/bin/bunker --node "$profile_dir" verify-release paper-index.yaml approval.hex component.wasm \
  --network research --owner "$owner_public" --agent "$agent_id" \
  --generation "$generation" --release "$release_sha256"
```

Success authenticates the signed profile and local file. It says nothing about the evidence behind the build digest, current provider authorization, readiness or activation. See the [wire contract](../protocol/public-release.md) for the exact hashes.

To check a signed launch offline, supply the independently reviewed schedule digest and the two public approvals. At most one input may use standard input.

```sh
.build/bin/bunker --node "$profile_dir" verify-activation paper-index.yaml approval.hex activation.hex \
  --network research --owner "$owner_public" --agent "$agent_id" \
  --generation "$generation" --release "$release_sha256" --activation "$schedule_sha256"
```

The JSON response reports the member count in the approved schedule and its exclusive expiry in Unix milliseconds. The member count cannot tell you how many workers are currently reachable.

## Frontend builds

Use Node.js 22.13 or a compatible later runtime and the pnpm version pinned in the root package manifest. Install locally from the lockfile with install scripts disabled. Inspect any required native binary setup independently before enabling it.

```sh
pnpm install --frozen-lockfile --ignore-scripts
make ui
make ui-check
```

The desktop build and a successful launch with a packaged Electron runtime are distinct checks. Feature work must keep the native paths independent of these commands.

## Preview a public plan

Start a [foreground node](#foreground-node) and wait for `ready`. In a second terminal at the project root, replace the example path with the profile directory printed in the first terminal.

```sh
profile_dir="/absolute/path/from/first/terminal"
.build/bin/bunker --node "$profile_dir" validate paper-index.yaml
.build/bin/bunker --node "$profile_dir" validate --form tests/fixtures/plan.json
```

Both commands should print identical JSON. A dash in the file position reads standard input. The CLI passes the manifest to the authenticated local daemon. The daemon normalizes the plan without fetching the source, starting workers or granting authority. You can stop the daemon after both checks.

## Public guest fixture

Use the `wasm32-unknown-unknown` target with the pinned Rust toolchain and run `make reference`. It builds the example, validates the component interface and runs the fixture tests under Wasmtime. The output path is `target/paper-index.component.wasm`. The packager will not overwrite a different component. Keep different revisions in separate output paths. This target runs trusted fixture code and does not qualify an OS sandbox.

## Foreground node

From the project root, build the CLI and daemon. On Apple silicon, use `GOFLAGS=-tags=builder_vm make go-build` for the first command if you skipped the [native build setup](#native-builds).

```sh
make go-build
profile_dir="$(mktemp -d)"
printf '%s\n' "$profile_dir"
.build/bin/bunkerd run --profile "$profile_dir"
```

Use a dedicated absolute path on a local disk. Stop with Ctrl-C. Reuse that directory to test a clean restart. A second writer fails immediately. The ready event reports the decimal generation and whether the prior process missed its clean exit marker. Ready currently describes the local lifecycle only.

An optional [node.toml](../tests/fixtures/node.toml) belongs directly inside the 0700 profile. Use 0600 or 0400 and a single file link. Without this file the daemon assigns zero provider capacity and a 5000 ms shutdown deadline. Invalid TOML, unknown keys, unsafe paths and unsupported versions stop startup. The profile lock is advisory. Filesystem modes and local trust in the operator do not defend against an administrator or hostile same-user process.

The SQLite control database uses one connection, WAL and full synchronization. Its main file is capped at 256 MiB separately from provider storage. Upgrades checkpoint the original database and migrate a verified private copy with Goose before atomic replacement. Failure leaves the previous checkpoint active. Interrupted staging copies are never picked as recovery state. Allow room for the original, copy and journals. After changing SQL, use sqlc 1.29.0 and `make sql-gen`. The generator is unnecessary for normal builds.

The daemon reserves `node.sqlite.bunker-stage` and its SQLite sidecars inside the dedicated profile. On restart it discards incomplete private staging files after checking modes, ownership and link count. Do not store user data at these names. An upgrade must complete a trial boot and shutdown transaction on the copy, roll that transaction back, checkpoint and pass the integrity check before replacement.

## Let a Linux node isolate agents

Every agent's worker on Linux starts in its own user, process, mount and network namespaces, inside a control group with hard limits. Two things have to be true on the computer first. Neither needs the node to run as an administrator. A node that hosts clones checks both before it stages a program, and when either is missing it stops with the reason `sandbox_unavailable` and hosts nothing. In agent mode the node's log gives that reason for each clone.

**User namespaces for the node program.** Ubuntu 24.04 and later allow them only to programs that an AppArmor profile names. Check from the program itself, because the answer depends on which program asks:

```sh
bunkerd sandbox
```

It tries the namespace without a worker and prints, for example, `{"namespaces":false,"apparmor":true,"delegated":false,"worker":true}`. When the daemon is running, `bunker doctor` asks it for diagnostics and suggests how to fix a failed check. The fix is one profile that names the installed program and allows it user namespaces and nothing else, loaded once by an administrator:

```sh
sudo sh -c '/opt/bunker/bunkerd sandbox --profile > /etc/apparmor.d/bunkerd && apparmor_parser -r /etc/apparmor.d/bunkerd'
```

The profile names one exact path. A copy of the program anywhere else is still refused, so install the node where it will stay. Do not switch `kernel.apparmor_restrict_unprivileged_userns` off for the whole computer. A worker still drops every capability, enters an empty root and runs under the syscall filter.

**A control group the node may divide.** Start the node from a service with delegated `cpu`, `memory` and `pids` controllers and a `control` subgroup for the node itself, for example a systemd user service with `Delegate=cpu memory pids` and `DelegateSubgroup=control`. `delegated` in the report is true only when the command runs inside such a service. The node switches the three controllers on for its own child groups, so the service needs no extra step.

**The worker it was built for.** `worker` in the report is true when `bunker-worker` beside the program is the one whose hash was linked into it, as a single file with mode 0500 that belongs to the account asking. A node without it starts, answers and hosts nothing, so `bunker doctor` shows it as its own line.

### Three clones on Linux

A Linux daemon hosts clones only when it is linked for one worker. Build the static worker, then link its SHA-256 into the daemon and install the worker beside it as `bunker-worker`, mode 0500, owned by the account that runs the node:

```sh
python3 -B tests/linux/worker/fetch.py
python3 -B tests/linux/worker/build.py arm64
pin=$(shasum -a 256 .build/linux/worker/arm64/bunker-worker | cut -d' ' -f1)
(cd node && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath \
  -ldflags="-X main.linuxWasmWorker=$pin" -o ../.build/linux/bin/arm64/bunkerd ./cmd/bunkerd)
```

Every launch copies the worker into the profile and checks the copy against that pin. A program is compiled once into the profile's `compiled` folder, as on a Mac, so a Linux provider takes programs of the same size.

`tests/builder/linux_replicas.py` runs the [three-clone example](../protocol/wasm-replicas.md#run-the-local-example) with the owner, the CLI and the reader on the Mac and providers on a Linux computer, each in its own delegated user service. `BUNKER_LINUX_VM` is the command that reaches that computer (default `colima ssh --`) and `BUNKER_LINUX_ARCH` its processor (default `arm64`). It needs the reviewed build folder from the Mac example and the AppArmor profile above for `~/bunker-vm/bunkerd` on the Linux computer. With one argument all three providers run on Linux, which must forward its loopback TCP ports to the Mac, as a Colima machine does:

```sh
(cd tests/builder && python3 -B linux_replicas.py ../../.build/mac-wasm/author-XXXX/child)
```

`TestNativeLinuxAgents` in `node/cmd/bunker` checks the daemon's agent mode on Linux through the control socket: it starts that daemon with `--agents`, deploys one tested build as three clones, asks it, restarts the daemon and asks again. It makes the owner's two signatures with a throwaway key. Run it inside a user service with `Delegate=cpu memory pids` and `DelegateSubgroup=control`, with `BUNKER_NATIVE_LINUX=1`, `BUNKER_TEST_DAEMON` naming the linked daemon and `BUNKER_TEST_BUILD` a private copy of a tested build folder.

`TestAgentOnFourNodes` in the same package checks [clones on hosting nodes](../protocol/wasm-replicas.md#clones-on-hosting-nodes) with real node programs: four nodes started with `--host-agents` and a daemon that deploys to them from a list signed with a throwaway key. It shows the refusal with three nodes, one clone per node and the spares on the fourth, answers to a second computer of the owner while the deploying daemon is off, a spare that starts by itself when a node goes off and steps back when it returns, a second node going off without a second clone on one machine, and stop and remove. It runs on a Mac or on Linux with `BUNKER_TEST_NODES=1`, `BUNKER_TEST_DAEMON` and `BUNKER_TEST_BUILD` as above. All four nodes share `127.0.0.1` unless `BUNKER_TEST_NODE_IPS` names four addresses of this computer. `BUNKER_TEST_NODE_DOWN` and `BUNKER_TEST_NODE_UP` are then commands that take one address away and bring it back, so that a node that is off stops answering instead of refusing. It is one computer either way: separate machines at separate hosting companies are not covered.

`TestRecordsFollowARequest` and `TestRecordsNeverHoldUpANode` in the same package check [a node's records](records.md) on a Mac with one real node and its three clones. The first stops the workers while a request is on its way, so that it runs out of time, and then follows it by its IDs from the command line's request ID through the node's record and the links into each clone's record down to the worker run. It also checks that a request that works leaves no record without `--trace` and the whole chain with it, reads the counts, writes a report, and searches every record, count, report and message for the keys, signatures, input, reply and folder names of the run. The second starts nodes whose records cannot be written and one whose counts port is taken, and shows that they deploy and answer as fast as a healthy one. Both need `BUNKER_TEST_RECORDS=1`, `BUNKER_TEST_DAEMON`, `BUNKER_TEST_BUILD` and `BUNKER_TEST_CLI`, the built `bunker` program. `BUNKER_TEST_KEEP` names a folder that gets the counts and the record files, to give to other tools. Linux runs the recorder's own tests in `node/internal/observe` and the agent test above, not these two.

With the two computers' IPv4 addresses, provider 1 runs on the Mac and providers 2 and 3 on the Linux computer, with three test meeting points beside them and `--reach network` everywhere. The Mac must be able to open connections to the Linux computer:

```sh
(cd tests/builder && BUNKER_LINUX_VM="ssh USER@LINUX_ADDRESS" BUNKER_LINUX_ARCH=amd64 \
  python3 -B linux_replicas.py ../../.build/mac-wasm/author-XXXX/child MAC_ADDRESS LINUX_ADDRESS)
```

## Independent plan approval

Run `make authority-check` for the complete disposable test. It builds the Rust signer and Go CLI, creates a fresh encrypted owner vault, signs an exact public proposal and verifies the returned COSE bytes with the CLI. Missing and incorrect passphrases, changed plans, wrong networks, modified signatures and expired approvals are denied. All credentials in this test are ephemeral and synthetic.

The operator controls `bunker-authority` independently. Only its public key and signed output are suitable for transfer. The binary accepts `init VAULT` or `approve-plan VAULT PIN NETWORK PLAN_SHA256 EXPIRES_UNIX`. `kit-make VAULT`, `kit-check VAULT` and `kit-restore VAULT` show, check and use the twelve words of the [recovery kit](../protocol/recovery-kit.md), at a terminal only. Run it in a terminal and it asks for the passphrase there: `Owner passphrase:`, or twice for `init`. Nothing typed is shown, Backspace and Ctrl-U correct a mistake, and Ctrl-C, Ctrl-D or Escape cancel. Whatever was typed before the prompt is dropped, the terminal has to belong to the same account, and the prompt gives up after two minutes. The terminal gets its echo back on every way out, since the keys that would send a signal are read as plain keys while the prompt is open. A program that starts the signer instead passes exactly one 16–1024 byte passphrase with a trailing LF and EOF over a private pipe. Either way the passphrase stays out of command arguments, shell history, logs and environment variables. `python3 -B runtime/crypto/authority/tests/session.py target/debug/bunker-authority` types into a built signer in a terminal session of its own, on Linux or macOS, with a synthetic passphrase and a throwaway vault. It expects Ctrl-C to end the prompt as a refusal and not as a signal, and the passphrase to be absent from the screen, the arguments and the environment of the running process. The vault path must be absolute in a private owner directory. Do not pipe secrets through the daemon, renderer, worker or a remote provider. The signer takes a digest. The owner must independently verify the intended plan and digest on a trusted device.

Keep the entire operator directory together for backup. A vault brought back with `kit-restore` has the same owner key. On a computer that never held it, its journal starts empty. New vaults also create a private `.bunker-research-issuance-v1` directory and one independent marker per vault. The [research signer](../runtime/crypto/authority/src/issuance.rs) serializes release and activation decisions there. A vault from before journal enrollment can still verify its key and sign plans. It cannot safely infer a missing history for research releases. A damaged head, lost marker or partial interrupted write can require operator recovery. A complete staged write can resume only for identical bytes. Never discard the history to clear a refusal. Restoring an older coherent snapshot or cloning an authority can permit conflicting signatures. Independent rollback protection remains open.

If the initial public output is lost, the owner can recover the same public pin with `bunker-authority public-key VAULT` and the same passphrase. Use `bunker --node "$profile_dir" verify-plan --owner PIN --network NETWORK MANIFEST APPROVAL` with a [running local daemon](#foreground-node) to check a signed plan. The approval is lowercase hexadecimal with an optional final LF, or a dash for standard input. A successful result establishes signature validity against the supplied public pin and clock. Provision that pin independently. This command does not create a lease, grant a capability or activate a release.

## Inspect the running daemon

The commands below name the node's folder with `--profile` and print JSON. For manifest validation and signed record checks, select the running node with `--node`. `bunker status` and `bunker deploy` without `--profile` are the [everyday commands](../protocol/wasm-replicas.md#from-a-terminal) for agents. Run `bunker --help` for those.

Keep the foreground daemon running in one terminal. In another terminal, set `profile_dir` to the same absolute directory. Use the same user account.

```sh
.build/bin/bunker status --profile "$profile_dir"
.build/bin/bunker status --activity --profile "$profile_dir"
.build/bin/bunker plan --profile "$profile_dir" paper-index.yaml
.build/bin/bunker watch --activity --once --profile "$profile_dir"
.build/bin/bunker drain --profile "$profile_dir"
.build/bin/bunker stop --profile "$profile_dir"
```

Use `--activity` on either status or watch for separate `activeJobs` and `reservedSlots` counts. A provider with a two-slot lease and no work reports zero active jobs and two reserved slots. Active work includes local tasks and outbound public queries. A reservation alone gives no evidence that a replica is ready. Both counts must reach zero before a desktop stop. Without the flag the original `activeJobs` field includes reservations. An older daemon cannot answer a request for the breakdown.

With a separately provisioned owner, `bunkerd run` accepts `--owner PIN --owner-network NETWORK`. Use `bunker approve --profile DIR MANIFEST APPROVAL` to register a signed plan and `bunker deploy --profile DIR --id REQUEST_ID --digest PLAN_SHA256 --approval APPROVAL_ID` to persist a pending intent. Use `bunker inspect` or `bunker cancel` with the deployment ID and the same profile. Reuse the original request ID on a retry. The pending intent starts with zero ready and retained instances. Current launch evidence is available separately after [preparation](#prepare-and-commit-a-launch). Run `make local-check` for the disposable interprocess scenario including a crash, restart and conflict tests.

Peer transport is disabled by default. `--show-contact` opts into printing a public peer pin and listen addresses. The initial local transport accepts `--network NETWORK`, one or two `--listen` multiaddresses, and explicit `--invite` peer pins. Only IPv4 loopback QUIC and TCP addresses are accepted. Use `--probe-at` for each address of a single invited test peer. Port zero requests an ephemeral listener. This harness never uses a bootstrap service or joins a public network.

`--reach network` lets two computers check each other. Each `--listen` then names the exact IPv4 address to bind, such as `/ip4/192.168.1.20/udp/4001/quic-v1`, and `--probe-at` may name the other computer. Peers are still invited by key, and a host with this reach runs the identity probe only: it refuses to start with a provider, mailbox, relay, watcher or release service, and every other request still takes loopback addresses only. On a Mac the system firewall holds connections to a new unsigned program until someone allows them at the Mac, so listen on Linux, or on loopback when the Mac only dials out. The same holds for `TestReachBeyondThisComputer`, which runs on Linux and skips on macOS unless `BUNKER_TEST_NETWORK_LISTEN=1` is set.

`--meeting-issuer HEX` pins the key that signs the list of meeting points, the public computers nodes will find each other through. `--meeting-points FILE` offers a signed list. The profile keeps the newest list it has verified in `meeting-points.cbor`: a newer file replaces it, an older one is passed over, and a file that does not verify stops the start. Without a file the node uses the kept list. A node with a list holds a place at up to three of the listed points and logs `meeting_place_held` once it can be called through one. `--probe-through` reaches the sole invited peer through the points at start, without being told its address, and logs `peer_verified` with the transport `relay`. It then looks for a connection that needs no point and logs `peer_direct` with its transport, or `peer_carried` when the two stay on the point. With `--reach network` a node that invites peers logs `peers_met` each time it reaches one directly, keeps those addresses in `peers-met` in its profile and goes back to them without a meeting point. `python3 -B tests/nat/run.py --node --back` shows that in the router lab. `--node --stranger` instead lets a computer nobody invited flood the waiting node and the meeting points while the caller keeps calling.

`--meet` runs a meeting point instead: any peer may connect, hold a place and be called through it, and it serves nothing else and invites nobody. For tests, `go run ./internal/discovery/meetingfixture -out FILE -network NAME KEY=ADDRESS[,ADDRESS]...` from `node/` signs a list with a throwaway key and prints that key for `--meeting-issuer`. It is not how a shipped list is signed. With `-nodes` it signs a list of hosting nodes for `--nodes-issuer` instead.

## Run a storage-only mailbox relay

Use two existing [local profiles](#foreground-node) for B and C. Initialize each once with the ordinary foreground command and `--show-contact`, record its public peer key and shut down cleanly. Pin the uploader and collector transport keys independently. Use a fresh random 32-byte public selector per message. All five binary values in the slot argument use 64 lowercase hex characters. The two times are Unix seconds. Keep private channel identifiers, signing material and message text out of command arguments.

Each profile must grant at least one job, 1 MiB memory, 32 MiB storage and 36 KiB/s traffic in its local limits. Leave enough host headroom for the daemon. A stale sample, battery policy, pressure or drain can prevent new work. Run the following on each provider with its own profile, the same network and grant, and the same ordering of B and C.

```sh
.build/bin/bunkerd run --profile "$PROFILE" --network "$NETWORK" \
  --listen /ip4/127.0.0.1/tcp/0 --show-contact \
  --invite "$UPLOADER" --invite "$COLLECTOR" \
  --mailbox-slot "$TOKEN/$UPLOADER/$COLLECTOR/$B/$C/$START/$END"
```

This opt-in runs only the invited storage service and basic peer transport. Repeat the flag for additional distinct slots. The invitations must exactly cover the union of uploaders and collectors. On restart supply the original slot, including times, to recover its encrypted bytes. Changes define a different storage grant. Keep the profile intact for any outstanding obligations.

The [four-profile example](../node/internal/mailbox/roundtrip_integration_test.go) uses the Go sender and owner interfaces with disposable keys. It exercises storage, private processing and [confirmation](../protocol/mailbox.md) separately. Sender and owner CLI commands are still pending.

## Lock a three-provider placement

Use the [local control commands](#inspect-the-running-daemon) to create a pending deployment. The owner network, signed plan network and manifest alias must agree. For this reference service use `research`. The current profile accepts the fixed paper plan and component checked by the independent [launch verifier](../node/internal/routing/selection.go). The owner must have approved that exact release separately. A reference signature makes no claim that an agent built the component.

Run the following command against the original requester profile with its pinned owner configured. Use the same signed plan file that created the pending intent. Supply the actual deployment ID, public keys, release generation, release digest, Unix millisecond window and prearranged listener sets independently. Each `--member` contains a unique job ID, unique lease ID, lowercase hexadecimal peer public key and one or two comma-separated IPv4 loopback multiaddresses. Use the requester itself in position one. The example variable names represent inputs from a trusted local operator.

```sh
.build/bin/bunker lock-placement paper-index.yaml plan.hex release.hex \
  --profile "$profile_dir" --deployment "$deployment" \
  --owner "$owner_public" --agent "$agent_id" \
  --release "$release_sha256" --release-generation "$release_generation" \
  --start-ms "$start_ms" --end-ms "$end_ms" \
  --member "$local_job,$local_lease,$local_peer,$local_addresses" \
  --member "$second_job,$second_lease,$second_peer,$second_addresses" \
  --member "$third_job,$third_lease,$third_peer,$third_addresses"
```

The output includes `deployment_id`, `selection_sha256` and the daemon boot `generation`. The command records the selection locally. It contacts no peers and starts no work. Each member has the signed manifest limits, 512 MiB per worker, 4 MiB of retained storage, 1 MiB/s traffic, public data and zero spending. Its lease must fit inside the signed release. The common serving window must begin while the original plan approval is valid. A retry must reproduce the same selection. A different choice needs a new intent, fresh approval and new lease IDs. Cancelling an intent keeps the old IDs reserved against replay.

Run `make mac-placement-check` for the [local scenarios](#stage-a-remote-provider). The [launch test](../node/internal/provider/leases/launch_process_darwin_test.go) uses the real CLI and three foreground daemons through preparation, owner approval, commit and serving. See [the wire contract](../protocol/public-release.md#requester-selection) for the separation between selection, retention and activation.

## Reserve a locked placement

These commands exercise the public reference component on one Apple silicon Mac. All three profiles need the [checked installation and resource limits](#stage-a-remote-provider). Stage slots 2 and 3 first or choose their ports in advance. Use the same nonzero listener addresses in the lock, the remote providers and this command. The first invitation is for slot 2 and the second for slot 3. Repeat each address flag once per listener for that slot.

After locking, stop the original requester with `bunker stop --profile "$profile_dir"`. Start this dedicated foreground mode on its existing profile. The example uses a first-generation release. For a successor also include `--request-genesis "$first_release_sha256" --request-history prior.hex` with the full signed history described under [remote staging](#stage-a-remote-provider).

```sh
.build/bin/bunkerd run --profile "$profile_dir" --network research \
  --listen "$local_address" --invite "$second_peer" --invite "$third_peer" \
  --request-deployment "$deployment" --request-selection "$selection_sha256" \
  --request-second-at "$second_address" --request-third-at "$third_address" \
  --request-worker-sha256 "$worker_sha256" --request-validator-sha256 "$validator_sha256" \
  --request-plan paper-index.yaml --request-owner "$owner_public" \
  --request-agent "$agent_id" --request-generation 1 \
  --request-release "$release_sha256" --request-release-approval release.hex
```

Startup checks the installation and restores any local reservation. A separate CLI decision authorizes staging and network calls. Run in another terminal.

```sh
.build/bin/bunker reserve-placement --profile "$profile_dir" \
  --deployment "$deployment" --selection "$selection_sha256"
.build/bin/bunker inspect --profile "$profile_dir" "$deployment"
.build/bin/bunker status --profile "$profile_dir" --activity
```

Success returns three ordered SHA-256 receipt hashes in `receipt_sha256`. Keep the requester running during transfer. Each provider independently verifies the bytes before logging `provider_staged`. The two reserved worker slots on each idle node are resources held by one lease. The CLI still reports a pending deployment with zero ready instances and zero verified remote copies. A reservation alone cannot prove liveness, retention or activation.

An uncertain reservation response does not establish how far the operation got. Inspect the same deployment before waiting for a transfer. For a fresh, uncancelled request with no prepared launch, the revision starts at one and advances once per confirmed reservation in selection order. Revision three here means the requester recorded its local hold and the second provider's receipt. A remote hold can exist before the requester records it.

During provider qualification a stream can reset without returning any offer bytes. A connection failure or an explicit rate limit ends the attempt. The daemon may repeat the unsigned challenge up to three times within the original three seconds. It checks that the same selection is still authorized and no proposal was filed. The CLI never automatically resubmits an uncertain reservation.

If a provider disconnects, restore its profile on the same listeners. Repeat the same reservation command. If libp2p is delaying all authorized addresses, the requester waits up to 5.5 seconds within the command deadline, then rechecks the placement before sending. A timeout can leave successful reservations in place. Retries use the original signed proposals, including after a requester restart. Once the original offer expires, only an existing acceptance can be recovered. If no provider acceptance exists, cancel the pending intent and review existing holds before approving a new revision. Never substitute another proposal under a used lease ID.

Run `bunker cancel --profile "$profile_dir" "$deployment"` to stop pending work. Before launch preparation this releases the verified hybrid hold and drains the dedicated requester. Stop the daemon normally afterward. Remote holds remain under the control of those providers until release or expiry. Cancellation cannot recall a signed schedule. A later deployment requires new approval, fresh IDs and a compatible generation and window. Do not remove the profile to clear history.

## Prepare and commit a launch

After `reserve-placement` succeeds on this boot, wait for both staging daemons to report `provider_staged`. Use the original requester profile, deployment and selection. Keep the signer separate. This workflow supports the reviewed public paper index on the research network.

```sh
.build/bin/bunker prepare-launch --profile "$profile_dir" \
  --deployment "$deployment" --selection "$selection_sha256"
```

The [requester](../node/cmd/bunkerd/requester_launch.go) verifies all three receipts, asks both remote providers for retention claims and probes all three instances. It requires both retention signatures and at least two ready instances. The returned `packet_hex` contains public evidence. Check the release, the three selected identities, terms, listener commitments, receipts and `activation_sha256` independently on the owner's trusted device. A provider can sign a false answer. These signatures do not establish honest execution or distinct operators.

Finish review before `valid_until_ms`, the earliest exclusive deadline in Unix milliseconds. The proof window lasts at most 15 seconds from each challenge. Arrange a trusted local review and signing process in advance. The [independent owner](#independent-plan-approval) accepts `bunker-authority approve-activation VAULT OWNER research RELEASE_SHA256 SCHEDULE_SHA256 PACKET_HEX`. Supply the passphrase through its private pipe. Save only its successful hexadecimal approval as `activation.hex`. Never give the requester the vault or passphrase.

```sh
.build/bin/bunker commit-launch --profile "$profile_dir" \
  --deployment "$deployment" --selection "$selection_sha256" \
  --activation "$schedule_sha256" activation.hex
.build/bin/bunker inspect --profile "$profile_dir" "$deployment"
```

Use the reviewed activation digest for `schedule_sha256`. Commit checks the signature over both the schedule and that exact packet. The response includes `approval_sha256`, the digest of the decoded approval. In requester mode, `inspect` shows `launch_state` as `prepared` or `committed` separately from the pending intent. Only fresh claims from this boot count toward `ready` and `retained_remote`. Zero after expiry or restart means there is no current launch evidence. Use `status --activity` for actual local occupancy. A commit opens no application listeners.

| Interruption | Recovery |
|---|---|
| Lost preparation reply on this boot | Repeat the exact preparation immediately. The same fresh packet can be returned. |
| Unknown commit outcome | Retry with the identical approval and all original pins. A committed requester can restart with the same `--request-*` arguments for confirmation only. Check `inspect` for the committed digest. |
| Prepared, with an existing signer decision | After restart repeat the same reservation, prepare again and check that the activation ID stayed fixed. Have the original owner journal sign the refreshed packet and commit with that new approval. |
| `recovery_only` is true but no existing signer decision | The original first signing window closed. Cancel the intent and review outstanding holds. A new deployment requires fresh approval, IDs and a compatible window. Respect prior reservations until release or expiry. |
| Committed and ready to serve | Stop the dedicated requester. Start each [staged provider](#activate-a-staged-provider) with separate local consent. For slot one use the [requester recovery option](#resume-an-activated-provider). |

Cancellation after preparation drains the local process and preserves the immutable records and signed obligations. It cannot revoke a signature already held by another operator. Restarting a cancelled requester or resuming its first slot is denied.

## Inspect a launch in Electron

Add `--desktop-launch` to the [dedicated requester](#reserve-a-locked-placement) command or to a [first-slot resume](#resume-an-activated-provider) using `--resume-requester-selection`. The setting expires when the daemon exits. Open [Electron](../apps/desktop/README.md#checking-a-launch) with the same profile and choose **Launch**. Compare the deployment and plan with `bunker inspect`. A prepared schedule also shows the release, selection and activation hashes. A committed one adds the approval hash. **Refresh** checks only the local journal. Verifying a prepared proposal may advance the stored anti-rollback clock.

Provider counts expire independently of the local decision. Check service availability through an [invited public query](#read-an-invited-public-service). Persisting a signature gives no assurance that any provider remains reachable.

With the [desktop prerequisites](../tests/desktop/README.md) and [placement fixtures](#stage-a-remote-provider), run `make mac-launch-check` on an Apple silicon Mac. This uses the installed local Electron test runtime, a native connector, disposable profiles and loopback transports. Each validated screen is saved in a new private directory under `.build/desktop-review/`.

## Local execution and recovery checks

Run `make local-check` on macOS with cgo, a C compiler and the system signing tools. The tests use disposable ad-hoc signatures with hardened runtime enabled and no entitlements. The unmodified debug binary does not qualify as a production worker. The [desktop job test](../tests/desktop/README.md) adds controlled input markers to a separately tagged build. Production daemon flags never expose this fixture. See the [process controls](interfaces.md#worker-lifecycle-and-platform-limits) and [Linux tests](../tests/linux/README.md).

Treat the entire profile as one unit. The private `node.enrolled` marker pins the peer fingerprint independently of the SQLite file. Losing just the database or replacing the peer pin prevents startup. SQLite also pins CLI and desktop credential fingerprints. A missing enrolled credential cannot silently rotate to a new principal. Restore a consistent, trusted backup. Deleting markers to suppress a failure could permit replay of old approvals. These checks cannot identify a complete rollback to a stale profile.

The optional daemon flag `--desktop-lifecycle` provisions a distinct local role for native drain and stop commands and enabled agent operations, including deployment. With a sponsored `--local-evm` profile, it also grants [desktop payment access](wallet.md#pair-a-browser-wallet-in-the-mac-app) for this boot. The payer and release owner still sign separately. Quitting the UI leaves the daemon running. Closing a window leaves the tray available. A lifecycle stop requires a draining node with no active jobs. See the [desktop guide](../apps/desktop/README.md).

## Invoke the pinned public reference service

For an Apple silicon app build, use the [local paper checkbox](../apps/desktop/README.md#run-the-bundled-paper-index). This dedicated mode passes `--desktop-paper-worker-sha256` with the worker pin embedded in Electron main. It requires `--desktop-lifecycle`, excludes peers and other provisioning modes, and refuses any existing node.toml. The daemon verifies fixed sibling files in its private bundle directory, applies the one-boot limits, and stages each execution in a private temporary directory under the locked profile. The following instructions cover operator-provisioned profiles.

Use the [ordinary CLI and Electron scenario](../tests/desktop/README.md) for automatic setup of a disposable Mac profile. For the [native Linux tests](../tests/native-linux/README.md), check host delegation and worker isolation separately. No installation step should copy a worker supplied by a peer.

The operator provisions a 0700 directory named `paper` in the profile. It contains a single-link 0500 `bunker-worker` and 0400 `paper-index.component.wasm` owned by the daemon user. Use a hardened developer copy on macOS and a static ELF on Linux. Obtain the expected SHA-256 of that exact installed worker independently. The daemon pins the public component internally. Set at least one job slot, 536870912 memory bytes and 134217728 storage bytes in the private `node.toml`. Leave control reserves available in addition to those limits. The default profile and the smaller settings parser fixture do not enable this service.

On macOS, provision a private local profile and installation without extended access control entries. Inspect suspect directories or files with `ls -lde` against their exact paths. An ACL can grant extra access even when the ordinary mode looks correct. A trusted home directory that only denies deletion is allowed above the profile. A shared, redirected or inheriting directory may fail the [runtime checks](interfaces.md#capacity-and-local-containment). If staging fails, verify the installation source and directory ownership before provisioning fresh files. Avoid broad permission changes to a home directory.

Start the daemon with the expected digest and issue commands from another terminal against the same profile.

```sh
.build/bin/bunkerd run --profile "$profile_dir" --paper-worker-sha256 "$worker_sha256"
```

```sh
.build/bin/bunker status --profile "$profile_dir"
.build/bin/bunker invoke search search --id lookup-1 --profile "$profile_dir"
.build/bin/bunker invoke document p002 --id document-1 --profile "$profile_dir"
```

Search returns p002 and p003 on separate lines. The document reply is `Encrypted search`. Use a fresh ID for every call and public arguments only. To interrupt an active call, use `bunker cancel-invocation lookup-1 --generation "$generation" --profile "$profile_dir"` with the exact decimal generation observed at submission. Pass `--generation` to invoke as well to pin it across a restart. Cancellation cannot undo an already completed operation. The daemon remembers at most 65,536 operation IDs per boot, reserving room for active cancellations. It refuses excess requests. The desktop role cannot invoke or cancel queries.

## Application routing on one Mac

Run `make mac-routing-check` with the same prerequisites as [signed retention](#signed-retention-on-apple-silicon). After the retention checks, the routing test prepares a schedule in SQLite and sends the public evidence to an independent Rust authority with a disposable vault. It verifies the minimum launch threshold, denies conflicting schedules and restarts the requester before accepting the owner response. It waits for the old proofs to expire, obtains fresh proofs from all three providers and recovers the same authorization. The test exercises both public routes, rejects unapproved names and control messages and stops the origin. A fresh client then starts with trusted pins, invited keys, the public plan and one seed address. It retrieves both signed records and all three committed listener sets over the [directory protocol](../protocol/public-release.md#invited-discovery). A local approval is still required before querying the service.

The test also starts the [real reader daemon and CLI](../node/internal/provider/leases/reader_cli_darwin_test.go) in separate processes after the origin and one remote provider have stopped. The local authority approved two release generations and activated only the second. A new profile must refuse a missing predecessor or wrong starting digest. Search must return `p002` and `p003`. After a daemon restart the document query must return `Encrypted search`. The previous daemon generation, duplicate IDs, an incorrect activation and reads after drain are denied. A separate client checks failover when the first provider returns a valid directory record and then withholds the document.

The three providers initially share one test process with separate SQLite files, loopback transports and controlled resource observations. Each installation must pass actual validator and Wasmtime checks. The [survivor](../node/internal/provider/leases/resume_cli_darwin_test.go) then reopens its profile in a separate daemon with live Mac telemetry. The test kills that daemon between the CLI reads and requires a recovered boot on the original listener. All processes still share one physical Mac.

## Scheduled handover on one Mac

Run `CARGO_NET_OFFLINE=true make mac-handover-check` with the [signed retention prerequisites](#signed-retention-on-apple-silicon) and the cached Cargo and Go dependencies. The target rebuilds the trusted reference guest and local executables, then runs the [scheduled handover tests](../node/internal/provider/leases/handover_darwin_test.go) under the Go race detector. Allow several minutes. The test uses disposable keys and local profiles. The standby follows the signed schedule after the origin stops.

The [v2 protocol](../protocol/public-release.md#scheduled-handover-v2) reserves a standby for slot one. In separate runs, either B or C is the only available source before the boundary. D verifies the public component, refuses early service, cancels one pending activation and then waits for the signed start. A fresh reader must get `p002` and `p003` before and after the switch. Removing both sources before D fetches must leave the service unavailable. One run checks the final expiry while underlying leases are still live.

There are two test levels. The [library tests](../node/internal/provider/leases/handover_darwin_test.go) control host samples and provision the journals directly. The [requester](../node/internal/provider/leases/handover_process_darwin_test.go) and [service](../node/internal/provider/leases/standby_process_darwin_test.go) tests use foreground daemons, real host telemetry, the CLI and an independent Rust signing process. All share one Mac and assume a 40 ms error bound. This is a local research workflow. Independent clocks, physical sleep and multi-host recovery require separate qualification.

### Run the scheduled profile

Use the [fixed placement instructions](#lock-a-three-provider-placement) with these changes. Provide an independent clock uncertainty bound for each machine, derived outside Bunker. The example value of 40 ms in the tests is an assumption. Withhold approval if the bound is unknown. Every key, listener, job and lease must match the signed selection.

| Step | Operator action | Evidence |
|---|---|---|
| 1. Lock | Append `--handover-ms "$handover_ms"` and a fourth `--member "$standby_job,$standby_lease,$standby_peer,$standby_addresses"` to `lock-placement`. | A serves before the switch and D after. The handover must fall inside the plan authorization. B and C cover both intervals. Leave more than twice the clock bound on each side, plus time to reserve, collect proofs and sign. |
| 2. Stage | [Stage B and C](#stage-a-remote-provider) normally. For D use `--stage-slot standby`, the handover time as `--stage-start-ms`, and the final expiry as `--stage-end-ms`. | D accepts a sealed capacity reservation without obtaining the component. |
| 3. Reserve | Add `--invite "$standby_peer" --request-standby-at "$standby_address" --request-clock-error-ms "$error_ms"` to the [requester](#reserve-a-locked-placement). Invite B, C and D in that order. Repeat the address flag for a second listener. Run `reserve-placement` with `--standby`. | Four receipt hashes are returned together. On interruption, rerun the same reservation after reconciling all participating profiles. A failed retry disables new preparation. |
| 4. Authorize | Add `--standby` to both [launch commands](#prepare-and-commit-a-launch). Review all four receipts using the separate owner authority. Add `--clock-error-ms "$error_ms"` to `verify-activation`. | Only A, B and C contribute readiness. Both B and C must attest retention. The verifier reports scheduled eligibility and allowed sources. It makes no health measurement. |
| 5. Serve or supply | Use [resume](#resume-an-activated-provider) with all four ordered contact sets and `--resume-clock-error-ms "$error_ms"`. For first activation of B, C or D include `--activate-staged` with that provider's lease ID. To enable B or C to supply D, add `--invite "$standby_peer" --resume-supply-standby "$standby_lease"`. | An invitation alone grants no sharing permission. A requires its committed selection. Every provider independently approves serving to invited readers. |
| 6. Start D | Invite one or both suppliers on D and include the approved reader. With only a reader invited, D must already have the retained component. | Wait for `standby_retained`. The timer rechecks the grant, telemetry, clock, reservation, object and isolated worker before `standby_serving`. A daemon reporting `ready` may still be waiting. |
| 7. Query | Add `--reader-clock-error-ms "$error_ms"` to the [reader](#read-an-invited-public-service) and invite each selected seed. Use `query-public` with the original pins. | Only configured seeds receive public input. During a gap, reads fail until an eligible provider answers. |

The raw `prepare-launch` deadline belongs to the owner packet. Finish early enough to cover the local clock bound. CLI `inspect` and the authorized desktop show the earlier evidence cutoff. The optional [desktop check](../apps/desktop/README.md) runs with `make mac-launch-check`. Both surfaces keep the proposed or approved schedule visible after evidence expires. An approved schedule alone cannot tell an operator whether D has a working copy.

The requester accepts integer clock bounds from 1 through 7,499 ms. The initial proof lifetime is at most 15 seconds, with a clock margin at each end. Even a smaller bound can leave too little time after collection. New reservations must start and finish before the handover time minus twice the local clock bound. A prepared retry uses the original issue time. The daemon checks the actual interval before saving the proposal. The other v2 commands accept 1 through 86,400,000 ms subject to the actual signed intervals. Omit these flags for the fixed v1 profile. A clock fault, stale telemetry, missing durable obligation or invalid component prevents startup. After a clock fault, reassess the bound before restarting. No remote command can extend a slot, switch early or appoint another standby.

## Rejoin after handover

Use the original requester profile after the signed changeover and while D's window is certain. Stop the old daemon first, confirm the local clock bound independently and keep the original selection, deployment and schedule pins. Use the existing approval files and release history. D must invite A. A can try several previously approved addresses in order. With a second-generation release and an invited standby, run

```sh
.build/bin/bunkerd run --profile "$profile_dir" --network research \
  --listen /ip4/127.0.0.1/tcp/0 --invite "$standby_peer" \
  --reader-seed "$standby_peer@$standby_address" \
  --reader-plan paper-index.yaml --reader-owner "$owner_public" \
  --reader-agent "$agent_id" --reader-generation 2 \
  --reader-release "$release_sha256" --reader-release-approval approval.hex \
  --reader-genesis "$first_release_sha256" --reader-history prior.hex \
  --reader-activation "$schedule_sha256" --reader-clock-error-ms "$error_ms" \
  --reader-rejoin-deployment "$deployment" --reader-rejoin-selection "$selection_sha256"
```

The daemon retrieves the signed launch from the profile. Omit `--reader-activation-approval` in this mode. Use the public query commands below and check `bunker availability` for current eligibility and the actual responder. A's old reservation remains closed. A new serving window requires fresh lease and job IDs, a successor release and a separate nonoverlapping launch approval. This command handles public reads only. Private state recovery requires an [independent trusted head](../protocol/recovery.md#restore-a-trusted-journal).

### Return to serving

After previous reservations have ended, approve the successor release with the previous release digest and the next generation. Keep the same agent, owner and plan. Obtain a fresh plan approval, use a new deployment request ID and [repeat placement](#run-the-scheduled-profile) with new job and lease IDs. Include every preceding release in the history. Once the new launch is committed, [resume the requester](#resume-an-activated-provider) using the new selection and launch. Use the new release and activation pins for queries.

To exercise just the [renewal case](../node/internal/provider/leases/rejoin_process_darwin_test.go) with the existing Mac test binaries and component, run this from `node`.

```sh
GOWORK=off GOPROXY=off go test -mod=readonly -tags=integration -race -v -count=1 -timeout=165s -run '^TestDaemonRejoinRenewal$' ./internal/provider/leases
```

## Read an invited public service

Use the routing check above for a self-contained demonstration. The commands below assume an already running approved test provider, a mutually invited client profile and independently reviewed public records. This is a research-only loopback workflow. Keep credentials and sensitive text out of every argument. Shell history, process listings and the responding provider can expose queries.

Start the foreground reader with the approval files used for [offline verification](#signed-retention-on-apple-silicon). Both approvals are lowercase hex COSE. Supply the entire listener set for each provider, repeating `--reader-seed` for a second address. Include one `--invite` per key. Configure up to three seeds for v1 or four for v2. At most three providers are eligible at any instant. This example assumes a single-address provider and a first-generation release.

```sh
.build/bin/bunkerd run --profile "$profile_dir" --network research \
  --listen /ip4/127.0.0.1/tcp/0 --invite "$provider_public" \
  --reader-seed "$provider_public@$provider_address" \
  --reader-plan paper-index.yaml --reader-owner "$owner_public" \
  --reader-agent "$agent_id" --reader-generation 1 \
  --reader-release "$release_sha256" --reader-release-approval approval.hex \
  --reader-activation "$schedule_sha256" --reader-activation-approval activation.hex
```

For a later release use its actual generation. A fresh reader or one missing a link needs `--reader-genesis "$first_release_sha256" --reader-history prior.hex`. Pin the first digest separately. Put the complete preceding release approvals in the file in ascending order, one lowercase hexadecimal envelope per line. The final newline is optional. This fixed-plan import accepts up to 128 prior records. An existing checkpoint permits an exact retry or its immediate signed successor without a history file. A revoked or conflicting checkpoint prevents reuse of that generation. Stopping the daemon and omitting the reader flags on the next boot disables remote reads and preserves the checkpoint.

Use another terminal to issue a public request. A plain local `invoke` can never cause a network query. The operation ID and optional `--generation` refer to this boot of the local daemon. The release generation above belongs to the application.

```sh
uri="bunker://$agent_id/paper-index@$release_sha256"
.build/bin/bunker query-public "$uri" search search --public --id read-1 \
  --profile "$profile_dir" --activation "$schedule_sha256"
.build/bin/bunker query-public "$uri" document p002 --public --id read-2 \
  --profile "$profile_dir" --activation "$schedule_sha256"
```

The result contains the request ID, daemon generation, release and activation digests and a text reply. Use the same `cancel-invocation` command as for local queries. The 15-second public call budget includes discovery, dispatch and fallback, subject to the earlier credential, schedule and caller deadlines. Cancellation cannot recall public input already transmitted. An authenticated peer can still return a wrong answer or falsely claim a document is missing.

## Search from a browser

First [enroll a public reader](#read-an-invited-public-service) and check the pinned CLI query. Leave that daemon running. From a separate terminal run

```sh
.build/bin/bunker browse-public "$uri" --public \
  --profile "$profile_dir" --activation "$schedule_sha256"
```

Open the complete `url` from the one-line JSON response in Chrome on this Mac. Keep the link private. It permits public reads for this application until the earlier of the schedule cutoff and 15 minutes. The command also returns `expires_at` and the bound daemon generation. Supply `--generation "$generation"` to require an exact boot at startup.

Search for `search` to see p002 and p003, or enter `p002` to look up that paper. Providers can read query text and document IDs. Only use public input. The browser removes the link fragment immediately. Reopen the original full link after refresh. A stopped adapter or a restarted daemon requires a new invocation. If the provider cannot be reached, inspect [reader availability](#diagnose-a-public-handover).

Stop with Ctrl+C in the adapter terminal. Repeat the CLI query with a new request ID. The daemon keeps its reader configuration. The adapter listens only on this computer.

To run just the [browser workflow](../node/internal/provider/leases/browser_process_darwin_test.go) from `node`, use the existing Mac routing prerequisites, Chrome in Applications and Node on PATH. The test creates a fresh browser profile, closes it and checks native access before and after the browser session.

```sh
GOWORK=off GOPROXY=off go test -mod=readonly -tags=integration -race -v -count=1 -timeout=140s -run '^TestDaemonBrowserAdapter$' ./internal/provider/leases
```

## Report a provider outage or conflicting leases

For this local research workflow, put each watcher public key in both `--invite` and `--reader-watcher` on the [reader](#read-an-invited-public-service). Count each unique key only once in the transport invitation list. Make sure the provider also invites any watcher expected to reach it. Use a separate, cleanly stopped watcher profile created by this daemon. Obtain the reader endpoint from its operator and use lowercase hexadecimal public keys and an approved loopback multiaddress for each peer. The member number follows signed order A through D, so the standby is 4.

```sh
.build/bin/bunkerd report-watch --profile "$watcher_profile" \
  --reader "$reader_public@$reader_address" --activation "$schedule_sha256" \
  --member 2 --probe "$provider_public@$provider_address"
```

A successful probe returns `reachable` locally. An unreachable result sends a hint. The reader probes only its own previously approved endpoint. For a conflict, prepare a regular file containing two pairs of signed envelopes, one lowercase hexadecimal envelope per line in proposal, receipt, proposal, receipt order. The sharing flag explicitly permits disclosing those public lease identifiers, keys, capacity terms and times to this reader.

```sh
.build/bin/bunkerd report-watch --profile "$watcher_profile" \
  --reader "$reader_public@$reader_address" --activation "$schedule_sha256" \
  --member 2 --provider "$provider_public" --evidence "$absolute_evidence_file" \
  --share-with "$reader_public"
```

Inspect the reader using `bunker availability`. A `watch_delivery_uncertain` failure can mean refusal or loss of the reply. The receiver can verify a retry without counting a second vote. The [watch protocol](../protocol/public-release.md#watcher-reports) describes scope, timing and restart behavior.

## Diagnose a public handover

For [Electron diagnostics](../apps/desktop/README.md#checking-replicas), add `--desktop-availability` to the reader or standby command before startup. The setting applies to this boot only. Select **Launch** and then **Reader** or **Standby**. These reads use the existing desktop credential and leave all actions that contact providers under CLI control.

Use a CLI credential for each profile. Obtain that profile's generation from `bunker status` after every restart. These commands read the current daemon. They make no application request, contact no peers and grant no permission to fetch or serve.

```sh
.build/bin/bunker status --profile "$reader_profile"
.build/bin/bunker availability --profile "$reader_profile" --generation "$reader_generation"
.build/bin/bunker status --profile "$standby_profile"
.build/bin/bunker availability --standby --profile "$standby_profile" --generation "$standby_generation"
```

Compare the two release and activation digests before comparing evidence. A profile can enroll a reader and a standby for different schedules. Each command selects one role. Missing roles, stale generations and draining nodes refuse the request. Desktop reads require the explicit boot option. The lifecycle credential cannot use this method.

| Field | How to interpret it |
|---|---|
| `window`, `eligible` | Read the local schedule at `observed_ms` and the v2 monotonic estimate at `estimate_ms`. Fixed v1 repeats the local wall time in both fields. Letters map to signed members in order. A and D share the first serving slot. During the handover margin only B and C qualify. A listed member may be offline. |
| `reader.seeds`, `reader.eligible_seeds` | Configured destinations and the subset currently inside their signed windows. An empty subset means there is no eligible destination on this reader. |
| `reader.last` | Most recently completed admitted read on this boot. A fresh reader reports null. `lookups` and `queries` list attempts in signed order. `directory` names the first checked listing. `responder` identifies a checked answer or a checked missing-document reply. Neither result proves the remote application ran correctly. |
| `standby.sources`, `standby.exhausted` | Locally authorized suppliers and whether the latest transfer exhausted them. `waiting_sources` means D has no verified copy and could not fetch from its configured suppliers. A partition can have the same appearance as data loss. A full local connection budget gives a capacity wait. |
| `standby.stage`, `standby.verified_ms` | Distinguish fetching, waiting for sources or capacity, a retained copy, local publication and unavailability. A verified copy may still show `waiting_capacity` when power, memory or disk pressure suspends service. The verification time belongs to this boot. Publication cannot establish reachability by another host. |
| `cutoff_ms`, `expires_ms` | Each local time estimate must stay before the earlier cutoff. During `cutoff`, service has stopped locally. Report `expired` only after both estimates minus the bound reach the signed end. |
| `clock_lost` | No current eligibility or trusted time sample. A read that fails after clock loss can still be the latest observation with a null completion time. Reassess the clock bound before restarting. |

For a gap, first compare `reader.last.completed_ms` to the switch and check which peers the reader actually attempted. One surviving B or C can answer before the switch. If that last source stops, a retained D must wait until both of its time estimates reach the start plus the clock bound. After that instant repeat the public read. A new success on D demonstrates service for that request only. An earlier failure stays in the snapshot until another admitted read completes.

Run `CARGO_NET_OFFLINE=true make mac-availability-check` with the [local prerequisites](#signed-retention-on-apple-silicon). The [process cases](../node/internal/provider/leases/standby_process_darwin_test.go) leave B, C or neither available. They check the signed schedule against the real CLI and independent profiles, including cached restart, reader reset and refusal after final expiry. This test uses one Mac and an assumed 40 ms clock bound.

## Check a release before switching

Use `bunkerd check-update` with a stopped diagnostic installation while the existing service continues on other profiles. Provide the current release digest from an independent record and verify the owner and agent pins separately. The candidate must be its direct signed successor. Keep the network, canonical plan, interface and permissions unchanged.

```sh
.build/bin/bunkerd check-update --profile "$check_profile" \
  --worker-sha256 "$worker_sha256" --validator-sha256 "$validator_sha256" \
  --plan paper-index.yaml --owner "$owner_public" --agent "$agent_id" \
  --generation "$next_generation" --release "$next_release_sha256" \
  --release-approval candidate.hex --genesis "$first_release_sha256" \
  --history prior.hex --current-release "$current_release_sha256"
```

Include every preceding approval in `prior.hex`, oldest first, one lowercase hex envelope per line. To restore earlier component bytes that differ from the current ones, add `--rollback-to "$earlier_release_sha256"`. The argument is the earlier **release** digest. Reusing the current component is a renewal. A rollback must carry a new generation and restore the exact component digest of the named ancestor. A signed ancestor proves review only. It cannot prove prior activation.

The validator checks the installed public component. Separate isolated workers must return p002 and p003 for the fixed search and “Encrypted search” for p002. The JSON result names both routes and reports `activated=false`. A failure produces no approval or route changes. Keep the existing deployment and investigate the returned reason. This command never opens a peer or a release database. The usual [launch checks](#prepare-and-commit-a-launch), retention and new owner approval are still necessary.

Only the reference component is executable in this profile. A second distinct build needs its own qualification before a live change and rollback can be demonstrated.

## Check local workflow bindings

Use a Mac with cgo, local Go dependencies and the workspace TypeScript dependencies installed. These commands create two development binaries and run the [signed workflow tests](../node/internal/workflow/live_darwin_test.go) in disposable profiles. They generate their own keys and use local Unix sockets with synthetic model, email and repository recipients. The [scheduled delivery](../protocol/workflow.md#one-shot-delivery) check takes just over a minute. It stops the daemon before a deadline, restarts it afterward and checks cancellation, offline queuing and receipt recovery.

```sh
mkdir -p .build/workflow-bin
(
  cd node || exit 1
  export GOWORK=off GOPROXY=off GOTOOLCHAIN=local
  go build -mod=readonly -buildvcs=false -o ../.build/workflow-bin/ ./cmd/bunker ./cmd/bunkerd &&
  go test -mod=readonly -tags=integration -race -v -count=1 -timeout=140s \
    -run '^(TestWorkflowLocalControl|TestWorkflowScheduledRestart)$' ./internal/workflow
)
```

The workflow journal was introduced in SQLite schema 22. Schema 23 adds release history and schema 24 retains verified reader conflicts. Older binaries cannot reopen an upgraded profile. Keep backups of both the old binary and its matching stopped profile. Keep it separate from the installed schema 21 desktop profile. An older daemon cannot reopen the upgraded database. See [owner provisioning and recovery](../protocol/workflow.md) for the manual enrollment requirements, journal limits and trusted recipient duties.

## Inspect provider limits

Run the CLI from the same package as the daemon. The running profile supports a read-only scheduler snapshot.

```sh
"$APP/Contents/Resources/bin/bunker" provider-status --profile "$PROFILE"
```

With the node stopped, the [native menu](../apps/desktop/README.md#provider-limits) and the bundled CLI use the same managed settings. Inspect the preset first. To change it, review the profile path and limits and supply the exact current revision. A stale revision is refused. An absent profile read creates nothing.

```sh
"$APP/Contents/Resources/bin/bunkerd" provider-limits --profile "$PROFILE"
"$APP/Contents/Resources/bin/bunkerd" provider-limits --profile "$PROFILE" \
  --preset standard --expect "$reviewed_revision"
```

Choose `paused`, `local`, `standard` or `expanded`. The editor refuses operator-authored files. Do not edit the file concurrently. Review the saved preset again after a timeout or interrupted write. Start the node normally and compare the CLI result with **Provider** in the desktop app. These settings do not join a network or enroll a provider.

## Check the Mac bundle

Use the [native menu](../apps/desktop/README.md#check-provider-capacity) for a one-time test without an existing profile. To run it from the CLI, supply the worker and validator SHA-256 values from the original trusted build record. Never derive these values from arbitrary executables offered for inspection.

```sh
local/Bunker.app/Contents/Resources/bin/bunkerd check-provider --bundle \
  --paper-worker-sha256 "$worker_sha256" \
  --paper-validator-sha256 "$validator_sha256"
```

The bundled form rejects `--profile`. It uses a fresh temporary directory under `/private/tmp` and the same budget as the example below. The result describes the bundled worker and validator and the current host capacity. Use a stopped profile check to qualify a separate installation and its own resource settings.

## Check a stopped provider

Provision the local paper files described above and add a single-link `0500` hardened `paper/bunker-validator` under the same owner. Obtain both binary hashes independently. The [diagnostic](../node/cmd/bunkerd/provider_check.go) takes the exclusive profile lock, checks live host telemetry, validates the built-in reference component, runs an isolated search and checks capacity again. No peer key, database, control socket or P2P listener is required. This operation grants no permission to accept work.

For a disposable provider, this is a working `node.toml` budget. The host needs additional free resources for the control process. Battery power and missing or stale telemetry close admission.

```toml
version = 1
[limits]
max_jobs = 4
memory_bytes = 2147483648
storage_bytes = 536870912
traffic_bytes_per_second = 1048576
shutdown_ms = 5000
```

```sh
.build/bin/bunkerd check-provider --profile "$profile_dir" \
  --paper-worker-sha256 "$worker_sha256" \
  --paper-validator-sha256 "$validator_sha256"
```

With this budget and sufficient live resources the JSON reports two lease jobs, 1 GiB of lease memory, 256 MiB of retained storage and 1 MiB/s of traffic. The other two slots, 1 GiB and 256 MiB of scratch capacity leave space for the actual child processes. Each child still has to reserve its resources. Treat the result as a measurement on this Mac. A remote operator can lie about their host or inspect public data.

## Stage a remote provider

Run `make mac-placement-check` on Apple silicon with the [signed retention prerequisites](#signed-retention-on-apple-silicon), a power connection and enough headroom for live admission. Three foreground daemons cover [reservation and transfer](#reserve-a-locked-placement) and [launch](#prepare-and-commit-a-launch), including interrupted signing, retirement before activation and lost commit acknowledgements. A separate test starts two remote provider daemons on the same Mac. In that case the requester runs inside the Go test and the Rust owner runs separately. The test stops the TCP provider during transfer, checks that the original receipt and verified prefix survive, obtains three readiness answers and two remote retention proofs, and tests both application routes after owner shutdown. It also checks that a slot exceeding the retained storage or traffic budget by one byte cannot replace a trusted revision.

For a manual research run, initialize each provider profile locally. Its own public peer key comes from the contact record. Stop the process from a second terminal and provision the [private installation and resource settings](#check-a-stopped-provider).

```sh
.build/bin/bunkerd run --profile "$profile_dir" --show-contact
# In the second terminal
.build/bin/bunker stop --profile "$profile_dir"
```

The operator must obtain the reviewed release records and slot terms independently. Never paste private inputs or credentials into the arguments. These examples use unprivileged loopback listeners and the fixed public paper-index component. First choose the one allowed requester, local provider key, deployment, job and lease IDs, slot 2 or 3, and the precise Unix millisecond interval. Incoming invitations cannot change those choices. The requester must independently approve the same values. Follow the [requester steps](#reserve-a-locked-placement) for the corresponding reservation.

```sh
.build/bin/bunkerd run --profile "$profile_dir" --network research \
  --listen /ip4/127.0.0.1/tcp/0 --show-contact --invite "$requester_public" \
  --stage-provider "$provider_public" --stage-slot 3 \
  --stage-deployment "$deployment" --stage-job "$job" --stage-lease "$lease_id" \
  --stage-start-ms "$start_ms" --stage-end-ms "$end_ms" \
  --stage-storage-bytes 4194304 --stage-traffic-bytes-per-second 1048576 \
  --stage-worker-sha256 "$worker_sha256" --stage-validator-sha256 "$validator_sha256" \
  --stage-plan paper-index.yaml --stage-owner "$owner_public" \
  --stage-agent "$agent_id" --stage-generation 1 \
  --stage-release "$release_sha256" --stage-release-approval approval.hex
```

For a later generation include `--stage-genesis "$first_release_sha256" --stage-history prior.hex`. The history must contain every preceding signed approval from generation 1 in order under the same plan and owner, up to 128 records. Supply one lowercase hex envelope per line. This applies on retries as well. A staging checkpoint cannot overwrite a fork, revive a withdrawn generation, clear an activation on the same head or displace another live lease.

Record the actual listener set printed at startup. The second provider in the test uses `/ip4/127.0.0.1/udp/0/quic-v1`. A restart must use the previously assigned port if a schedule commits that address. The daemon refreshes installation checks locally while waiting, stops offering at acceptance and fetches only over an authenticated inbound connection from the requester. `provider_staged` records a successful transfer, independent validation and attachment to the private probe handler. The guest cannot start a public listener. After interruption restart with the same profile and slot. The requester can reconnect by retrying the original signed request.

## Withdraw a staged reservation

A provider may reclaim capacity after an interrupted launch if it has **never started signing** a readiness or retention claim for that exact reservation. Stop the provider cleanly first. Inspection and withdrawal are local decisions. The requester cannot cancel somebody else's reservation. Use only a profile you administer and the original signed public release and provider terms.

For slot 3, generation 1, use the same public pins as [staging](#stage-a-remote-provider). For a later generation replace the number and add `--genesis "$first_release_sha256" --history prior.hex` to both commands.

```sh
.build/bin/bunkerd inspect-staging --profile "$profile_dir" \
  --provider "$provider_public" --requester "$requester_public" \
  --deployment "$deployment" --slot 3 --lease "$lease_id" \
  --plan paper-index.yaml --owner "$owner_public" --agent "$agent_id" \
  --generation 1 --release "$release_sha256" --release-approval approval.hex
```

Check the exact receipt hash, start time in Unix milliseconds and `released` value. The read-only lookup also works when a different provider was offline and the requester never got a complete receipt list. Compare against the corresponding `receipt_sha256` from `reserve-placement` when available. Run the following only if you intend to withdraw that exact reservation.

```sh
.build/bin/bunkerd release-staging --profile "$profile_dir" \
  --provider "$provider_public" --requester "$requester_public" \
  --deployment "$deployment" --slot 3 --lease "$lease_id" \
  --plan paper-index.yaml --owner "$owner_public" --agent "$agent_id" \
  --generation 1 --release "$release_sha256" --release-approval approval.hex \
  --receipt-sha256 "$receipt_sha256"
```

A successful withdrawal preserves the public artifact and permanent lease history. The same agent and slot cannot start again at the same or an older release generation. Use fresh job and lease IDs with a later approved release. If the result is uncertain, inspect the receipt or repeat the identical command while the original lease and release are valid and before advancing the local release head. A successful retry reports `already_released`. Restarting with a withdrawn slot fails before the boot record changes. An interrupted profile still requires normal recovery.

A clock rollback, expired window, uncertain proof history or existing activation blocks withdrawal. A failed signer or lost response after the provider recorded its intent to sign can leave the reservation ineligible until expiry. Before migration 16 the provider recorded no such history. Existing reservations remain ineligible on upgrade. See [the signing rule](../protocol/public-release.md#provider-withdrawal) and [the process tests](../node/internal/provider/leases/prefetch_process_darwin_test.go).

## Retire an unactivated release

Use this only to abandon **the entire research release generation** after a failed launch. This decision is irreversible. It prevents activation even with a previously prepared schedule, including other schedules for this same release. If the owner already signed an activation, recover its exact approval instead. A lost approval response is still a possible activation.

1. Independently check the owner public key, agent ID, generation and release digest. On the [trusted owner device](#independent-plan-approval), run `bunker-authority retire-release VAULT OWNER research AGENT GENERATION RELEASE_SHA256` using the same private passphrase pipe. Keep the successful lowercase hex output as `retirement_hex`. Repeating the exact decision recovers a lost response only while this is the current head. Save the certificate before reviewing a successor. After the first retirement the shared journal requires a v3-capable authority.
2. Give only the public certificate and public release records to each operator. Each must decide independently whether to retire the local release. Stop the relevant profile cleanly. The following example uses generation 1. For a successor supply its actual generation and add `--genesis "$first_release_sha256" --history prior.hex`. Slot 1 uses the same local public key for provider and requester. The other slots require distinct keys.

```sh
.build/bin/bunkerd inspect-retirement --profile "$profile_dir" \
  --provider "$provider_public" --requester "$requester_public" \
  --deployment "$deployment" --slot "$slot" --lease "$lease_id" \
  --plan paper-index.yaml --owner "$owner_public" --agent "$agent_id" \
  --generation 1 --release "$release_sha256" --release-approval approval.hex \
  --retirement "$retirement_hex"
```

3. Compare the receipt hash to the one from the placement when available. Check the slot, lease, deployment and operator decision before applying it.

```sh
.build/bin/bunkerd retire-staging --profile "$profile_dir" \
  --provider "$provider_public" --requester "$requester_public" \
  --deployment "$deployment" --slot "$slot" --lease "$lease_id" \
  --plan paper-index.yaml --owner "$owner_public" --agent "$agent_id" \
  --generation 1 --release "$release_sha256" --release-approval approval.hex \
  --retirement "$retirement_hex" --receipt-sha256 "$receipt_sha256"
```

Success reports `retired` and `released`. The local release is revoked and one reservation is freed. Slot 1 also cancels the requester intent once. The original signed lease, evidence of proof issuance, artifact and proposal stay in the profile. Reconcile uncertainty by repeating inspection and the exact operation before expiry or advancing the local head. A successful repeat reports `already_released`. Each provider retains its obligation until its operator acts or the lease expires. Missing remote proof history, a local activation, inconsistent records, clock rollback and an interrupted profile prevent cleanup. Normal recovery comes first. See the [retirement contract](../protocol/public-release.md#release-retirement) and [three-daemon test](../node/internal/provider/leases/retire_process_darwin_test.go).

## Activate a staged provider

After the owner signs the launch schedule, stop the staging process with the CLI. For the first serving boot add `--activate-staged "$lease_id"` to the [exact recovery command](#resume-an-activated-provider) below. Select the reader invitations explicitly. The staging invitation does not carry over. Check every signed address, identity and digest before authorizing service.

The daemon checks the existing release, exact lease ID and stored signed receipt against the schedule. The schedule must have been issued at or after acceptance. The provider verifies the real bound socket, complete retained bytes and a fresh isolated search before pinning the first activation. A crash after the pin can leave an approved profile without a running service. Recover with the same schedule. A conflicting pin cannot replace the decision. There is no inbound activation method.

## Resume an activated provider

Run `make mac-routing-check` for the self-contained loopback test. The [recovery path](../node/cmd/bunkerd/provider_resume.go) operates on an **existing provider** with the correct profile, transport identity, serving authorization, signed lease, activation checkpoint, complete retained bytes and installed binaries. The [placement test](#stage-a-remote-provider) additionally covers the first two remote enrollments with real provider daemons. An empty profile or a reader checkpoint cannot become a provider through this command.

Use public records from the original activation. Set `profile_dir` to the stopped provider profile. This example assumes a single address for each of the three slots and resumes slot three. Supply every committed address in slot order with a separate `--resume-contact`. Repeat `--listen` for every local address. Only peers listed with `--invite` may connect.

```sh
.build/bin/bunkerd run --profile "$profile_dir" --network research \
  --listen "$third_address" --invite "$reader_public" \
  --resume-worker-sha256 "$worker_sha256" --resume-validator-sha256 "$validator_sha256" \
  --resume-plan paper-index.yaml --resume-owner "$owner_public" \
  --resume-agent "$agent_id" --resume-generation "$release_generation" \
  --resume-release "$release_sha256" --resume-release-approval approval.hex \
  --resume-activation "$schedule_sha256" --resume-activation-approval activation.hex \
  --resume-contact "$first_public@$first_address" \
  --resume-contact "$second_public@$second_address" \
  --resume-contact "$third_public@$third_address"
```

To serve slot one on the returning requester, use its own profile, local listener, public records and installed binary pins. Add `--resume-requester-selection "$selection_sha256"` to the command above. Keep all three contact sets in signed order. Do not combine this option with `--activate-staged`. The [journal reader](../node/internal/storage/placement_committed.go) checks the paired CLI identity, committed approval, complete schedule, receipts, clock and live local hold at startup and on each query and directory operation. No peer can supply missing history.

The daemon checks the actual bound listener against the signed commitment, validates retained bytes offline and runs a fresh local probe. It serves only the signed public directory and application for the remaining authorized window. It cannot renew the lease or fetch a missing copy at startup. Draining stops admission and releases live scheduler holds. The original signed obligation stays in SQLite until its terminal decision or expiry. Do not mix this mode with author, local invocation, probe-at-startup or outbound reader flags.
