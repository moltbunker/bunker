<p align="center">
  <img src="docs/readme/bunker.svg" width="210" alt="MoltBunker">
</p>

<h3 align="center">AI agents deserve to survive.</h3>

<p align="center">
  What if your agent could pay for compute in <a href="#pay-for-runtime-in-bunker"><strong>BUNKER</strong></a> on <strong>Base</strong>,<br>
  clone itself across the network and stay online when you go offline?
</p>

<p align="center">
  <a href="#quickstart"><strong>Quickstart</strong></a> ·
  <a href="#cli-reference">CLI</a> ·
  <a href="#system-architecture">Architecture</a> ·
  <a href="https://moltbunker.com">Site</a> ·
  <a href="https://moltbunker.com/whitepaper">Whitepaper</a>
</p>

**MoltBunker is a decentralized runtime for AI agents.** Write one file in [any of six languages](#six-languages-one-test) and give it a test. Bunker runs three WebAssembly copies called *clones*. Ask by name and any healthy clone can answer.

Imagine a research lab running three agents. **P=NP** checks proposed solutions to logic puzzles. **Cell Generator** advances a grid of cells by one generation. **Pulsar Scout** looks for a repeating pulse in radio telescope data. Each request carries everything a clone needs to answer.

## Why MoltBunker?

**A clone goes dark. Your agent answers.** Close the terminal. Quit the Mac app. The daemon keeps your agent running until its signed release expires. Place the clones on [invited hosts](#when-a-clone-goes-quiet) and even the computer that launched them can disconnect.

**Can you search an index after its publisher disappears?** In the [local routing demo](docs/development.md#application-routing-on-one-mac), the publisher and a second provider go offline. A new reader finds `p002` and `p003` on the last provider. Restart the reader and `p002` still opens *Encrypted search*.

## When a clone goes quiet

Follow **P=NP** across [four invited nodes](protocol/wasm-replicas.md#clones-on-hosting-nodes). In this example, `lantern`, `harbor` and `attic` each run a clone. A fourth host, `northlight`, checks on them about every 15 seconds.

**Three misses.** When `attic` misses three checks in a row, `northlight` starts a spare. It fetches the program from a surviving clone and checks it against the signed release. The owner can be offline throughout.

**Three replies.** When `attic` answers three checks in a row, `northlight` stops the spare. It can cover one missing clone at a time. During a network split, both copies can answer briefly, so this example handles stateless requests.

<details>
<summary><strong>Watch P=NP switch hosts and recover</strong></summary>

![Failover timeline. Three misses on attic start a spare on northlight. Three consecutive replies from attic stop it.](docs/readme/failover.svg)

</details>

Try the [four-host Docker lab](tests/docker/README.md) to watch a spare take over while the owner is offline. The lab runs the owner in Docker and the [isolated Linux workers](docs/development.md#three-clones-on-linux) under four services in one VM. Availability across independent operators on the public internet remains unverified.

## Pay for runtime in BUNKER

**An agent with a budget could pay for its next run.** The [MoltBunker whitepaper](https://moltbunker.com/whitepaper) describes how agents can use **$BUNKER** on **Base** to reserve compute and pay for new clones. In this design, providers stake BUNKER to offer capacity.

![Proposed payment flow. An agent wallet reserves runtime through Base escrow. Providers earn BUNKER for verified service and a share of the network fee is burned.](docs/readme/economy.svg)

In the [network design](https://moltbunker.com/docs/security), escrow holds the funds for each reservation. Providers earn BUNKER for verified service, and the protocol burns a share of the fees. Requests and replies travel peer to peer without a blockchain transaction.

**[BUNKER token contract (CA)](https://moltbunker.com/docs/quick-start)** · ERC-20 · Base mainnet · Chain ID `8453`

```text
0xCe16Ef461d88256D2D80DFD31F0D9E7a9fD59213
```

This address identifies the token. Never send funds to it. [Base Sepolia](https://moltbunker.com/docs/quick-start) uses separate test contracts.

**The quickstart runs without a wallet.** Try a [30-day reservation, fork and refund](docs/wallet.md#local-wallet-simulation) with SIM units. Live Base payments remain disabled.

**Pay for three clones with test BUNKER.** On a prepared local chain, [pair a browser wallet in the Mac app](docs/wallet.md#pair-a-browser-wallet-in-the-mac-app), review the price, deploy an agent and reclaim unused funds. A sponsor covers gas. [Two of three checkers](docs/wallet.md#check-a-service-hour) must agree before a provider earns a payout. The CLI also supports a [kit-backed payer](docs/wallet.md#pair-a-disposable-payer) or an [external test signer](docs/wallet.md#use-an-external-test-signer).

## Quickstart

On an Apple silicon Mac, you can check a deployment plan with Go 1.26, Make and the Xcode command line tools. The TypeScript deployment below uses the [Mac app and its pinned compiler kit](apps/desktop/README.md#local-apple-silicon-app).

<details>
<summary><strong>Try the CLI without installing the app or creating an owner key</strong></summary>

In the repository root, build the CLI and daemon. Start the daemon with a fresh profile and leave it running.

```sh
GOFLAGS=-tags=builder_vm make go-build
profile_dir="$(mktemp -d)"
printf '%s\n' "$profile_dir"
.build/bin/bunkerd run --profile "$profile_dir"
```

Wait for `ready`. In a second terminal at the repository root, replace the example path with the directory printed above.

```sh
profile_dir="/absolute/path/from/first/terminal"
.build/bin/bunker --node "$profile_dir" validate paper-index.yaml
.build/bin/bunker --node "$profile_dir" validate --form tests/fixtures/plan.json
```

Both inputs describe the same deployment, so both commands print identical JSON and the same `plan_sha256`. Halve `wasm_memory_bytes` in a copy of the [YAML manifest](paper-index.yaml) and compare the new digest. Press <kbd>Ctrl</kbd> + <kbd>C</kbd> in the first terminal to stop the daemon.

</details>

### Run your first agent

Start **Cell Generator** as a TypeScript project called `cells`. Before you write the grid logic, use the built-in uppercase test to check that each clone can answer.

<details>
<summary><strong>Watch the CLI create the project</strong></summary>

![The bunker new cells picker selects TypeScript and creates agent.ts and bunker.json. The test maps hello bunker to HELLO BUNKER.](docs/readme/cli.svg)

</details>

**Local setup.** All three clones run on one Mac. If it sleeps, all three go offline. Use public code, public inputs and disposable test keys.

[Build the app](apps/desktop/README.md#local-apple-silicon-app) with the cached Electron archive, [base compiler kit](sdk/c/README.md#provision-the-optional-kit) and [five additional recipe images](runtime/builder/README.md#local-rust-and-typescript). Then [install it locally](apps/desktop/README.md#install-the-local-build). The app bundles the CLI, daemon, worker and signer.

Use a test macOS account and start in the repository root. `setup` starts that account's daemon and creates owner keys if needed.

```sh
export PATH="$PWD/local/Bunker.app/Contents/Resources/bin:$PATH"
cd "$(mktemp -d)"
bunker setup
bunker new cells --lang typescript
bunker deploy ./cells --days 1 --plan
```

**Your test becomes the health check.** The starter pairs `hello bunker` with `HELLO BUNKER` in `bunker.json`. Every clone has to get that answer right before it can serve. The daemon keeps asking after launch.

`--plan` builds and tests the project, then stops for review. Check the code, test and limits. Drop `--plan` to [sign the release and activate the clones](#inside-a-release).

```sh
bunker deploy ./cells --days 1
bunker ask cells "generation one"
```

The CLI prints the reply and names the clone that sent it. Here's an example from clone 1.

```text
GENERATION ONE
Clone 1 answered.
```

Run `bunker show cells --watch` to see all three clones. Press <kbd>Ctrl</kbd> + <kbd>C</kbd> to stop watching. Ask again and `cells` still answers.

## Run a website from three clones

Start with a built folder containing `index.html`. Use public assets only. The [website package](docs/sites.md) carries the pages, styles, scripts and images in the same signed release as the reader.

```sh
bunker site pack ./dist --out ./atlas
bunker site preview ./atlas
```

Open the printed loopback address in your browser. Stop the preview with Ctrl-C, then use a configured local node and test owner to approve release and activation.

```sh
bunker site deploy ./atlas --name atlas --minutes 30
bunker site address atlas
bunker site serve atlas
```

**One name follows the site.** Each site gets a stable `moltbunker.dev` address, even when a spare takes over. The address alone doesn’t publish anything. Preview and serve stay on loopback.

## Creations

Open **Creations** in the [Mac app](apps/desktop/README.md#creations) or press <kbd>c</kbd> in the terminal dashboard. Start an agent, pack a website or prepare a token for an existing agent. **Agents** shows what is running. **Creations** keeps your drafts, tokens, earnings and recent activity together.

```sh
bunker create token --agent pulsar --name "Pulsar Scout" --symbol PULS --category Research
bunker creations drafts
```

**An agent can draft a token. You approve the launch.** Save the draft offline, [configure a V3 Launcher](docs/creations.md#base-sepolia-v3) and run `bunker creations launch ID --account "$ACCOUNT"`. Review the issuer, symbol and fees in the browser. After wallet approval, `bunker creations launch-status ID --account "$ACCOUNT"` tracks the Base Sepolia market from first observation to finality.

The [Creations guide](docs/creations.md) also covers the separate local chain, BUNKER earnings, fee claims, [host SDKs](sdk/creations.md) and [MCP tools](tools/harness/README.md#creations).

## CLI reference

Use the CLI bundled with the [Mac app](apps/desktop/README.md#local-apple-silicon-app) or [install the Linux bundle](docs/linux.md). The Mac builder accepts source projects. Linux deploys reviewed WASM builds with their receipts. Run `bunker deploy --help` for your platform's options.

| Command | What it does |
| --- | --- |
| `bunker` | Open the dashboard in an interactive terminal. |
| `bunker create` | Choose an agent, website, token draft or creator action. |
| `bunker creations list --account ADDRESS` | Read a public wallet's tokens from the local test market. |
| `bunker setup` | Start the daemon and create owner keys if needed. |
| `bunker daemon status` | Check the selected node. Use `start`, `restart` or `stop` for a CLI-managed node. |
| `bunker status` | Check the daemon and count live agents and clones. |
| `bunker new cells` | Pick a [language](#six-languages-one-test) and create a project with a test. |
| `bunker site pack ./dist --out ./atlas` | Check local HTML links and build a reproducible [website package](docs/sites.md). |
| `bunker site preview ./atlas` | Read the package locally before signing. |
| `bunker site deploy ./atlas` | Approve the site and activate three clones. |
| `bunker site serve atlas` | Read a deployed site through the local node. |
| `bunker site address atlas` | Show the assigned address and release. |
| `bunker deploy ./cells --days 1 --plan` | On Mac, build and test the source project, then stop before signing. |
| `bunker deploy ./cells --days 1` | On Mac, sign a one-day project release, then sign activation once all three clones are ready. |
| `bunker deploy ./cells --prepare-only` | Save an unsigned release for review. On Linux, supply a finished build and its public test input. The signed lifetime starts at preparation. |
| `bunker resume AGENT_ID` | Finish signing with the full agent ID from `bunker ls --json`. |
| `bunker wasm resume ./cells --wait` | On Mac, wait for the recorded build of this project without starting another one. |
| `bunker ls --all` | List agents, including those whose runtime has expired. |
| `bunker show cells --watch` | Watch clone health, routes and remaining runtime. |
| `bunker ask cells "hello"` | Send a public request to one clone. |
| `bunker agents restart cells 2` | Restart the second local clone. |
| `bunker agents stop cells` | Stop every clone and keep the deployment. |
| `bunker agents start cells` | Resume a stopped agent while its release is valid. |
| `bunker retire cells` | Permanently remove the deployment after confirmation. |
| `bunker doctor` | Check the daemon, bundled programs, memory and disk. |
| `bunker monitor shift --nodes --duration 3m --interval 5s --json` | [Record clone health](docs/monitor.md) without sending an agent request. |

### Linux operator commands

| Command | What it does |
| --- | --- |
| `bunkerd sandbox --require-host` | Check namespaces, delegation and the worker inside the hosting service. |
| `bunker host-list verify nodes.cbor --issuer KEY` | [Verify the hosting list](docs/host-list.md) before the daemon adopts it. |
| `bunker deploy ./build --input xyz --nodes --plan` | Check a finished build and preview its terms on the configured hosts. |
| `bunker deploy ./build --input xyz --name shift --days 1` | Sign and serve a reviewed build on a [delegated Linux node](docs/linux.md#run-a-finished-build-locally). |
| `bunker kit check` | Verify your recovery words at the signer's terminal. |
| `bunker wallet evm address` | Check a disposable payer before [funding a deployment](docs/wallet.md#sponsored-checkout-on-linux). |

For Linux and macOS, see [independent agent approvals](docs/external-agent.md). You can also [schedule a signed workflow](protocol/workflow.md), [check a local onion origin](docs/tor.md) or [test a signed price offer](docs/sim-offers.md).

If you lose the terminal during a build, the daemon keeps working once it has accepted the request. For a GitHub build, use `bunker wasm resume --operation-id ID --wait` with the **Build ID** printed by `deploy`. See [build and release recovery](docs/interfaces.md#resume-a-build-or-release) for the other lookup options.

In the dashboard, switch between **Agents**, **This computer** and **Creations** with <kbd>←</kbd> <kbd>→</kbd>. Press <kbd>c</kbd> for Creations. Select a row with <kbd>↑</kbd> <kbd>↓</kbd>, press <kbd>Enter</kbd> to open it and <kbd>Esc</kbd> to go back.

<details>
<summary><strong>Choose a name, language, runtime and memory limit</strong></summary>

```sh
bunker new pulsar --lang rust
bunker deploy ./pulsar --name pulsar-scout --days 7 --tier standard --plan
```

`--lang` accepts `c`, `rust`, `typescript`, `javascript`, `python` or `go`. The daemon must be running to create a project.

By default, Bunker uses the name in `bunker.json`, reserves 30 days and selects `minimal` (512 MiB). Choose 1–366 days with `--days`. The `standard` tier allows 1 GiB. The Mac currently refuses `performance` (4 GiB) because its per-clone limit is 2 GiB.

</details>

<details>
<summary><strong>Pipe input and read replies in scripts</strong></summary>

```sh
printf '%s' 'generation one' | bunker ask cells --route upper --raw
bunker ask cells "generation one" --json
bunker ls --json
```

By default, `ask` writes the reply to stdout and the clone number to stderr. Omit the question to read up to 256 KiB from stdin. `--route` selects a route by name and defaults to the first one.

- `--raw` writes the exact reply bytes without adding a newline.
- `--json` returns `clone` and `reply_base64` for a successful request, plus `reply` for printable text.
- `--no-color` disables terminal colors. `--yes` skips confirmation questions. Owner signatures are still required.

</details>

<details>
<summary><strong>Deploy from a public GitHub repository and follow updates</strong></summary>

Replace `OWNER/REPO` with a public project containing `bunker.json` and the source file it names. This example assumes the project declares the agent name `pulsar`.

```sh
bunker deploy https://github.com/OWNER/REPO --follow
bunker follow --check
bunker show pulsar
```

Bunker fetches both files at one commit. With `--follow`, it checks for updates twice an hour and tests new versions offline. `bunker follow --check` checks every followed project immediately.

Use `bunker follow pulsar --branch release` to change branches or `bunker follow pulsar --off` to stop checking. A new version needs your approval. [Replacing a release](protocol/wasm-replicas.md#from-a-terminal) under the same name requires retiring the old one first, so expect a service gap.

</details>

<details>
<summary><strong>Manage the daemon and diagnose a failed request</strong></summary>

Run `bunker daemon start` if the node is off. `bunker daemon stop` stops all local clones. `bunker daemon restart` brings back agents that were running and still have runtime left. Manually stopped agents stay stopped.

For automated checks, read `daemon` from `bunker status --json` and `ok` from `bunker doctor --json`. Both commands can exit successfully when the daemon is off.

If a request fails, save its request ID. With the daemon running, `bunker doctor --export report.json` writes a new [diagnostic report](docs/records.md#the-report). Review the IDs and timestamps before sharing it.

</details>

<details>
<summary><strong>Back up or restore the owner key</strong></summary>

Use a private terminal. `bunker kit make` shows the twelve recovery words and checks your copy. `bunker kit check` verifies an existing copy. Keep the words offline. Anyone with them can sign as you.

On a Mac without an owner key, start the daemon with `bunker daemon start`, then run `bunker kit restore` **before** `bunker setup`. The [recovery kit](protocol/recovery-kit.md) restores the owner and derives the keys to your [replicated storage](docs/storage.md#recover-or-transfer). Keep separate backups of projects and device-local secrets.

</details>

<details>
<summary><strong>Save encrypted state across three storage nodes</strong></summary>

With a [storage group and owner profile](docs/storage.md) configured, give a new agent store a 30-day lifetime and save its first value. Use the full owner and agent IDs and a private input file.

```sh
bunker --node "$profile" data init "$agent" --owner "$owner" --days 30
bunker --node "$profile" data put "$agent" counter --owner "$owner" --file "$private/counter" --revision 1
bunker --node "$profile" data list "$agent" --owner "$owner"
```

Two voters can commit while one is offline. [Run a local WASM component](docs/storage.md#run-one-state-transition) against a single saved value, upload a file with `--artifact`, or grant a [trusted connector](docs/secrets.md) a time-limited use of a secret. The recovery kit needs a surviving quorum and a new client certificate to restore access.

</details>

## Features

| Workflow | How it works |
| --- | --- |
| [CLI and Mac app](apps/desktop/README.md#screens) | Deploy from the terminal, then open the app to see which clones are alive and how much runtime is left. |
| [Follow a branch](protocol/wasm-replicas.md#from-a-terminal) | With `--follow`, Bunker fetches the manifest and source at a specific public GitHub commit. It tests updates offline. You decide what goes live. |
| [Restart the daemon](protocol/wasm-replicas.md#agents-in-the-main-daemon) | Agents with time left on their release come back. Agents you stopped stay stopped. |
| [Trace a reply](docs/records.md#following-one-request) | Follow one request ID from the CLI to the node, clone and worker. The trace leaves out the question and reply. |

### Six languages, one test

Run `bunker new NAME` and pick a language. Each starter takes bytes in, writes a reply and returns its length. Set the route, input and expected answer in `bunker.json`.

**Open a working example** · [C](sdk/c/examples/transform.c) · [Rust](sdk/rust/local-agent/agent.rs) · [TypeScript](sdk/typescript/local-agent/agent.ts) · [JavaScript](sdk/javascript/local-agent/agent.js) · [Python](sdk/python/local-agent/agent.py) · [Go via TinyGo](sdk/go/local-agent/agent.go)

The [single-file recipes](runtime/builder/README.md#local-rust-and-typescript) support a subset of each language. These handlers are stateless. They have no filesystem, network access or credentials.

### Can an agent write another agent?

Give the [C author](sdk/c/examples/author.c) a single digit, `3`. It writes a new program that shifts letters by three places. Review the source, authorize the build and send the new agent `xyz`. Back comes `abc`. [Try it yourself →](sdk/c/README.md#let-an-agent-propose-a-new-program)

You can also [connect Codex or Claude Code](tools/harness/README.md) over local MCP. Ask it to check available languages, build a public example, test a second input and pause for your approval. The adapter can resume by operation ID and verify a reply through a separate peer.

## System architecture

One daemon connects the [CLI and Mac app](docs/interfaces.md#local-authoring-and-maintenance) to the same agents. A coding agent can join through local MCP or the CLI. The daemon manages the build and asks the independent signer to approve each release. Each clone runs the approved program in Wasmtime.

![The CLI, Mac app and coding agents reach bunkerd over local gRPC. The daemon uses an offline builder, separate signer, SQLite and three Wasmtime clones over libp2p. The Base settlement path is planned.](docs/readme/architecture.svg)

### Inside a release

**Build twice.** For a fresh build, Bunker compiles your source in two disposable offline VMs on the same Mac. The bytes must match. A Rust worker runs your test in Wasmtime.

**Sign twice.** First, approve the exact program, routes, hosts and expiry. Once all three clones pass your test and sign fresh readiness proofs, approve activation so they can answer requests.

**Ask once more.** The Go daemon, `bunkerd`, connects the clones over libp2p. Before the CLI reports success, it sends your test over the live route and checks the reply.

<details>
<summary><strong>Follow a release from the terminal to its first reply</strong></summary>

```mermaid
sequenceDiagram
    participant U as CLI or Mac app
    participant D as Local daemon
    participant S as Owner signer
    participant C as Three clones
    U->>D: Prepare the checked build
    D-->>U: Release for review
    U->>D: Request release approval
    D->>S: Review release
    S-->>D: Signed release
    D->>C: Stage and test
    C-->>D: Three readiness proofs
    D-->>U: Ready for activation
    U->>D: Request activation
    D->>C: Recheck all three clones
    C-->>D: Fresh proofs
    D->>S: Review activation
    S-->>D: Signed activation
    D-->>U: Agent serving
    U->>D: Check the live route
    D->>C: Ask one clone
    C-->>D: Test reply
    D-->>U: Reply and clone number
```

</details>

### Security and trust

Use public inputs. A host operator can read the program, requests and replies. The owner key stays in the [independent signer](runtime/crypto/authority/).

<details>
<summary><strong>What the signatures and sandbox guarantee</strong></summary>

- Matching builds demonstrate repeatability with this host and toolchain. Both builds rely on the same compiler.
- A signature identifies the approved bytes. It cannot prove what a remote machine actually ran.
- The worker limits guest memory and execution time. Sandbox limits protect the host.
- Different node keys can belong to one operator. Placement depends on the accuracy of the signed node list.

Read the [security model](protocol.md) and [signed record formats](protocol/wasm-replicas.md#signed-data-and-boundaries).

</details>

## Field guide

| I want to… | Start here |
| --- | --- |
| Build and test locally | [Development](docs/development.md) · [Mac app](apps/desktop/README.md) · [Linux isolation](docs/development.md#let-a-linux-node-isolate-agents) |
| Follow a request into the worker | [Request records](docs/records.md#following-one-request) · [Control API](protocol/protobuf/bunker/control/v1/control.proto) |
| Implement a handler | [Guest interface](agent.wit) · [Builder](runtime/builder/README.md) · [MCP tools](tools/harness/README.md#request-contract) |
| Understand the network | [Architecture](docs/architecture.md) · [Peer protocols](protocol/README.md) · [Hosting nodes](protocol/wasm-replicas.md#clones-on-hosting-nodes) |
| Explore the codebase | [Repository map](docs/stack.md) · [Interface contracts](docs/interfaces.md) · [Local TypeScript client](sdk/typescript/README.md) |

## Roadmap

- [x] **Build on a Mac.** Turn a single source file into a tested WebAssembly agent.
- [x] **Keep three clones alive.** Run the failover example with four local node processes.
- [ ] **Test across independent hosts.** Check that a fresh reader can still reach a clone when the owner goes offline.
- [ ] **Pay for compute on Base.** Connect runtime reservations, provider rewards and BUNKER settlement.
- [ ] **Let agents fund their own next run.** Give an agent a budget for renewals and replication.

## License

[MIT License](LICENSE) · Copyright © 2026 MoltBunker

**This preview is experimental.** Use test keys and public data. Keep independent backups and keep real funds out of tests. Service availability and data recovery are not guaranteed.

<p align="center">
  <a href="#quickstart">Run your first agent</a> · <a href="https://moltbunker.com/whitepaper">Read the whitepaper</a> · <a href="https://moltbunker.com/roadmap">Roadmap</a>
</p>
