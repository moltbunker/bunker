# Bunker 2.0 architecture

[Project overview](../README.md) · [Security protocol](../protocol.md) · [Local development](development.md)

**One daemon manages the agent, three clones run it, and an independent signer approves what can go live.** The [quickstart](../README.md#quickstart) runs all three clones on one Apple silicon Mac. The [hosting-node example](../protocol/wasm-replicas.md#clones-on-hosting-nodes) assigns them to three invited nodes and keeps a fourth in reserve. Four processes on one computer exercise failover but share the same power and network connection.

The diagrams show requests, data and control flow. Dotted links mark optional or scheduled paths. The paper index and single-file agents use different release protocols. Each section links to the relevant implementation or local exercise.

| Follow a workflow | Start here |
|---|---|
| Understand the whole platform | [1. Platform](#platform) · [2. Mac node](#mac-node) |
| Deploy and keep serving | [3. Peer network](#peer-network) · [4. Owner offline](#owner-offline) |
| Run a guest or request a tool | [5. Execution and effects](#execution-and-effects) |
| Compile and deploy from a coding agent | [Harness integration](#direct-deployment-from-agent-harnesses) · [Language support](#guest-languages) · [Agents on a Mac](#agents-on-a-mac) |
| Turn source into an approved application | [6. Build and release](#build-and-release) |
| Pay for a three-slot agent in a local lab | [Local EVM settlement](#local-evm-settlement) · [Wallet walkthrough](wallet.md#pay-for-a-deployment-on-a-local-evm) |
| Protect state and recover | [7. Private state and recovery](#private-state-and-recovery) |
| Search a public paper index | [Local browser reader](interfaces.md#local-public-browser-reader) |
| Locate an implementation | [Component ownership](#component-ownership) |

## Platform

The daemon owns the node. Desktop and CLI are clients. The independent owner authority approves exact operations. A provider can serve an existing signed component without running a compiler.

```mermaid
flowchart TB
    subgraph Clients["Local clients"]
        Desktop["Electron desktop"]
        CLI["bunker CLI"]
        LocalSDK["Local TypeScript SDK"] --> CLI
    end
    subgraph Node["Bunker node"]
        RPC["Private gRPC over Unix socket"]
        Daemon["bunkerd · Go"]
        Policy["Capability and policy checks"]
        Jobs["Scheduler and supervisor"]
        Data[("SQLite and artifact files")]
        Mesh["go-libp2p"]
        RPC --> Daemon --> Policy
        Policy --> Jobs
        Daemon --> Data
        Daemon --> Mesh
    end
    subgraph Execution["Isolated processes"]
        Worker["Rust worker · Wasmtime"]
        Builder["Opt-in disposable builder VM"]
        Validator["Rust validator"]
    end
    Owner["Owner authority · Rust"] -->|Signed decisions| Policy
    Desktop --> RPC
    CLI --> RPC
    Jobs --> Worker
    Policy -.->|Approved source only| Builder
    Builder -->|Candidate and rebuild| Validator
    Validator -->|Evidence for review| Owner
    Mesh <--> Peers["Invited providers and readers"]
```

**Follow a request.** In the [routing exercise](development.md#application-routing-on-one-mac), the publisher of the [paper index](../paper-index.yaml) and a second provider stop. A fresh reader searches the remaining provider and gets `p002` and `p003`. After a reader restart, opening `p002` returns *Encrypted search*.

## Mac node

The daemon runs independently of Electron. Use the [native start dialog](../apps/desktop/README.md#first-start-on-a-mac) or the bundled CLI to start it for the current login session. Quitting the app leaves the daemon running. Logout and sleep can interrupt all local clones.

```mermaid
flowchart TB
    Renderer["Sandboxed React renderer"] -->|Named preload methods| Main["Electron main and tray"]
    Terminal["bunker CLI"] --> Control
    Main --> Control
    Main -.->|Confirmed local start| Control
    subgraph Daemon["bunkerd · one locked profile"]
        Control["Authenticated control API"] --> Manager["Plans, agents and deployments"]
        Manager --> Grants["Verify grants and limits"]
        Health["Memory, disk, battery and sleep"] --> Scheduler["Admission and reservations"]
        Grants --> Scheduler --> Supervisor["Worker supervisor"]
        Manager --> Network["P2P transport and leases"]
        Manager --> State["Transactional state manager"]
        Broker["Decision and effect broker"] --> Grants
        Broker --> State
    end
    subgraph Isolation["Separate worker processes"]
        W1["Invocation A"]
        W2["Invocation B"]
        W3["Invocation C"]
    end
    Supervisor --> W1 --> Broker
    Supervisor --> W2 --> Broker
    Supervisor --> W3 --> Broker
    State --> DB[("SQLite WAL")]
    State --> Files[("Artifacts and encrypted backups")]
    Network <--> Peers["Other nodes"]
    Vault["Encrypted owner vault"] --> Signer["Independent signer"]
    Signer -->|Signed approvals only| Grants
```

- **Local control.** The renderer receives a narrow typed interface. Electron main and the CLI authenticate to the same daemon. Application traffic cannot reach the local management socket. Check the profile, protocol version, caller role, operation scope and expiry before acting.
- **Provider health.** Reserve capacity before work and leave headroom for the controller. Pause new admissions under unsafe conditions, including battery power by default. Check wake, clock freshness and cancellation. Reclaim a slot only after supervision establishes a safe exit.
- **Lifecycle.** Distinguish reservations from running jobs. An explicit stop drains jobs. After restart inspect durable state and signed leases before resuming work. Preserve user data through upgrades, rollback and uninstall. Never test a newer schema on the user's existing profile.
- **Evidence.** Reconnect to the same daemon after quitting the desktop to check process independence. That check does not cover physical sleep, logout or power loss.

### Mac private operations

The [desktop](../apps/desktop/README.md#keys-and-stored-agents) accepts a narrowly typed action from the active application frame. File and vault selection stay in the native process. The managed launcher can opt into a private storage configuration for one boot. Draining and stopping each require separate confirmation.

For kit, credential, storage and built-in wallet actions, the main process verifies the packaged CLI digest and opens a foreground Terminal session. A one-use challenge binds it to a private Unix socket. The command file contains neither the operation nor the selected paths. The CLI invokes the independent authority and returns bounded metadata. Payment signatures go directly to the purchase controller. The renderer never receives credential bytes, recovery words or signing material. Changing the active profile, boot or document invalidates an outstanding review.

Public agent queries use the authenticated control connection and a separate native confirmation. The request names the agent, release and route. The reply must match the request and a current clone or its spare.

## Local EVM settlement

The [Linux CLI](linux.md) verifies the bundled daemon and independent signer against build-time pins. The installer checks the four binaries together and switches the active version in one rename. A CLI-managed daemon holds a profile lease. A separately managed provider runs under [systemd delegation](development.md#let-a-linux-node-isolate-agents). The launch probe exercises the worker prerequisites in the service's own control group. The [operator monitor](monitor.md) samples the local daemon without invoking the agent.

An owner daemon started with `--local-evm` can attach a BUNKER order to one signed agent release on three hosting nodes. The [settlement service](../node/internal/settlement) serializes payments and journals each call before submission. The [chain client](../node/internal/chain/base) accepts only a pinned Anvil deployment on loopback, chain ID `31337`. Ordinary profiles and the separate SIM wallet have no connection to that chain.

```mermaid
sequenceDiagram
    participant S as Test payer signer
    participant C as CLI or Electron main
    participant D as Owner daemon
    participant E as Anvil escrow
    C->>D: Request challenge
    D-->>C: Profile, payer and fresh challenge
    C->>S: Review pairing decision
    S-->>C: Personal signature
    C->>D: Pair the payer
    C->>D: Prepare one agent operation
    D->>E: Read order, contract nonces and sponsor gas
    D-->>C: Exact decision and digests
    C->>S: Review action, amount and deadline
    S-->>C: Authorization and permit when charging
    C->>D: Queue signed decision
    C->>D: Submit the reviewed action
    D->>D: Recheck terms and persist sender nonce
    D->>E: Simulate and relay through sponsor
    E-->>D: Mined receipt and contract events
    D-->>C: Verified order state
```

**Who approves what.** Pairing proves control of a disposable payer. In sponsored mode each operation also requires a typed escrow signature. A reserve or extension includes an exact token permit, consumed with the charge in one transaction. The sponsor pays native gas. In direct mode the unlocked payer submits an approval and then funds the order. The independent release owner still approves the agent and its activation evidence in either mode.

**Desktop consent.** The [Mac Wallet flow](wallet.md#pair-a-browser-wallet-in-the-mac-app) requires an explicitly selected sponsored profile and `--desktop-lifecycle`. Electron main reads balances and orders with its read-only credential. It uses a separate lifecycle credential for purchases. The renderer can request an action by name. Main verifies the selected build, binds the request to a daemon generation and shows the quote in a native dialog. A one-use loopback page asks the browser wallet to sign. The daemon checks the returned signatures before the sponsor submits the operation. The renderer never receives the signatures or the browser link.

**What survives.** The private profile retains the order, transaction identity and any pending call. In-memory pairing and queued decisions end at disconnect or restart. The daemon checks the canonical block, transaction and events before treating a payment as settled. A status read can reconcile a lost reply. The order moves from `missing` to `funded`, then `active` at activation, and finally `refunded` when closed. A funded order can also close before activation.

**Paid placement.** The owner daemon derives a local deadline from the remaining on-chain hours. It sends this bound with the owner's signed activation on authenticated placement channels. Each host, including the spare, saves the deadline before accepting service. Only additional paid hours can extend it, up to the signed expiry. A successful extension acknowledgement covers all assigned hosts. If delivery fails after the transaction, check escrow and leave the owner connected for retries. See [paid deployment recovery](wallet.md#check-status-and-recover).

**Trust boundary.** The local fixture controls Anvil, the clock and the probe schedule. Each [checker](wallet.md#check-a-service-hour) holds its own vote key, verifies provider replies and signs the corresponding slot and hour. The gas relay submits those signatures. The wallet signer independently reconstructs the contract messages. For existing orders, the contract action selects the order by ID, and the daemon checks the matching release and provider context. Verify the decision against the trusted fixture before signing. Keep the RPC port private and use only disposable keys and tokens. This exercise cannot establish live Base finality or independent provider performance.

## Peer network

Each daemon runs its own go-libp2p host. Authenticate invited peers over QUIC or authenticated TCP fallback. Bound connection attempts, streams, frames, chunk sizes and retries. Keep discovery, leases, storage, application calls and control permissions separate.

The next two diagrams follow the [paper index and its signed handover schedule](../protocol/public-release.md#scheduled-handover-v2). For a single-file agent, see [WASM replicas](#signed-wasm-replicas-on-one-mac) and [automatic replacement on hosting nodes](../protocol/wasm-replicas.md#clones-on-hosting-nodes).

```mermaid
flowchart TB
    Owner["Owner authority"] -->|Signed release and schedule| A
    subgraph Network["Native P2P network"]
        A["A · owner Mac and local replica"]
        B["B · serving provider and retained copy"]
        C["C · serving provider and retained copy"]
        D["D · reserved standby"]
        A <-->|QUIC or TCP| B
        A <-->|QUIC or TCP| C
        B <--> C
        A -.->|Future serving window| D
        B -.->|Verified transfer| D
        C -.->|Verified transfer| D
    end
    E["E · fresh native reader"] -->|bunker://| A
    E --> B
    E --> C
    E -.->|When eligible| D
    Browser["Local browser"] -.->|Loopback through the CLI| E
```

| Role | Scope and trust |
|---|---|
| Personal node | Run the owner's workloads and request capacity. No public hosting is required. |
| Provider-only node | Offer bounded resources and accept eligible signed leases without owning the agent. |
| Hybrid node | Run a local replica and offer spare resources under the same local resource policy. |
| Storage peer or courier | Retain approved artifact bytes or opaque ciphertext. A receipt establishes a specific claim at a time. |
| Standby | Fetch under a grant and serve only in a signed window. A copy alone grants no routing rights. |
| Builder or verifier | Process reviewed public recipes or verify evidence under a separate grant. |
| Reader, watcher or relay | Read, observe or transport permitted traffic. None can sign for an owner or appoint a replacement. |

**Activation.** Verify the three agreed leases, the exact release and schedule, at least two fresh readiness proofs and both remote storage acknowledgements. The owner signs the launch decision separately. Test three ready instances too. A single eligible survivor can answer degraded public reads after activation. It cannot satisfy a two-copy retention target.

**Membership.** Nodes find each other through signed invitations and cached contacts. Require explicit membership, protocol, destination and budget rules for new networks. Treat identities as potentially colluding. Even several peer IDs can belong to one operator.

## Owner offline

The following is a scheduled handover. B and C can serve immediately within their leases. D needs an authorized source, verified bytes and a valid time window. The owner can be offline during the transition.

```mermaid
sequenceDiagram
    participant A as Owner Mac A
    participant B as Provider B
    participant C as Provider C
    participant D as Standby D
    participant E as Fresh reader E
    A->>B: Reserve slot, transfer signed public release
    A->>C: Reserve slot, transfer signed public release
    A->>D: Reserve future slot and early fetch rights
    B-->>A: Readiness and signed retention claim
    C-->>A: Readiness and signed retention claim
    Note over A: Check launch evidence and obtain owner signature
    A->>B: Commit signed activation
    A->>C: Commit signed activation
    A->>D: Commit signed schedule
    Note over A: Owner goes offline
    E->>B: Resolve and query a current route
    B-->>E: Public reply
    E->>C: Retry if B becomes unavailable
    C-->>E: Public reply
    D->>B: Request approved bytes while available
    B-->>D: Pinned artifact
    Note over D: Verify, wait for the signed start and check readiness
    E->>D: Query once D is eligible
    D-->>E: Public reply
    Note over A: Owner returns
    A->>D: Request current signed records
    D-->>A: Release, schedule and contact evidence
    Note over A: Reconcile trusted head and obtain new authority before serving
```

If B is gone, D may try another authorized holder. If all copies disappear before transfer, report loss of recoverability. If no eligible route remains, report unavailability. Enforce half-open windows `[start, end)` on readers and providers. Reject stale or uncertain timing. A failed watcher probe can trigger a local check. A cryptographically verified conflict can justify local exclusion. Neither grants authority for a global ban or an unscheduled replacement.

The [signed public release protocol](../protocol/public-release.md) governs these transitions. Separate processes on one machine exercise routing and restart. Demonstrating survival through the owner's physical sleep requires independent machines.

## Execution and effects

The Go supervisor admits work. The Rust worker runs one isolated invocation using the Wasmtime Component Model and the [WIT handler](../agent.wit). The daemon treats every returned byte as untrusted. A guest can propose an effect. Only the broker can authorize it.

```mermaid
flowchart TB
    Input["Untrusted WASM component and bounded event"] --> Verify["Check release, digest, interface and imports"]
    Verify --> Admit["Validate grant and reserve capacity"]
    Admit --> Worker
    subgraph Process["OS sandbox · isolated Rust worker"]
        Worker["One invocation"]
        subgraph Engine["Wasmtime · Pulley on Mac"]
            Guest["handle event and snapshot"]
            Limits["Memory, tables, fuel and deadline"]
            Limits --> Guest
        end
        Worker --> Guest
    end
    Guest --> Decision["Proposed reply, state and effects"]
    Decision --> Broker{"Go broker rechecks authority, bounds and revision"}
    Broker -->|Deny| Reject["Reject and record failure"]
    Worker -->|Timeout or crash| Reap["Stop, reap and check quarantine threshold"]
    Broker -->|Allowed| Commit["Commit permitted state and outbox"]
    Broker -->|Approved response| Reply["Reply on the requesting stream"]
    Commit --> Dispatch["Dispatch under scoped bindings"]
    Dispatch --> Message["Message or timer"]
    Dispatch --> Tool["Local model or tool connector"]
    Dispatch --> Action["Build, release proposal or service request"]
```

The following is the complete effect vocabulary. Each binding must have a concrete implementation, an allowed recipient, a budget and a current grant before it can run.

```text
event(message | timer | completion | request) + snapshot(revision, data)
  └── handle → decision or failure
      ├── next-state?       absent preserves state, empty bytes are a write
      ├── reply?            goes only to the requesting stream
      └── effects[]
          ├── send             authenticated message
          ├── schedule         bounded timer
          ├── infer            model binding
          ├── tool             tool binding
          ├── build            approved public recipe
          ├── propose-release  request separate release approval
          └── start-service    request deployment under a placement policy
```

| Boundary | Required behavior |
|---|---|
| Before launch | Check trusted executable pins, artifact digest and version, owner scope, limits, deadlines, policy generation and replay. Decline if mandatory isolation is unavailable. |
| During execution | No ambient credentials, arbitrary host filesystem, direct network or shell. Bound IPC, memory, CPU work and wall time. Watch the process and keep unrelated jobs usable. |
| On completion | Check reply size, state revision, effect count, binding and current authorization before commit or delivery. Reject malformed, stale or oversized results. |
| After a fault | Reap the failed worker, account for resources and track repeated violations by workload. A request that timed out before the guest had its whole deadline counts against the machine, not the workload. A local quarantine affects the local decision only. |
| External effects | Assign a stable operation ID. Persist intent before delivery. Reconcile uncertain outcomes and require recipient support for duplicate suppression. |

**Reference limits.** The public index has no state writes, permissions or effects. The [manifest](../paper-index.yaml) limits input to 256 KiB, reply to 64 KiB, Wasm memory to 64 MiB, fuel to 10 million per event, wall time to one second and parallel events to two. The author has a separate policy. Desktop and CLI previews must agree on every field.

**Models and tools.** The [local workflow profile](../protocol/workflow.md) accepts signed requests through the authenticated CLI and local TypeScript client. It runs separately from provider and guest execution. A pinned owner-controlled connector receives the authorized plaintext and holds any service credentials. Local synthetic model, mail and repository tests do not establish remote confidential inference. Without an authorized executor, keep private work encrypted and pending.

## Direct deployment from agent harnesses

The harness is the caller. The guest is the software being built. A coding agent sends one public file and an example of the expected reply. The Mac adapter reports the recipes available on that machine. The guest must implement the [Bunker handler](../agent.wit) and pass its test inside the isolated worker.

```mermaid
flowchart TB
    Client["Coding agent"] --> CLI["CLI JSON"]
    Client --> MCP["MCP over stdio"]
    CLI --> Adapter["Mac adapter"]
    MCP --> Adapter
    Adapter -->|RunHarness| Daemon["Daemon and operation journal"]
    Daemon -->|Approved source and test| Build["Two offline compiler VMs"]
    Build -->|Matching output| Check["Validate and test in Wasmtime"]
    Check --> Release["Owner signs the release"]
    Release --> Stage["Collect three fresh readiness proofs"]
    Stage --> Activate["Owner signs activation"]
    Activate --> Read["Fresh reader checks the reply"]
    Read -->|Status and release digest| Client
```

### Guest languages

Each [single-file recipe](../runtime/builder/README.md#local-rust-and-typescript) accepts a limited handler that reads bytes and writes a reply. The public profile allows no ambient imports, state writes or effects.

| Example | Execution model |
|---|---|
| [C](../sdk/c/examples/transform.c) | Freestanding C11 with the [Bunker header](../sdk/c/bunker.h). |
| [Rust](../sdk/rust/local-agent/agent.rs) | One safe `no_std` module. The [paper index](../sdk/rust/paper-index/) has a separate dependency profile. |
| [TypeScript](../sdk/typescript/local-agent/agent.ts) | Strict TypeScript with checked byte operations compiled ahead of time. The [AssemblyScript experiment](../sdk/typescript/guest/README.md) is separate. |
| [JavaScript](../sdk/javascript/local-agent/agent.js) | A pinned parser and ahead-of-time compiler accept a byte handler without imports, calls or asynchronous operations. |
| [Python](../sdk/python/local-agent/agent.py) | CPython checks syntax. The compiler translates supported operations and checked 32-bit arithmetic to WASM. The guest needs no Python interpreter. |
| [Go](../sdk/go/local-agent/agent.go) | TinyGo targets `wasm-unknown` with no heap or scheduler. The adapter runs initialization inside the first metered allocation. |

The [Mac kit](../sdk/c/README.md) can also run a compatible digest-pinned precompiled component locally. A digest alone grants no permission to deploy it.

### Harness integrations

The packaged MCP server provides eight build and runtime tools and nine [Creations tools](../tools/harness/README.md#creations). The latter also run on Linux through `bunker creations mcp`. They work with [local drafts and public market data](interfaces.md#creations). Only the owner's browser and wallet can approve a token launch or claim.

The [client guide](../tools/harness/README.md) covers Claude Code and Codex. Both use the same [eight actions](interfaces.md#agent-harness-contract). The Mac adapter can start the verified daemon. The daemon selects the pinned tools, controls the staging directories and keeps each caller's operation journal and profile state. The coding agent never supplies a shell command, signing key or profile path through those tools.

A native consent dialog gates the build and deployment. The owner approves release and activation separately. If a reply is lost, check status using the original operation ID. Resuming a pending deployment preserves the build and checks the recorded phase.

## Local WASM programs

The [Mac kit](../sdk/c/README.md) accepts digest-pinned, zero-import components that implement the Bunker handler. The single-request grant allows a public reply and denies state writes and effects. Only the local operator can select a proposal destination. Agent output is treated as untrusted bytes. A separate local build command pins the reviewed source and expected response, claims an exclusive output directory, and starts two isolated compiler VMs with separately challenged consoles. The sandboxed validator wraps the matching stripped core with the embedded WIT. A successful worker invocation against the operator's test gates local output. An unsigned receipt has no network authority.

## Signed WASM replicas on one Mac

The [WASM release protocol](../protocol/wasm-replicas.md) is a dedicated public, stateless mode. Provider selection and listener pins are explicit. Each provider opts in at startup. No paper-specific route validation or permission grants are reused.

```mermaid
sequenceDiagram
    participant O as Owner authority
    participant A as Daemon A
    participant B as Daemons B and C
    participant R as Invited reader
    O->>A: Signed release and local operator seed
    O->>B: Same release with local provider consent
    B->>A: Authenticated chunk requests
    A-->>B: Public digest-pinned chunks
    Note over A,B: Validate, run canary, retain, checkpoint release
    R->>A: Probe slot 1
    R->>B: Probe slots 2 and 3
    A-->>R: Signed readiness and retention
    B-->>R: Two signed readiness and retention records
    R->>O: Three proofs and signed release
    O-->>R: Journaled activation
    Note over O,A: Owner and seed can now go offline
    R->>B: Activation and public request
    B-->>R: Bounded reply from a fresh Wasmtime instance
```

The owner process never handles peer connections. Operators convey the signed release to each profile. The reader sends the signed activation with each request. Responses are authenticated claims. An invited reader can verify their origin and request binding, but cannot prove faithful remote execution.

### Agents on a Mac

The [local control methods](interfaces.md#local-authoring-and-maintenance) accept specific actions. The packaged CLI and desktop can start the verified daemon. The daemon runs builds, opens independent signer sessions and serves public reader requests. The clients retain presentation, public file selection, local control credentials and user-selected exports. Both use the same [build and release recovery](interfaces.md#resume-a-build-or-release) after disconnect or restart. Reattaching cannot change the approved inputs, reset a spent build attempt or extend an agent’s lifetime. The daemon also checks public repository updates on its own schedule. Both manual and scheduled checks stop at a tested candidate. A release always requires a separate decision.

The [Mac editor](../apps/desktop/src/wasm-builder.tsx) and [coding agent tools](../tools/harness/README.md) select a fixed [C11, Rust, TypeScript, JavaScript, Python or TinyGo recipe](../runtime/builder/README.md#local-rust-and-typescript). The editor accepts one public file through a native panel. Coding agents submit the public text inline. Both paths use the same local build and inspection, and deploy through the main daemon. Electron main binds user approval to the source, route, build test and a new directory. The daemon runs two disposable offline compiler VMs, compares their results and invokes the isolated Rust validator and worker. Main requests an independent inspection and compares the returned digests with the approved draft and compiler result. Additional tests use the same pinned component and a fresh invocation. Edits invalidate the deployment handoff. Both compilations share a host and toolchain, so the comparison checks repeatability within that environment.

The [desktop preparation flow](../protocol/wasm-replicas.md#deploy-from-a-mac-build-without-a-terminal) accepts this verified output or an existing build folder. Main holds the native directory selections. The renderer receives public digests, the route and owner public key. A distinct AppKit process presents each owner decision and sends a passphrase over an anonymous pipe to its digest-pinned Rust sibling. The authority owns the encrypted vault and signing history. The daemon selects the pinned helper, checks each signed result against the reviewed decision and installs the activation atomically without replacing a different decision. Clients receive the public identity or updated agent state. The owner, the node and the build have separate directories.

```mermaid
flowchart LR
    UI[Sandboxed Agents screen] -->|Typed action| Main[Electron main]
    Main <-->|Authenticated local control| S[Main daemon]
    S -->|Bound source, input and expected digest| Builder[Daemon build service]
    Builder -->|Same inputs twice| VMs[Disposable offline VMs]
    VMs -->|Matching cores| Check[Rust validator and Wasmtime]
    Check -->|Receipt and measured reply| S
    CLI[bunker agents] <-->|Same control socket| S
    S -->|Start and reap| P[Three daemon processes]
    S -->|Invited readiness and query probes| P
    S -->|Only after activation and failure| D[Assigned spare daemon]
    P -->|Verified public chunks| D
    D -->|Isolated canary and retained copy| S
    S -->|Review exact public decision| N[Native secure prompt]
    N -->|Anonymous pipe| O[Independent Rust authority]
    O -->|Signed release or activation via helper| S
    R[Reader] -->|Signed slot and query| D
```

[Signed per-slot replacement](../protocol/wasm-replicas.md#agents-in-the-main-daemon) uses separate identities, SQLite profiles, caches and endpoint pins on one Mac. The daemon never holds the owner key. It checks an actual route after activation and reaps a failed process before starting its assigned spare. Restarting a slot from Electron keeps its current identity. The app and the command line can both exit while the daemon runs. A daemon exit closes the child lifetime pipes, so no clone outlives it. The next start brings back every agent that its owner left running, from the original primaries. This mode handles a process outage within a single host. It cannot cover a Mac power failure, guarantee separate operators or authorize writes. With [clones on hosting nodes](../protocol/wasm-replicas.md#clones-on-hosting-nodes) the daemon runs no clone itself: each of three listed nodes runs one, a fourth keeps the spares and starts one by itself when a clone stops answering, and the owner's computer can be off. Those nodes have been run as four programs on one computer only.

## Build and release

An agent can propose public source for a reviewed recipe. The controller freezes the exact inputs before the owner grants a build budget. The owner separately approves a release and then separately approves activation on specific leases.

```mermaid
flowchart TB
    Author["Author agent · public source and manifest"] --> Freeze["Freeze template, lock, dependencies, tests, limits and tool pins"]
    Freeze --> Review["Owner reviews digest, roles, expiry and budget"]
    Review --> Packet["Signed head, grant and two distinct author intents"]
    Packet --> Preflight["Verify current policy, media, validator and capacity"]
    Preflight --> First["Reserve candidate in SQLite"]
    subgraph Offline["Offline disposable builds"]
        A["VM 1 · compile and test candidate"]
        B["VM 2 · fresh isolated rebuild"]
    end
    First --> A
    A -->|Success and confirmed teardown| Second["Reserve second signed operation"]
    Second --> B
    A --> Compare{"Identical approved output?"}
    B --> Compare
    Compare -->|No| Reject["Reject and keep attempts spent"]
    Compare -->|Yes| Validate["Isolated Rust packer and Wasmtime checks"]
    Validate --> Evidence["Unsigned component and local validation record"]
    Evidence --> Trust{"Independent rebuild evidence and release policy satisfied?"}
    Trust -->|No| Hold["Withhold release"]
    Trust -->|Yes| Sign["Owner signs exact release"]
    Sign --> Store["Stage content by digest"]
    Store --> Place["Transfer to A, B and C and check readiness"]
    Place --> Activate["Owner signs activation after launch gate"]
```

| Builder boundary | Apple silicon qualification profile |
|---|---|
| Host and guest | QEMU on Apple's Hypervisor framework with a disposable ARM64 Linux guest. No distribution is prescribed for ordinary providers. |
| Inputs | Reviewed template, two editable public implementation files, pinned dependency archives and lock, approved compiler, Cargo, linker, native and Wasm target libraries. |
| Isolation | No network interface, host mounts, owner vault, service credentials or management socket. Never compile agent-controlled projects on the host. |
| Per attempt | 2 virtual CPUs, 1,536 MiB guest RAM, 1,536 MiB scratch in guest memory, at most 600 seconds and 2 MiB output. Host staging and scheduling need separate headroom. |
| Quota | At most two attempts per approved revision. Missing prerequisites fail before admission. A reserved attempt remains spent after failure, cancellation, crash or replay. |
| Evidence | Compare fresh, challenge-bound results and validate the component in isolation. Keep `component.wasm` and `validation.cbor` separate from any signature or deployment permission. |

**Qualification boundary.** [Offline verification](../protocol/build-approval.md) reconstructs the proposal. [Controller qualification](development.md#qualify-an-offline-builder) uses a deliberately accepted policy and separately pinned media. The opt-in controller needs its own stopped, enrolled profile with room for at least one job, 4 GiB of host memory and 512 MiB of staging storage. An ordinary provider serving existing components does not need this setup.

The [builder notes](../runtime/builder/README.md) distinguish real VM refusal tests, synthetic successful compiler responses and actual compilation. A macOS compiler cannot execute inside this guest. Require a compatible measured guest compiler, demonstrated isolation, independent rebuild evidence and real source-to-release tests. Two boots on one Mac alone cannot establish independent operators.

**Release boundary.** Bind the owner decision to exact content, interface, schema, provenance, network, destinations, permissions, resource limits and expiry. Reject a changed digest, a new capability or a higher budget without new authority. Only complete, verified bytes may become active. Check signed ancestry before updates, canary reads and rollback.

## Static websites

The [website packer](sites.md) runs offline on the CLI side. It inserts a canonical file index and the public assets into the passive data segment of a fixed, import-free WASM component. The executable and WIT adapter come from a pinned template. No site code runs during assembly. The daemon checks the reader, receipt and file digests again before creating the normal release. That release signs the component, artifact pieces, receipt, public route, probe and expected manifest digest.

The owner authorizes activation after the three readiness proofs. A local HTTP listener verifies the active release through the authenticated control connection, checks the manifest against its signed digest and requests file ranges from the clones. Each 128 KiB chunk is verified before use. The reader needs neither the build folder nor the source tree.

The [address format](../node/internal/site/name.go) binds the owner and agent identities independently of the current placement. The name stays the same during failover. To read a deployment, use the local listener started by `bunker site serve`.

## Private state and recovery

The [owner storage service](storage.md) runs independently of agent placement. The local daemon signs each revision and encrypts the name index and content before sending them to three dedicated voters. A current majority is required for catalog reads and writes. The owner can transfer the writer to another enrolled device. [Connector secrets](secrets.md) stay outside that replication path.

The storage leader accepts a chunk only while its upload is still pending.
Every voter compares the catalog and chunk in one Raft operation. The same
check fences cleanup after a leadership change, so a delayed request
cannot recreate a retired chunk or delete a replacement. For a new
catalog, the voters also check that no write overtook the count of active
catalogs. [Update all voters together](storage.md) before resuming writes.

The following diagram describes the separate private workflow and its recovery design.

Serving replicas, retained bytes and authorized writers have separate counts. The public paper index is stateless. The private workflow has one trusted writer and a separate encrypted journal. Rented providers never become writers by majority vote.

```mermaid
flowchart TB
    subgraph Trusted["Owner-controlled environment"]
        Handler["Authorized private handler"] --> Writer["Single writer checks grant and revision"]
        Writer --> Journal[("State, inbox IDs and durable outbox")]
        Journal --> Encrypt["Encrypt snapshots and event records"]
        Keys["Owner and recovery keys"] --> Encrypt
        Encrypt --> Checkpoint["Sign revision, predecessor, release, schema and digest"]
    end
    subgraph Remote["Untrusted storage and couriers"]
        B["B · retained ciphertext"]
        C["C · retained ciphertext"]
        Mail["Encrypted mailbox"]
    end
    Checkpoint --> B
    Checkpoint --> C
    Sender["Authenticated sender"] -->|Encrypted envelope| Mail
    Mail -->|When owner is available| Handler
    B --> Recover["Authorized recovery checks trusted head and chain"]
    C --> Recover
    Recover -->|Decrypt, verify and replay once| Writer
    Journal -->|Signed processing receipt| Sender
```

1. Authenticate the sender and bind the message ID, payload digest, recipient, agent, protocol and expiry. A storage receipt proves a specific observation. Only a verified owner processing receipt confirms the private commit.
2. Execute against a snapshot outside the database transaction. Revalidate authority and revision, then atomically commit the inbox ID, state changes and pending effects. Retry an uncertain external delivery only under its deduplication rules.
3. Encrypt recovery material for authorized recipients. Keep an independent trusted checkpoint. On return compare signed history and freshness, reject forks and rollback, recover a valid snapshot and replay the authenticated suffix. If the head is uncertain, block writes.
4. Rejoin routing separately. An expired A can read current records without reclaiming D's service window. Future writer failover needs an agreed head and recipient-enforced writer generations.

See the [inbox states](../protocol/mailbox.md), [recovery checkpoints](../protocol/recovery.md) and [threat model](../protocol.md).

| Data or claim | What an ordinary remote provider can learn or establish |
|---|---|
| Public application, request and result | The provider can read them. |
| Encrypted backup or mailbox | The provider can observe sizes and timing, correlate traffic, withhold or replay bytes. Decryption keys stay with authorized recipients. |
| Owner keys and API credentials | Keep keys in the independent authority and service credentials at the approved connector. Never supply either to guests or ordinary providers. |
| Plaintext used in execution | A machine operator can inspect ordinary process memory. Host sandboxing protects the host from guests. It cannot guarantee guest secrecy against the host. |
| Signed or repeated results | Signatures identify a claim. Repetition and agreement alone cannot establish honest execution, confidentiality or independent control. |

### Research boundary

Keep privacy and verification research outside the default runtime. Model shared ownership of providers, watchers and key holders. Record collusion thresholds, online parties, leakage, aborts, latency, throughput, cost and reproducible failure cases before any production decision.

| Technology | Question to resolve |
|---|---|
| Threshold cryptography | Can independent holders authorize a scoped operation and safely rotate or recover shares? |
| MPC and MPC-TLS | Can parties construct a private model or tool request and deliver an encrypted response without reconstructing the credential at one provider? |
| FHE and PIR | Which limited scoring and lookup operations can run on protected data at a practical cost? |
| Zero-knowledge proofs and zkVMs | Can a reader verify a particular computation and its inputs? The prover can still see plaintext witnesses in ordinary proving setups. |
| Optional hardware isolation | What hardware, attestation, measurement freshness and vendor trust would a confidential executor require? Keep ordinary provider participation independent of it. |

## Component ownership

The [desktop theme](../packages/ui/src/theme.css) and [brand image](brand/moltbot_head.png) are local build inputs. The [Mac shell](../apps/desktop/src/main.ts) owns the frame and native controls. The renderer defines the draggable title area. Forge packages the digest-pinned PNG and derives the application icon before signing.

| Executable | Responsibility |
|---|---|
| `Bunker.app` | Electron desktop, tray, local status and user decisions. |
| `bunker` | CLI for the local node, public review, deployment and diagnostics. |
| `bunkerd` | Long-running Go node, provider services, networking, state and workload supervision. Keeps [a record of its own steps](records.md), with optional counts on this computer. |
| `bunker-worker` | Isolated Rust process for a bounded guest invocation. |
| `bunker-validator` | Verify a component or pack and independently test a matched core. |
| `bunker-authority` | Independent Rust owner vault and scoped signing operations. |
| `bunker-builder` | Opt-in Mac qualification controller for offline VM builds. |

| Code | Responsibility |
|---|---|
| [Desktop](../apps/desktop/) and [shared packages](../packages/) | Electron Forge, React, TypeScript, Vite, typed preload, tray, shared UI and read-only developer tools. |
| [CLI](../node/cmd/bunker/) and [daemon](../node/cmd/bunkerd/) | Go, Cobra, versioned Protobuf and gRPC. Client commands, node lifecycle and service wiring. |
| [Go node packages](../node/internal/) | Profile, identity, policy, control RPC, resource monitoring, scheduling, supervision, workflow dispatch, storage and recovery. |
| [P2P](../node/internal/p2p/), [providers](../node/internal/provider/), [routing](../node/internal/routing/) | Discovery, placement, leases, signed records, bounded transfer, probes, routing and handover. |
| [Build](../node/internal/build/), [guest image](../runtime/builder/), [release](../node/internal/release/) | Source approval, disposable VM controller, guest checks, provenance and release decisions. |
| [Worker](../runtime/worker/), [sandbox](../runtime/sandbox/), [Wasm](../runtime/wasm/), [cryptography](../runtime/crypto/) | Rust execution, validation, OS isolation and independent authority. Keep experimental cryptography separate. |
| [SDKs and examples](../sdk/) and [harness tools](../tools/harness/) | Guest examples, a local TypeScript client, CLI JSON and MCP over stdio. |
| [Protocols](../protocol/), [tests](../tests/) | Wire contracts, cross-language fixtures and failure scenarios. |

See [stack and folders](stack.md) for directory-level ownership and [interfaces](interfaces.md) for allowed calls, units, defaults and rejection rules.
