# Stack, processes and folder ownership

[Overview](../README.md) · [Interface contracts](interfaces.md)

## Local installation

The [Apple silicon app](../apps/desktop/README.md#local-apple-silicon-app) bundles the `bunker` CLI, `bunkerd` daemon, worker, validator and owner authority. The [Linux setup](development.md#three-clones-on-linux) runs the daemon and a pinned worker under delegated control groups. The Mac handles builds and deployment.

| Component | Selected stack | Owns |
|---|---|---|
| Desktop | Electron, Electron Forge, TypeScript, React, Vite | Bundled renderer, named preload calls, native menus, tray, notifications and local RPC client |
| Desktop UI | pnpm, TypeScript, shared hooks and schemas, Monaco Editor, xterm.js | Status views, forms and a [developer console](../apps/desktop/README.md#developer-console) with syntax highlighting and read-only output |
| Node | Go, Cobra, gRPC and Protobuf, [go-libp2p](https://pkg.go.dev/github.com/libp2p/go-libp2p) | Local management, QUIC or authenticated TCP, relay, scheduling, leases, policy and supervision |
| Worker | Rust, Wasmtime Component Model, WIT | One isolated invocation, strict imports, memory and table limits, fuel and deadlines |
| [Guest languages](architecture.md#guest-languages) | C, Rust, TypeScript, JavaScript, Python and Go via TinyGo | Offline single-file recipes, WASM validation and a test in the isolated worker |
| [Agent harnesses](architecture.md#harness-integrations) | CLI JSON and local MCP over stdio | Build, test, deploy and query a public agent through a Mac adapter |
| [TypeScript client](../sdk/typescript/README.md) | Node.js and the local CLI | Preview plans, register signed approvals and inspect deployments |
| Private authority | Separate Rust signer on an authorized device with an encrypted keystore | Dedicated identities, operational keys, recovery and policy approval. Never ship root keys to a worker |
| State | SQLite with WAL and content-addressed files | Node metadata, local artifacts and encrypted backups |
| Observability | [Local records](records.md) and optional counts | Follow a request through a node, clone and worker without recording its input or reply |

## Folder map

```text
./
├── README.md                 introduction and navigation
├── protocol.md               security and distributed behavior
├── agent.wit                 current guest interface source (0.2 is in protocol/wit/)
├── paper-index.yaml          proposed deployment input
├── apps/desktop/             Electron main, preload and React renderer
├── packages/
│   ├── ui/                   reusable presentation components
│   ├── hooks/                view models over typed client interfaces
│   └── schemas/              validation and form adapters
├── node/
│   ├── cmd/
│   │   ├── bunkerd/          Go daemon composition and lifecycle
│   │   └── bunker/           Go CLI
│   └── internal/             node implementation and platform adapters
├── runtime/
│   ├── worker/               Rust process and private transport
│   ├── builder/guest/        optional offline compiler VM init, separate from the Mac runtime
│   ├── sandbox/              operating system restrictions
│   ├── wasm/                 Wasmtime, bindings, limits and caches
│   └── crypto/               owner authority
├── sdk/
│   ├── c/                    C header, adapter and examples
│   ├── go/                   TinyGo handler
│   ├── javascript/           JavaScript handler
│   ├── python/               Python handler
│   ├── rust/                 Rust SDK, handlers and paper index
│   └── typescript/           local CLI client and guest examples
├── protocol/
│   ├── protobuf/             local control and distinct worker schemas
│   └── wit/                  versioned guest interface
├── tools/harness/            coding agent examples and checks
├── tests/                    fixtures, desktop, browser, builder and Linux checks
└── docs/                     guides and architecture diagrams
```

The [root WIT contract](../agent.wit) defines the guest interface. The [paper index](../sdk/rust/paper-index/) implements a reference guest. Use its [sample manifest](../paper-index.yaml) to [compare YAML and JSON plans](development.md#preview-a-public-plan).

### Go package responsibilities

The [CLI](../node/cmd/bunker/) and [daemon](../node/cmd/bunkerd/) use the following packages under `node/internal/`.

| Packages | Responsibility |
|---|---|
| `agentstore`, `storageauth`, `replicastore`, `secretstore` | Verify [storage grants](../protocol/agent-data.md), encrypt [agent state](storage.md), replicate ciphertext with Raft and bbolt, and authorize [device-local connector credentials](secrets.md) |
| `api`, `rpc` | Authenticate local callers, validate request size, fan out bounded status streams and support reconnect |
| `identity`, `policy` | Verify principals, signatures, grants, revocation and budgets. Request signing through a distinct authority boundary |
| `workflow` | Verify [signed local calls](../protocol/workflow.md), resolve pinned recipients and coordinate encrypted journal updates through `storage` and `policy` |
| `build`, `buildinput`, `build/vmimage` | Bind public inputs to an authorized recipe, reserve attempts, prepare an immutable VM archive and bound its response |
| `p2p`, `discovery` | Own one transport host, peer limits, offers, relay reservations and discovery |
| `scheduler`, `provider` | Match workloads to offers, reserve resources and drain jobs |
| `runtime`, `monitor` | Spawn and reap workers and the separate validator, check host health through execution, enforce deadlines and quarantine repeat failures |
| `storage`, `artifacts` | Migrate local state, encrypt private objects, atomically admit verified bytes, track references and reclaim unused data |
| `recovery` | Check Rust owner approval, encrypt logical journal records, verify [signed checkpoints](../protocol/recovery.md) and open them for approved recipients on trusted devices |
| `provider/leases`, `routing` | Track leases, remote copies, retention evidence and safe rejoin |
| `dispatch` | Match committed commands against signed public vouchers, bound delivery attempts and verify recipient evidence |
| `projects`, `authoring` | Create a starter project and check its source, manifest and test |
| `gateway` | Serve a [temporary loopback reader](development.md#search-from-a-browser) for one public paper index |

### Source and data boundaries

- The node uses a Go module. The runtime and Rust SDK share a Cargo workspace. The desktop and TypeScript packages use pnpm. Share schemas and test vectors across language boundaries.
- Load provider settings from TOML. Resolve the author's YAML in Go. Record the normalized plan once and derive signed control records from deterministic CBOR. Never sign rendered form state or an editable YAML string.
- Keep per-user sockets, databases, keys and caches outside the application bundle and source tree. Lock the node profile against duplicate writers. Use private directories, migration backups, storage ceilings and a cleanup policy that respects live references and retention leases.
- Keep [SQLite WAL](https://www.sqlite.org/wal.html) files with their local databases. Stop the node before moving a profile.
- Electron main translates the private client contract. The renderer uses named preload calls. Keep signing keys and database access out of shared UI code.

## Application lifecycle

| Event | Node behavior | User-visible behavior |
|---|---|---|
| Install on Apple silicon | Check the local app bundle and its native programs | Start the daemon separately for the current login session |
| Start or reopen desktop | Connect to the existing node, authenticate, negotiate versions, request a fresh snapshot and resume events | No duplicate daemon. Missing or denied service shows a recovery action |
| Close window / quit / UI crash | Node, peer sessions, jobs and leases remain independent | Window close leaves the tray. Quit removes the tray. Reopening shows current status |
| Explicit stop | Drain the node before stopping it | The desktop asks for separate confirmation for each action |
| Battery or memory pressure | Check capacity before admitting work | A build or new job can be refused |
| Logout, sleep or network loss | Local clones may become unreachable together | A fresh reader needs an eligible route to a reachable provider |
| Restart the daemon | Check the persisted release and activation before starting clones | Agents left running can resume within their signed lifetime. Stopped agents stay stopped. |

The [local Mac package](../apps/desktop/README.md#first-start-on-a-mac) currently supports an explicit, login-session start. The user confirms the private profile path and desktop control permissions through a native menu. The main process verifies the bundled daemon fingerprint, detaches it from the UI and requires an authenticated status before showing readiness. Opening the app again only reconnects. A separate `--profile` launch leaves startup to the operator. Login registration and automatic restart after crashes are pending.

The [development installer](../apps/desktop/README.md#install-the-local-build) accepts only a local Apple silicon build. It checks the ad hoc signed bundle and native inventory before and after copying, then uses a same-volume exclusive rename. No profile or login registration is installed with it. The [provider check](../apps/desktop/README.md#check-provider-capacity) runs from the native menu with explicit consent and no renderer IPC. The main process pins the daemon, worker and validator at package time. The daemon checks the fixed component, measures capacity before and after isolated execution and removes its private scratch directory before reporting success. This gives no lease, network or workload authority.

Run [desktop checks](../tests/desktop/README.md) with local artifacts and disposable profiles.
