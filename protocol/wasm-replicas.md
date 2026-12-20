# Signed WASM replicas on Apple silicon

This is the public, stateless deployment profile for the [Mac WASM kit](../sdk/c/README.md). It works with invited go-libp2p peers on one Mac. The native daemon, SQLite, artifact store, Rust owner authority and Wasmtime worker are real. The main daemon supervises the clones. The command line and the Mac app both control that daemon, and neither has to stay open. A peer can read the application, requests and answers.

## Run the local example

From the project root, pass the reviewed shift-by-three directory produced by [mac_agent.py](../tests/builder/mac_agent.py) to the [deployment example](../tests/builder/mac_replicas.py).

```sh
python3 -B tests/builder/mac_replicas.py .build/mac-wasm/author-iyx5z04c/child
```

The example pins this installation's component and receipt. It creates a disposable owner, three provider profiles and a separate reader. It checks refusal with one provider missing, transfers the component without giving the remotes a file path, signs the activation and exercises the application through A, B and C. It then restarts B with A and C down. The script shuts down its processes and removes its temporary profiles. A different toolchain can produce a different receipt. Review that build independently.

## Operator workflow

Use the matching `.build/mac-wasm/bunker` and `.build/mac-wasm/bunkerd` executables. Use the independent `target/debug/bunker-authority` for the two owner decisions. Only the authority accepts an owner passphrase, through its private input pipe. Keep the vault and passphrase away from the daemon, reader and guests. The sample below describes the public arguments. Every approval file is a single lowercase hex envelope with an optional final newline.

1. Initialize three dedicated provider profiles and one reader profile with `bunkerd run --profile ABSOLUTE_DIR --show-contact`. Record the four public keys and stop each daemon cleanly. Give each provider the standard preset or higher via `bunkerd provider-limits --profile DIR`, then repeat with `--preset standard --expect REVISION`. Select three distinct loopback listener addresses, using TCP or QUIC v1 and ports 1024–65535.
2. Review the build evidence and independently pin both `agent.wasm` and `receipt.json`. Start a matching local daemon for release review in a separate profile with `bunkerd run --profile REVIEW_DIR --agents`. Use `bunker --node REVIEW_DIR wasm release BUILD_DIR --public --owner OWNER --agent AGENT --sha256 COMPONENT --receipt-sha256 RECEIPT --input CANARY` with three ordered `--provider KEY@MULTIADDRESS` arguments. The first is the seed. The daemon reads the build, verifies the pins and returns an unsigned release. The build test route is included automatically. Repeat `--allow-route NAME` for additional approved routes. The input must reproduce the build test. The agent ID is a stable nonzero 32-byte identifier in hex. The default run is 900 seconds. The longest is 366 days, 31,622,400 seconds.
3. Review the resulting release and use `bunker-authority approve-wasm VAULT OWNER RELEASE_SHA256 COMPONENT_SHA256 RELEASE_HEX`. Deliver the signed release, trusted owner pin and exact approved digest to each operator independently. A matching local receipt records a two-boot build and validation under the trusted kit. The receipt is unsigned and cannot attest to a third party's compiler.
4. Start each daemon with `bunkerd run --profile DIR --network wasm --listen ADDRESS --wasm-owner OWNER --wasm-release RELEASE_SHA256 --wasm-approval ABSOLUTE_RELEASE_FILE`. Repeat `--invite KEY` for the other two providers and the reader. Only A takes `--wasm-seed ABSOLUTE_COMPONENT_FILE`. B and C use authenticated chunk transfer. A cached restart can omit the seed. The daemon requires its exact signed key and endpoint and an existing profile. Starting this mode explicitly approves one local slot, with zero spend and zero effects.
5. Collect fresh proofs with `bunker wasm prepare RELEASE_FILE --public --profile READER_DIR --owner OWNER --release RELEASE_SHA256`. Use a stopped, clean, independently enrolled reader profile. For each prepare or query the CLI starts a dedicated copy of the pinned daemon. Only that daemon opens the profile and connects to the providers. The session accepts one reader operation and exits. After inspecting the response, use `bunker-authority activate-wasm VAULT OWNER RELEASE_SHA256 ACTIVATION_SHA256 EVIDENCE_HEX`. Give the reader the activation approval and digest. Stop the owner process. The activation interval is the entire signed release window, independent of the time the proofs were collected.
6. Use `bunker wasm query RELEASE_FILE --public --profile READER_DIR --owner OWNER --release RELEASE_SHA256 --activation ACTIVATION_SHA256 --activation-approval ACTIVATION_FILE --route ROUTE --input TEXT`. Use `--stdin` instead of `--input` for binary payloads. The default tries signed slots in order. Select `--slot 1`, `2` or `3` for a single provider. The CLI reports the answering slot, peer, release and activation along with the reply. A query may be retried on another provider. This is safe only for public stateless requests.

## Signed data and boundaries

[Go records](../node/internal/wasmapp/records_types.go) and the [Rust authority](../runtime/crypto/authority/src/approval/wasm.rs) independently enforce canonical CBOR and Ed25519 COSE. Keys are consecutive integers beginning at 1. Hashes are SHA-256, keys and hashes are 32-byte strings, times are Unix seconds, and all records use network `wasm`. Version 1 remains unchanged. Only the release with spare assignments uses version 2.

| Domain | Ordered fields following domain, version and network |
| --- | --- |
| `bunker/wasm-release` | Owner, agent, generation, previous release, component, length, ordered piece hashes, receipt hash, allowed routes, test bytes, expected result hash, three provider keys, three endpoints, issued, expires, spare list from version 2, memory in version 3 |
| `bunker/wasm-ready` | Provider, release, component, length, observation time, retained-until time |
| `bunker/wasm-activation` | Owner, agent, generation, release, issued, expires |

The owner validates an ordered pair containing the signed release and an array of three signed proofs. Each provider freshly verifies and syncs its retained bytes, executes the first route against the signed test, then signs. All three proofs must match their slots, be at most 120 seconds old and name the one lease end their observation allows. The owner journals the activation before returning the signature. Three keys do not establish three independent operators or machines.

The daemon checks the local SQLite head before fetch or execution and conditionally advances it after successful validation. Genesis is generation 1 with a zero predecessor. Subsequent generations must advance by one and name the prior digest. Exact retries are safe. Schedule a successor after the preceding activation expires to avoid overlapping windows. A new profile cannot join halfway through an unknown generation history. An expired or missing activation grants no application access. A provider restart rechecks its retained object, runs the test and requires the same approved placement.

### One signature for the whole run

The owner signs a release and its activation once, for a run of up to 366 days. Nothing more is signed by the owner inside it. The release and the activation are refused from the second the run ends, by every provider, reader and supervisor that checks them, so a provider that goes on answering is not believed. Each clone also stops itself at the end, by the wall clock and by a clock that keeps counting while the computer sleeps.

Inside the run a provider stands on short leases. A `bunker/wasm-ready` record is one: the provider checked its retained bytes and ran the signed test at the observation time, and the record stands until the retained-until time. That time is exactly one hour after the observation, or the end of the run when that comes first. A record that names any other time is refused, in Go and in the owner authority, so no provider can sign itself a longer lease or one past the run. A release of an hour or less has one lease that ends with it, as before, and its records are unchanged byte for byte.

The daemon that hosts an agent asks each clone for a lease before the clone counts as ready, and again when less than half an hour of the held lease is left. A clone keeps serving on the lease it holds when one renewal fails. A clone that lets its lease end, or never gives one, is treated like a clone that stopped answering: it is restarted, or its signed spare takes the slot. A lease is taken again after every start. `ListAgents` gives each clone's lease end as `lease_unix`, zero when none is held, and `bunker show --json` prints it.

The [streams](../node/internal/p2p/wasm_transport.go) use separate readiness and query protocols. Every exchange binds fresh server and client nonces, both peer keys, the listener commitment, release, activation, protocol, transport and bounded payload. Queries carry the signed activation and exactly one allowed route. A transport reply authenticates the answering peer and request. It cannot certify honesty, future availability or correct computation. The reader tries the primary, then the signed spare for that same slot, then the next slot. A direct `--slot` query stays within that pair. The returned peer identifies who actually answered.

## Beyond one computer

The three providers of one release can run on different computers, and any of them can run Linux: [a Linux daemon linked for its worker](../docs/development.md#three-clones-on-linux) hosts clones under the Linux launcher. Start every provider with `--reach network` and a listener at the address its release names. `bunker wasm prepare` and `bunker wasm query` take `--reach network` too. Providers and readers that also get `--meeting-issuer` and `--meeting-points` hold a place at the listed [meeting points](README.md), or ask through them.

A release endpoint is where one provider listens: `/ip4/ADDRESS/tcp/PORT` or `/ip4/ADDRESS/udp/PORT/quic-v1`, with a port from 1024 to 65535. The address is `127.0.0.1` or one named IPv4 address of another computer. A wildcard, another loopback address, multicast, link-local, broadcast, IPv6, a name to look up and anything after the port are refused, by the node and by the owner authority alike. A provider behind a home router signs the address it listens on there. Nobody on another network can dial that, and they do not have to.

A reader, or a provider that fetches the program from another member, reaches a provider by its key. It uses the direct connection it has, else the carried connection it has, else it dials the signed endpoint, else it goes through the listed [meeting points](README.md). After an exchange over a carried connection the two look for a direct connection in the background, at most once a minute for each peer, and close the carried one when a direct one is there and nothing is in flight on it.

The exchange binds the same things whatever carries it: both keys, both nonces, the release, the activation and the commitment to the provider's signed endpoint. So a provider answers only for the listener its release names, and a meeting point in between can delay or drop a request but cannot change it or answer it. The transport named in the binding is `relay` at both ends of a carried connection.

A provider hands the program to the members its release names on the same paths. The pieces are not bound to the listener, and do not need to be: the receiver checks each one against the hashes in the signed release, and a provider gives them only to a member's key. A provider that dialed the member itself still checks that it dialed the member's signed endpoint.

A host that reaches other computers may run this service, hand out the program of the release it serves, and nothing else next to the identity check. A meeting point never runs it.

A dial to an address that answers nothing gives up after a second and a half. A node opens at most sixteen connections to one address in a burst, then one more every five seconds, so points and providers that share one address use that up between them.

## Agents in the main daemon

Start the daemon with `bunkerd run --agents` and it runs agents: three clones for each one, as separate processes, with up to one signed cold spare per slot. The packaged Mac app and `bunker daemon start` pass this flag. A Linux daemon [linked for its worker](../docs/development.md#three-clones-on-linux) does the same inside a service with delegated control groups. A build without the pinned worker answers agent requests with `Unimplemented`. Deploying is a Mac command today: the Linux CLI lists, asks and retires agents, and has no build kit or deploy command yet.

Everything goes through the daemon's [control socket](protobuf/bunker/control/v1/control.proto), so an agent that you deploy from a terminal appears in the Mac app and the other way round. The paired desktop key can list and watch agents. Any change, proof or question needs the CLI key or the desktop's separate lifecycle key.

| Step | Call | Who signs |
|---|---|---|
| Create a draft from a finished build | `PrepareAgent` returns the exact release to review | Nobody |
| Store the signed release and start three clones | `EnrollAgent` | Owner, for the release |
| Collect three fresh readiness proofs | `ProveAgent` | Each clone |
| Allow public requests | `ActivateAgent` | Owner, for the activation |
| See every agent | `ListAgents`, `WatchAgents` | |
| Start, stop, remove, or restart one clone | `ChangeAgent`, for the exact release | |
| Follow a repository, or note a newer version | `ChangeAgent`, for the exact release | |
| Let the agent's nodes open its stored data, or take that back | `PlanAgentData` returns what to sign, then `ChangeAgent` with `CHANGE_DATA` and the signer's answer | Owner, for the [data record](agent-data.md) |
| Ask a question | `QueryAgent` | |

The daemon never holds the owner key or passphrase. It returns bytes to sign and checks what comes back. Every change names the agent and its release, so nobody acts on an agent other than the one they reviewed. Repeating a prepare with the same request ID returns the same draft. Repeating an enrollment or activation after a lost reply is safe.

The daemon takes a new agent only while the computer has room: at most 64 agents, and enough measured free memory for three more resting clones plus a spare large enough for the hungriest clone, old or new, to reach its limit. Otherwise it refuses before anything is signed, and the agents it already runs are not affected. A clone that serves is asked its test request again after 30 to 60 s. A clone process that dies is noticed at once.

The daemon also keeps what it saw happen: a clone gave its first checked answer or went dark, the owner deployed, started, stopped or retired an agent, its runtime ran out, and the daemon itself started or stopped. The newest 512 events come with every agent list, oldest first, as `events`. They are history for the owner to read. Only the agents in the list say what is true now, and nothing is decided from the events. They are kept in `agents/history.log`, one line each. A line that can't be read is skipped. A daemon that ended without a word is recorded as lost at the time of its last 30-second mark, so that no clone looks alive across the time the computer was off.

Each agent has a private folder under `agents/` in the daemon's profile, with its provider identities, signed records and database files. Never share or copy it between machines. Stopping the daemon stops the clones, and they come back when it starts again. An agent that its owner stopped stays stopped. A draining daemon takes on nothing new but still lets you stop, remove and ask agents.

### From a terminal

```sh
bunker setup
bunker new prover --lang python
bunker deploy ./prover
bunker ls
bunker show prover
bunker ask prover "hello"
bunker retire prover
```

`setup` starts the daemon and makes the owner keys if the Mac has none. `new` makes a folder with a starter agent in C, Rust, TypeScript, JavaScript, Python or Go, and a `bunker.json` that names the agent, its language, its one source file and a test: a route, a public input and the exact reply. `deploy` builds that source twice in the offline builder, runs the test, shows what the agent can and can't do, and opens the native signing window twice. Builds are kept under `.bunker/` in the folder. A finished build of the same source and test is used again. A name that an agent on this computer already has is refused, so retire that agent first or pass `--name`. `--tier minimal`, `standard` or `performance` sets the most memory the agent may use: 512 MB, 1 GB or 4 GB. A Mac lends each clone at most 2 GiB today, so it refuses `performance`. `--plan` stops after the review. `retire` stops the clones and removes the agent from the computer.

`deploy` also takes a link to a public GitHub repository that holds such a folder: `bunker deploy https://github.com/OWNER/REPO`, or `…/tree/BRANCH/FOLDER` for one branch, tag or folder, or `…/commit/COMMIT`. Bunker asks GitHub which commit the link means, then reads `bunker.json` and the one source file it names at exactly that commit, each up to 64 KiB, over HTTPS. It does not clone or unpack the repository, runs nothing from it and follows no redirect. A project it can't build is refused after the first small file, before the builder starts. The two files are kept in a private `sources` folder beside the node folder, one folder for each commit, and the build is the same offline build as for a local folder. The review shows the repository and commit, the daemon keeps them with the agent as `github.com/OWNER/REPO@COMMIT`, and `show` and `--json` print them. The owner's signature does not cover that text. The signed receipt holds the SHA-256 of the source file, which anyone can compare with that commit. Private repositories and branches with a slash in their name are not supported. Use the commit link for such a branch.

Following is off until the owner turns it on, with `bunker deploy LINK --follow` or `bunker follow NAME`, and `bunker follow NAME --off` stops it. `--branch` picks another branch or a tag. While an agent follows, the daemon starts the `bunker` tool installed beside it one minute after it starts and then twice an hour, as `bunker follow --check`. It refuses a tool that another account could change. The daemon itself opens no connection and builds nothing. The tool asks GitHub for the newest commit of the branch, one small request for each agent. A commit that is neither running nor noted yet is fetched, built twice offline and tested, exactly as a deployment would. The daemon keeps the outcome in `follow.json` beside the agent's record: the commit, and whether it was built. A commit that can't be built is noted too, so each commit is built once. No connection or a busy builder is no outcome, and the same commit is tried again at the next look.

A newer version never goes live by itself. The running clones, the signed release and its activation stay as they are, and `ChangeAgent` with `CHANGE_FOLLOW` or `CHANGE_VERSION` can only change this note. The daemon accepts as a newer version only another commit of the agent's own repository and folder. `bunker show`, `--json` and the agent's page in the Mac app say that a commit is built and not live, and give the two commands that make it live: `bunker retire NAME`, then `bunker deploy` with the link of that exact commit, which the owner signs like any other deployment. The agent is away between the two. Replacing a running agent without a gap is not built yet.

`status` gives a short summary, `doctor` checks the daemon, its programs, memory and disk, and `daemon start`, `stop` and `restart` control the node. `bunker` without a command opens a full-screen view of the same data, which only reads. With the daemon off, no command says that an agent is alive.

Use **← →** to switch between Agents and This computer. Use **↑ ↓** to select an agent, **Enter** to open it and **Esc** to go back. In `bunker new NAME`, use **↑ ↓** to move the filled dot to a language, **Enter** to create the project or **Esc** to cancel. Scripts can select a language directly with `--lang`.

Every command explains itself with `--help`, including examples. `--json` prints one JSON value on standard output for scripts and coding agents, with progress and errors on standard error. `--yes` skips questions, never the signature. `--no-color`, the `NO_COLOR` variable or a pipe gives plain text. Colours come from the terminal's own palette, and a word or a sign always carries the meaning. `deploy`, `setup` and `daemon` exist only in the `bunker` tool inside the packaged Mac app.

The older commands still work and are left out of the help. `bunker agents deploy BUILD_DIR --name NAME --input TEXT` deploys a finished build folder, and `bunker agents list`, `watch`, `start`, `stop`, `restart` and `remove` act on single steps. `bunker status` and `bunker deploy` with `--profile` remain the [node commands](../docs/development.md#inspect-the-running-daemon) of that name.

### Create and test an agent in Electron

Start the local daemon before building, inspecting a folder or opening an owner vault. The Mac app and packaged command line must use the same release of the daemon. The command line accepts `--node` to choose another profile.

1. Open **Agents → Deploy agent → Write it here**. Pick C11, Rust, TypeScript, JavaScript, Python or Go via TinyGo. Edit the uppercase example or open a public `.c`, `.rs`, `.ts`, `.js`, `.py` or `.go` file for the selected [recipe](../runtime/builder/README.md#local-rust-and-typescript). The editor normalizes line endings to LF. The name suggests a local folder. Each new signed deployment gets a fresh cryptographic agent ID.
2. Choose a public route, input and exact expected reply. The editor accepts up to 64 KiB each for UTF-8 source and reply and 1,024 bytes for input, without NUL. For the starter, use `upper`, `Bunker 2.0` and `BUNKER 2.0`.
3. Click **Build**, choose a new local folder and review the digests before confirming **Build & test**. The daemon receives the approved source and test over authenticated local RPC, saves the chosen source file and `request.json`, and compares two offline builds. Only a validated component that passes the sandbox test earns a receipt. You can cancel before confirming. After submission, **Stop waiting** closes the local request. The daemon continues any build it accepted. Reopen the same folder to check the result before retrying. If a failed build left files there, choose a fresh folder for the next attempt.
4. **Send** under **Talk to it** tries other public text against the pinned component without recompiling. **Reserve runtime** carries the original test into the signing workflow below. Changing the draft requires another build. Building or testing grants no signature, network access or deployment authority.

### Deploy from a Mac build without a terminal

1. Continue from **Reserve runtime**, or open **Agents → Deploy agent → Drop a WASM file** in the packaged Apple silicon app. Choose the original project folder or a [Mac kit](../sdk/c/README.md) build folder containing `agent.wasm` and `receipt.json`. The daemon checks the pinned recipe (`local-c-v1`, `local-rust-v1`, `local-ts-v1`, `local-js-v1`, `local-python-v1` or `local-tinygo-v1`), its image and kit digests, the two matching builds and the component hash against the receipt. The reservation step shows the one kind of run this version signs from the window. Choose **Continue to sign**, open **Review SHA-256 digests** and compare them with trusted build records. A receipt is unsigned and can be copied or fabricated.
2. Verify or enter the original public test input. The reviewed shift example uses `xyz`. The release button requires an exact SHA-256 match. The text is public, limited to 1,024 UTF-8 bytes and visible to all peers. Never enter private data here.
3. Choose **Create vault…** to name a new private owner folder, or **Open vault…** to select an existing encrypted owner file. Enter the passphrase only in the separate **Bunker Owner** native prompt. It requires 16–1,024 UTF-8 bytes and confirmation on creation. Keep the entire owner folder, including its issuance history, separate from your builds. There is no passphrase reset.
4. Choose **Sign and reserve**. The daemon creates the eight profiles, picks six distinct loopback TCP endpoints and proposes one new agent with a 15-minute window, one tested route, three primaries and three spares. For an import, the release uses the name shown for the selected folder, even when the build is in a subfolder. Compare the owner, component, receipt and release digests. Approve only the reviewed release in **Bunker Owner**. Cancelling removes the draft.
5. The three clones start. When all of them are ready, choose **Sign to go live…**. The daemon collects three fresh signed proofs. The app shows the exact scope and asks for a separate signature. If you reopened the app, select the matching owner file when prompted. A stale proof requires fresh collection. Each clone must answer the test before it shows **Alive**.
6. Quitting the app changes nothing. The daemon keeps the clones running. Use **Stop** for a deliberate shutdown. The window starts at release preparation, so delaying activation reduces the remaining serving time. An expired agent requires a new deployment.

The [native helper](../apps/desktop/native/owner.m) presents vault creation, public-key lookup and the two WASM decisions in separate native windows. The [recovery kit](recovery-kit.md) uses a verified terminal instead. Its secure fields supply the Rust process through a one-use anonymous pipe. Only public replies return to Electron main. The renderer cannot choose a path, executable, peer, packet or key. The daemon verifies the activation against the enrolled release immediately before exclusive installation. Repeating an identical decision is safe. A conflicting local file is never overwritten.

The [daemon](../node/cmd/bunkerd/authoring_darwin.go) coordinates compilation, inspection, retesting and the independent owner helper. The clients receive public results over [local control](../docs/interfaces.md#local-authoring-and-maintenance). An unsigned build receipt grants no release or activation authority.

### Failure and trust boundaries

- In version 2, key 19 is an array of one to three `[slot, public key, endpoint]` tuples. Slot numbers are strictly increasing in 1–3. Duplicate endpoints, overlapping identities, a missing primary proof or an unassigned replacement are refused. Version 1 cannot add a spare. The daemon can restart the existing identity.
- Version 3 is version 2 plus key 20, the most memory the agent may use: 64 KiB to 4 GiB in whole 64 KiB pages. Only version 3 may carry a program over 2 MiB, up to 64 MiB, and it may reply with up to 256 KiB. Versions 1 and 2 keep 64 MiB of memory and a 64 KiB reply. The daemon writes version 3 for every agent it hosts.
- Key 10 holds one hash for each piece of the program. A piece is 16 KiB for a program of up to 2 MiB and doubles until 128 hashes cover the program, so a 64 MiB program has 512 KiB pieces. Peers still exchange 16 KiB chunks. A receiver takes all chunks of a piece from one member and keeps the piece only when it matches its hash. Otherwise it asks the next member for the whole piece.
- A provider charges every query for a 64 KiB reply. It pays for the rest of a larger reply in 16 KiB steps against its traffic limit before sending it.
- Before activation, only primaries are eligible. After activation a local process exit or three consecutive failed probes triggers recovery. The healthy probe interval is eight seconds, with two seconds between misses. Each probe has a five-second limit. A busy peer can miss a probe. The responder is checked against the signed canary. A response is evidence for that request only.
- Each slot reaps the old child before switching. The supervisor selects the authorized alternate or retries the original when no alternate is available. It backs off for 1, 2, 4 and 8 seconds, then pauses after the fifth unsuccessful attempt until the owner restarts that clone. A stable run resets the failure budget. Spares must have their own signed endpoint, explicit invitations and the signed activation via `--wasm-standby`. They fetch from another signed slot or reuse verified retained bytes. An agent cannot recover from loss of every eligible source.
- While a clone is down, the list says why. `capacity` means that this computer has no room right now, because of low memory, low disk space or battery power. Anything else is `other`, and the daemon's log holds the fixed failure code. The daemon accepts only such a code from a clone, never free text.
- The owner authorizes a spare for the full activation interval. Local supervision restricts when it actually starts. No global proof of death or exclusion of a dishonest primary follows from that signature. Never use this for stateful writers or secret requests. Unless the agent is [placed on hosting nodes](#clones-on-hosting-nodes), all clones, including their observer, share one Mac and stop on host loss. Expiry closes the serving window. Physical failure independence remains unverified.

## Clones on hosting nodes

A daemon can put each clone of an agent on a different computer instead of running all three itself. `PrepareAgentRequest.placement` chooses: `PLACEMENT_HERE` is everything above, `PLACEMENT_NODES` is this section. The owner signs the same release and the same activation either way.

A hosting node is a daemon that gives room to clones for the computers it invited:

```bash
bunkerd run --profile PROFILE --agents --host-agents --network wasm --reach network \
  --listen /ip4/ADDRESS/tcp/PORT --invite DEPLOYER_KEY
```

It needs exactly one TCP listener at a named address. Its clones listen on the same address, on ports `PORT+1` to `PORT+512`, so a firewall in front of it opens that range. Only an invited key may ask, at most sixteen of them.

The deploying daemon gets its nodes from a signed list, the record `bunker/hosting-nodes`. It has the shape of the [meeting-point list](README.md) under a domain of its own, so neither list is ever taken for the other. It names one to sixteen nodes by key and address. Each entry is one machine, by the word of the key that signed the list.

```bash
bunkerd run --profile PROFILE --agents --network wasm --reach network \
  --nodes LIST_FILE --nodes-issuer ISSUER_KEY
```

This daemon only dials out and needs no listener. It keeps the newest list it was given in its profile and refuses an older one.

The [offline operator commands](../docs/host-list.md) prepare and inspect the exact signing input, combine it with a detached signature and verify the resulting list against an independent issuer pin. A valid list describes the advertised keys and endpoints. The operator must verify physical separation.

For local test payments, placement distinguishes a paid assignment before enrollment. Each hosting node stores the release and activation digests, start time, observed chain time, purchased hours and absolute cutoff. A paid clone can perform its readiness test before activation. Serving requires the saved activation and a live paid term. Replaying a term cannot move its deadline forward. A larger purchase can add at most the difference in hours. The signed release always caps service. A host that misses the update retains its earlier limit. See [local payment assumptions](../docs/wallet.md#check-a-service-hour).

### Where the clones go

The daemon orders the listed nodes by `SHA-256(agent ID || node key)` and asks them in that order. The first three that agree get clones 1, 2 and 3. The next one that agrees keeps the cold spares of all three. With fewer than four, the deployment is refused, nothing is signed and every node that had agreed is told to forget it.

A node gives one agent either one clone or one to three spares, once. Any other request for an agent it already holds a place for is refused, whoever sends it, and a node that keeps spares runs at most one of them at a time. That is the rule that two clones of one agent never share a machine: it holds for as long as the list is right about what is one machine.

The node makes the key and picks the port of each clone itself and answers with them. The daemon takes an answer only when it names the slots that were asked for and addresses on that node's listed address. Those keys and endpoints are what the owner then signs in the release. A node starts a clone only under a release that its owner signed and that names exactly what the node offered, with a run that ends when the request said.

### Requests

`/bunker/wasm/place/1.0.0` carries one request and one reply on a stream, between invited keys only. A request is a 32-byte server challenge, a fixed header and a body of up to 260 KiB. The header binds both nonces, both keys and the commitment to the node's listener. The reply repeats a digest of the whole request. Bodies are canonical CBOR.

| Request | Body | Effect |
|---|---|---|
| `ask` (1) | owner key, agent ID, one primary slot or the spare slots, memory, program size, end of the run, the owner's reader and observer keys | The node reserves the place and answers with its watcher key and, for each slot, a key and an endpoint. |
| `enroll` (2) | agent ID, release hash, signed release, the other nodes' watcher keys | The node checks the release and keeps it. A node with clone 1 answers that it needs the program. The others start and fetch it from clone 1. |
| `piece` (3) | agent ID, part number, up to 256 KiB | The next part of the program, in order. The node checks the whole program against the release before it keeps it, then starts. |
| `activate` (4) | agent ID, release hash, signed activation | The node keeps the activation and hands it to its clones. |
| `stop` (5) | agent ID | The node stops its clones of that agent and keeps the place. Enrolling again starts them. |
| `drop` (6) | agent ID | The node stops them and deletes the place. |
| `box` (7) | none | The node answers with the signed record of its box, the key that data keys are sealed to. |
| `data` (8) | agent ID, signed [data record](agent-data.md), this node's wrapped key or nothing | The node keeps the newest record for the agent. A node the record names must get a wrap that opens to the signed key. A node it does not name must get none, and a record with no holders removes a wrap it kept. |

A node that holds no place for the agent answers `stop` and `drop` with `ok`: nothing of that agent runs there, which is what was asked.

The status is `ok` (0), `refused` (1), `full` (2) or `busy` (3). A place belongs to the key that asked for it, and only that key may change it. Every request can be sent again and gives the same result, so the daemon repeats enrollment and activation every few seconds until each node has them, and again after it restarts.

A node holds at most 192 places and 128 MiB of unfinished uploads. It forgets a place that was not enrolled within ten minutes, an upload that got no part for ten minutes, and every place when its run is over. A program is stored under its name only once all of it is on disk. After a restart the node runs again what it was left running, and a stop that arrives during that start is kept.

### When a node goes off

The node with the spares checks each clone from its own watcher key about every fifteen seconds once the agent is active. After three missed checks in a row it starts that slot's spare, which fetches the program from a clone that is left. Nobody has to ask, and the deploying daemon can be off. While the spare runs the node keeps checking, and stops the spare once the clone has answered three checks in a row. Until then it starts no second spare of that agent.

A clone on a node invites the owner's reader and observer, every node's watcher and the other clones, and nobody else. The deploying daemon runs no clone. It asks the clones as a reader and shows what it sees.

To stop, the daemon first ends its own hand-out of the release, so that no node is enrolled again behind a stop. Then it tells the node with the spares, then the others, and succeeds only when every node agreed. Otherwise it starts the hand-out again, which runs the nodes that had stopped, and says that a node did not answer. Removing a stopped agent tells the nodes to delete their places and, before the run is over, also needs every node: the daemon's record is the only way to stop a clone on a node. An owner who signs more than ten minutes after the nodes made their offer has an agent that never starts. It can be stopped and removed.

### What this does not cover

- Putting a clone somewhere else after its node is gone for good needs a new release, and so a new signature.
- A node that cannot reach a clone that others still reach starts the spare, and both answer for a while. That is harmless for a stateless agent and wrong for anything that writes.
- The list says what is one machine. Nothing checks that two entries are not the same computer, or two computers of one operator in one room.
- Only the owner's own keys can ask the clones. Clones listen on TCP only and hold no place at a meeting point, so each node needs an address the others can dial.
- Restarting one clone from the app is refused for a placed agent.
