# Bunker desktop

The Electron application displays node status, previews public deployment plans and can inspect a public launch through one local daemon. In the local Apple silicon bundle, open Bunker.app and choose **Node → Start local node…** or press **⌘⇧B**. You can also start the daemon separately and pass its absolute directory with `--profile /absolute/path` or `--profile=/absolute/path`. An explicit selection always disables bundled startup, including an invalid or ambiguous selection.

## Screens

The menu on the left has seven entries. The line at its foot shows the daemon's state.

- **Bunker** tells what happened to your agents, newest first: an agent came alive, a clone went dark, the agent escaped onto a spare, you deployed or stopped one, the daemon started or stopped. The daemon records these events and sends them with every agent list.
- **Agents** lists every agent on this node with a lifeline for each clone. Open one to stop, start or retire it, or to restart a clone. **Deploy agent** starts a new one.
- **[Creations](#creations)** starts an agent or website, saves token drafts and opens a launch review on Base Sepolia V3 or the local test market.
- **Network** shows a public launch and the reader or standby view.
- **Provide** shows the limits and held resources of this node as a provider.
- **Wallet** checks the built-in address and manages sponsored purchases on a configured local test chain.
- **Settings** includes recovery, stored agents, daemon controls, **This computer**, **Security**, **Plan review** and **Console**.

The app reads the agent list every three seconds on every screen. A list is current for 12 seconds. After that, or while the daemon is off or silent, no screen says that an agent is alive. It says when the agent was last seen alive and when the list was last checked, and the lifelines end at that time.

## First start on a Mac

1. Open the [locally built app](#local-apple-silicon-app) from its user-owned build directory. It checks for a running node in `local-node` under Bunker’s application data directory. Opening the window alone never starts a daemon.
2. If **Bunker** says **Your daemon is off**, choose **Start daemon** there or **Node → Start local node…** in the Mac menu bar. Both open the same native dialog. Review the full path and permissions in the native dialog. **Cancel** is the default.
3. Choose **Start local node** to create or reopen that private profile. Wait for **Daemon live** at the foot of the menu before reviewing a plan. The daemon starts without peers, provider jobs, public listeners or login startup. It grants the native menu separate permission to drain and stop this boot.
4. Quit and reopen Bunker to reconnect to the same daemon. To shut it down, choose **Node → Stop taking work…** and then **Node → Stop node…**. Settings offers the same two steps. Starting again requires another confirmation.

If startup cannot be confirmed after 12 seconds, choose **Node → Reconnect** before retrying. Never delete the profile to recover a missing connection. Keep its identity and local state when moving the app. A linked or shared profile and a modified daemon are rejected. The developer build requires user-owned application files with trusted parent directories. System-wide installation under `/Applications` has not been qualified.

## Developer console

Open **Settings → Console** on macOS, even while the node is stopped. **Open source** shows one public Rust, TypeScript, WIT or YAML file up to 128 KiB. **Open log** shows a redacted UTF-8 `.log` file up to 64 KiB. Use a user-owned local file. Source can be public read-only to others, while logs must be private. Hidden, linked, shared writable and common credential paths are denied. Select only material suitable for display. Pattern checks cannot identify all secrets.

Monaco supplies syntax tokens for the read-only source view. Large files or long lines use plain text. The renderer inserts text nodes and makes control and formatting characters visible. The xterm.js viewer receives only printable ASCII and line breaks. It displays up to 256 lines and 160 columns per line, marks clipping and shows non-ASCII characters as code points. Neither view sends the text to a daemon, shell, language server or remote service. **Close file** or leave **Console** to discard the view.

The [preload](src/preload.ts) consumes a fresh trusted activation scoped to the requested file kind. The [native handler](src/main-developer.ts) validates the focused frame and opens the Mac picker. It permits one active selection and at most 12 starts per minute. The renderer receives only kind, extension and bounded content or a fixed outcome. It cannot provide a local pathname. Each document grants a new nonce to style elements created by the two packaged libraries. Inline style attributes, remote content, workers and dynamic script evaluation remain blocked.

## Agents and security

Open **Settings → Security** in the current Mac build to inspect this node. Starting through the bundled menu includes read-only access in the confirmation. When starting a separate daemon, add `--desktop-review` for one boot. Leave it out to keep the report CLI-only. Use `bunker node-review --profile "$PROFILE"` to compare with the current daemon. Earlier packages may lack this tab.

- **Workflow grants** shows each pinned binding, its state and expiry. Counts cover unexpired requests in the current enrollment. An uncertain operation may already have reached its recipient. Recover its signed receipt through the [owner CLI](../../protocol/workflow.md#cli-and-recovery) before expiry. The window has no access to the request body or approval controls.
- **Release history** shows up to 16 local decisions, including revocations. Expand an entry to compare its public agent ID and release digest. An upgrade can import the latest head per agent, subject to the 16-record limit. Prior decisions and their order cannot be recovered. The agent count includes revoked heads and counts each network separately.
- **Node security** shows current peer connections, refusals and failures since startup, plus paper worker quarantine and violation counts. A disabled network has no live peer health reading. These signals alone cannot establish malicious behavior, prove correct remote execution or remove a peer.

The view clears on a session change or loss of access. Refresh after a denial, expired report or interruption. Reporting has no control over keys, connector credentials, peer policy or quarantine.

## Provider limits

In a current Mac build, open **Provide** for the effective scheduler limits and held resources on the connected node. Compare them with `bunker provider-status --profile "$PROFILE"`. An older daemon can still supply **This computer** without this read. The panel expires readings after 15 seconds and refreshes while visible. Access failures require an explicit retry. The scheduler checks power, sleep, memory and disk again when reserving each job.

For the bundled managed profile, drain and stop the node before choosing **Node → Provider limits…**. Select a preset and review the exact profile and ceilings. **Cancel** is the default. **Save limits** writes the settings for the next start. Start the node without the paper checkbox to inspect the saved ceiling. A saved budget grants no peer access, hosting or execution rights.

| Preset | Job slots | Memory | Storage | Traffic |
|---|---:|---:|---:|---:|
| Paused | 0 | Off | Off | Off |
| Local | 1 | 512 MiB | 128 MiB | Off |
| Standard | 2 | 1 GiB | 256 MiB | 1 MiB/s |
| Expanded | 4 | 2 GiB | 512 MiB | 1 MiB/s |

A fresh profile without a preset has zero provider capacity. **Paused** also blocks bundled paper startup. Each preset keeps a five-second shutdown timeout. If an operator edits `node.toml`, manage it separately. The menu refuses to replace it. A busy profile, a changed revision or an unconfirmed save requires a fresh read before retrying. Never delete the profile to clear a refusal.

## Check provider capacity

Open the locally installed app without a profile argument, then choose **Node → Check provider capacity…** and **Run check**. This works even while the managed node is running. Connect the Mac to power first. The check measures available resources, validates the bundled public component, runs a fixed search with an isolated worker and samples the Mac again. A successful result shows the estimated ceiling for one paper-index lease. The network stays off during this test and no hosting permission is granted.

The check uses an independent temporary directory and a fixed test budget of four job slots, 2 GiB memory, 512 MiB storage and a 1 MiB/s traffic limit. Two job slots, 1 GiB and 256 MiB of storage are held back for worker execution. The remaining estimate can fall as other applications consume resources. The traffic value is a configured ceiling. This check does not measure internet speed or peer reachability. If the Mac sleeps or locks, repeat the check after waking or unlocking.

## Run the bundled paper index

Choose **Node → Start local node…** and select **Run the local paper index** before confirming. The checkbox starts unchecked. If this local node is already running without search, drain it and stop it first when it is safe to interrupt jobs. The choice lasts for one daemon boot. The launcher grants one local job, 512 MiB of memory and 128 MiB of temporary storage with zero network traffic. A Local, Standard or Expanded preset still allows only this smaller budget during the paper session. Paused and operator-written settings block this shortcut.

When **Node ready** appears, enter `search` in the **Paper index** field and press Return. The reviewed public component returns **p002** and **p003**. Select **p002** to read **Encrypted search**. A suspended, busy or resource-constrained host can refuse a query. Recheck the node, power and available memory before retrying. Each request stays on the Mac and runs in an isolated worker. The search box accepts at most 256 UTF-8 bytes. Closing the desktop leaves the service available to the CLI.

Use the bundled `Contents/Resources/bin/bunker` and the profile path from the startup confirmation. Read the generation from **Connection details** or CLI status. Choose a fresh request ID for each invocation.

```sh
"$APP/Contents/Resources/bin/bunker" status --profile "$PROFILE"
"$APP/Contents/Resources/bin/bunker" invoke search search --id "$(uuidgen)" --generation "$GENERATION" --profile "$PROFILE"
```

The desktop reads only the fixed component. It cannot grant an arbitrary invocation or contact a remote peer. Keep the bundle in place while the daemon uses its worker. Start again without the checkbox to revoke the next boot’s paper access.

## Using the local node

**Settings → This computer** shows connection state, active jobs, reserved provider slots and connected peers. Active jobs include supervised work and admitted public reads. A provider with an idle two-slot lease shows zero jobs and two reserved slots. These counts describe the local node. They cannot establish deployment readiness or remote retention. Compare them with `bunker status --activity --profile /absolute/path`. An older daemon reports only **Jobs + reserved slots**, matching the combined count from `bunker status`.

Expand **Connection details** to compare the profile ID, boot generation and event cursor with CLI status. The profile ID is a hash of the resolved directory. The access list describes the daemon's desktop role. The renderer exposes only the operations listed under [Trust boundaries](#trust-boundaries).

The Node menu and tray show the connection state and the same job and slot counts. Closing a window leaves the tray running. Choose **Show Bunker** to reopen the window or **Reconnect** to restart the authenticated status stream. **Quit Bunker** removes the tray and exits Electron. The daemon keeps running across each of these actions. Supported systems can display rate-limited notifications on connection loss, recovery and drain.

To authorize native menu controls for a separately started daemon, use `bunkerd run --profile /absolute/path --desktop-lifecycle`. This permission must be granted on each daemon launch. **Drain node** refuses new work while local jobs finish. It stops provider work and frees local reservations, preserving durable lease records. **Stop node** requires a draining node with zero jobs and zero reserved slots, or a zero combined count on an older daemon. Both actions require separate native confirmations. The default button cancels. Before approving, check the profile ID and boot generation. An unconfirmed operation may have reached the daemon. Recheck status before deciding whether to retry.

## Creations

Open **Creations → New agent** for the [deployment options](#create-and-test-an-agent) or **Website** to [package a site](#pack-and-run-a-static-website). An in-progress build or review takes precedence.

1. Choose **Launch token** in Creations or on an agent's detail page. The selected agent name is a local label. It stays out of the browser link and grants no control over the agent or market.
2. Enter public token details. **Save draft** works offline in the installed app. Up to 100 drafts are shared with `bunker creations drafts` for this Mac account. Save before leaving Creations. **Discard** asks for native confirmation and removes only that local draft.
3. Choose the network below. Drafts use the [bundled CLI](src/main-creations.ts) through a [typed bridge](src/creations-bridge.ts). Each request needs a matching user click. Public details can remain in browser history. Opening a review does not send a transaction. Never enter private keys or recovery words here.

### Base Sepolia V3

1. Verify the Launcher's HTTPS origin and deployment digest independently. Save them once with `bunker creations launcher --origin "$ORIGIN" --deployment "$DEPLOYMENT"`. The app reads this setting when opened from Finder. Run `bunker creations launcher` to inspect it.
2. In the saved draft's **Base Sepolia · V3** panel, enter the public **Issuer wallet** address and choose **Review V3 launch**. To reopen a draft, choose **Drafts → Base Sepolia**. Check the name, symbol, issuer, network (84532), origin and deployment in the Mac confirmation dialog. Only these public token and network details go into the review link.
3. Check terms and costs in the browser. Approve issuance in the issuer wallet. Return to the draft and choose **Check status** for the listing, token address and pool ID. A recent listing can still change. If no listing appears, check the wallet receipt before retrying.

### Local test market

Run the local Launcher at `127.0.0.1:4350`. Launch the app with `BUNKER_CREATIONS_PORT=4310` for an older installation or `BUNKER_CREATIONS_PORT=14310` for an isolated test market. Use disposable wallets on chain 31337.

- Choose **Review local launch** on a saved draft. If the Launcher opens a blank form, use the copy buttons to enter the fields manually.
- Enter a public test address in **My tokens**, **Earnings** or **Activity** and choose **Load**. These tabs read the local market. Earnings shows exact test BUNKER amounts. **Review claim** checks the creator and positive balance again before opening that market in the browser. Refresh after wallet confirmation.

### Check the desktop handoff

With the [desktop test host](#local-integration-checks) installed and the local test service running, run `node apps/desktop/tests/creations.mjs /absolute/path/to/Bunker.app` from the runtime root. It opens a temporary Electron profile, exercises both creation shortcuts, round-trips a disposable draft, checks wallet reads and verifies the handoff without opening the browser. For the isolated market set `BUNKER_CREATIONS_PORT=14310` and `BUNKER_TEST_CREATOR` to a disposable public address with claimable fees. This also compares exact amounts, the claim review destination and the latest event with the CLI.

The test expects automatic form filling by default. To check an older installation, set `BUNKER_CREATIONS_PORT=4310` and `BUNKER_TEST_LEGACY_LAUNCHER=1`. To exercise direct V3 review, also start a local rehearsal service with a finalized test listing and pass `BUNKER_CREATIONS_ORIGIN=http://127.0.0.1:14532` and `BUNKER_CREATIONS_DEPLOYMENT` set to its test digest. The test verifies cancellation, the exact review link and the listing without signing.

## Pack and run a static website

1. In the packaged Mac app choose **Agents → Deploy agent → Drop a website folder → Choose folder**. Select the finished public files with `index.html` at the top. Keep private files, source trees, credentials, hidden files and filesystem links out of the folder. The limit is 1,024 files and 63 MiB of file contents. Local HTML links must resolve inside the site.
2. Choose a new package folder. The app suggests a private destination and uses the folder name for the agent. The pinned CLI saves `agent.wasm` and `receipt.json`. Check the first page, page count, file count and size. **Open it on this Mac** starts an isolated preview of the saved contents. You can do this before starting the daemon or signing anything. Changes to the original folder need a fresh package.
3. Start the managed node. Choose **Reserve runtime → Continue to sign**. The app checks the daemon's review against the selected package and fills in the fixed public input `manifest`.
4. Compare the hashes and the assigned `moltbunker.dev` address. Review the release, then approve activation separately once all three clones are ready. Assigning a name does not publish the website.
5. On the agent's **Web address** tab, **Copy address** copies the full HTTPS URL. The name stays with the website when clones move. The app does not contact the public address or check DNS. **Open it on this Mac** uses the local viewer and reads the activated site directly from the clones.

The Mac viewer disables scripts, external requests and downloads. It has no application bridge or shared cookies. Only a fixed-size picture of the first page and public package details cross into the desktop renderer. The loopback server closes with the viewer or after 15 minutes. To test browser scripts in a normal browser, use `bunker site preview /absolute/path/to/package` with a site you trust and stop the server with Ctrl-C.

## Keys and stored agents

Start the daemon and use **Create my key** on Welcome to create a vault in a new private folder. Choose **Settings → Recovery kit** to reveal the words in the independent signer. Turn off screen recording and use a private terminal. Keep the words offline. Use **Check kit** to check all twelve words, or **Restore keys** to create a separate vault with a new passphrase. Compare the public key with your records.

The Mac asks you to choose the vault and review each operation. Private entry happens in the signer. Bunker opens Terminal for recovery, built-in wallet and private storage requests. The app receives the public result. If you interrupt a request, check its outcome before trying again.

- Use **Node → Start with private storage…** to select a [configured group](../../docs/storage.md#connect-the-owner) for one daemon boot. The regular start leaves storage networking off.
- Open **Agents → Storage** for an agent, or **Settings → Stored agents** after restoring an owner. Supply the public owner key and use **Find stored agents** or enter the public agent ID. Check the revision and the device with write access before transferring or recovering it.
- Use **Connections** on an agent or **Secrets** in Settings to manage [device-local credentials](../../docs/secrets.md). Restoring an owner does not recover these credentials.
- Use **Talk** for public text. Check the route and destination in the native confirmation. Hosts can read the message and response.

## Pay for a deployment with test BUNKER

Follow the [browser wallet walkthrough](../../docs/wallet.md#pair-a-browser-wallet-in-the-mac-app) with a disposable payer. Start the bundled `Contents/Resources/bin/bunkerd` separately and select its private profile with `--profile`. The daemon needs `--agents`, a signed node list, a sponsored `--local-evm` manifest and `--desktop-lifecycle` for this boot. The default local node has no payment account.

Open **Wallet → Pair browser wallet**. The app opens a short-lived review in your default browser. Use an injected wallet on the local chain `31337` only. After pairing, choose **Deploy agent** to review a paid release. Use **Reserved runtime** to resume deployment, extend the term or stop the agent and refund unused test BUNKER. Live Base payments are disabled.

For the [built-in wallet](../../docs/wallet.md#use-a-recovery-wallet-on-the-mac), first check that the vault address matches the sponsored test payer. Select **Built-in wallet** and review each payment separately in Terminal.

## Checking a launch

The local operator can add `--desktop-launch` to an existing [requester](../../docs/development.md#reserve-a-locked-placement) or [resumed first slot](../../docs/development.md#resume-an-activated-provider) command. This grants the paired desktop read access to that deployment for one boot. Other roles, unrelated deployments and remote providers have no access through this method. The flag is independent of `--desktop-lifecycle`.

Open **Network** while the node is ready. Compare the deployment, plan, release and activation digests with `bunker inspect` on the same profile. A pending launch has no local schedule. A prepared launch has an immutable schedule. A committed launch includes the exact owner approval digest. Neither a commitment nor a reservation indicates that an application is currently serving. **Refresh** reads the local journal without contacting providers. A disconnected desktop or a new boot clears the view. Evidence counts disappear at their exclusive deadline and must be obtained again from a fresh review.

For four-provider schedules, **Proposed handover** or **Approved handover** shows when slot 1 is scheduled to move to the standby, when the schedule ends and the local clock error bound. Compare these with `handover_ms`, `schedule_expires_ms` and `clock_error_ms` from `bunker inspect`. The two timestamps use UTC. The clock bound comes from the local operator.

**Initial provider evidence** covers readiness claims from the first three providers and retention claims from the two remote replicas. The standby has a reservation. The local record cannot confirm whether that provider fetched the application or started serving it. Crossing the scheduled time does not change this snapshot into a live service check.

## Checking replicas

Start the [reader or standby](../../docs/development.md#diagnose-a-public-handover) with `--desktop-availability`. Open the same profile in Electron. In **Network**, choose **Reader** for the most recent public query or **Standby** for D’s local copy and route publication. Compare the release, activation, schedule and outcome with `bunker availability` on that profile. Add `--standby` to the CLI call for D.

Eligibility is calculated at the displayed observation time. A lease can expire while the window stays open. **Refresh** reads the local daemon without sending a query. An earlier reply can coexist with an expired lease. A verified copy alone cannot establish that the route still works. Sleep and disconnect clear the snapshot until a new authenticated read succeeds.

The Reader view separates the signed schedule from [watcher decisions](../../docs/development.md#report-a-provider-outage-or-conflicting-leases). **Deferred** providers remain fallbacks after the local connection check failed. **Quarantined** providers have conflicting signed lease receipts. The reader skips them through restart for the same activation. Both fields use the signed order A through D. Neither a watcher count nor a timeout can revoke a lease.

## Reviewing a public plan

1. Wait for **Node ready**, then open **Plan review**. Select **Load example** for the bundled [paper index](../../paper-index.yaml), or paste one public YAML manifest of at most 128 KiB in UTF-8. Leave out credentials, private data and signing material. The entire text, including comments, goes to the local daemon when you select **Preview plan**.
2. Compare the summary with your intended network, routes, placement, limits and build budget. The example requests three instances, two remote storage copies, 28,800 seconds of service, zero spend and zero guest effects. **Show normalized plan** reveals all effective fields. Quantities use decimal strings to preserve integer precision.
3. Check **Plan SHA-256** against `bunker plan paper-index.yaml --profile /absolute/path` for the same example and daemon. Go computes this digest from the [canonical plan](../../protocol/README.md#deployment-plan-and-authorization). YAML comments and formatting can change without changing the digest.

Editing or clearing the text removes the result. An edit above 128 KiB is discarded. The editor keeps the previous text and disables preview until you enter a shorter plan or reset the editor. Switching to **This computer** leaves the draft in the same window. Use **Clear** to remove it.

After a disconnect, restart or profile change, check the node and run the preview again. The daemon retains the caller and digest for five minutes, with a shared limit of 128 preview entries. The desktop starts that window before the RPC and checks elapsed and wall time before preparing or copying a request.

**Validated** means the daemon accepted the manifest. The preview grants no authority. It does not read the source tree, verify an artifact, sign an approval, spend a build attempt, reserve providers or start a deployment.

### Requesting an owner signature

Select **Prepare approval request** to show the normalized public JSON and the three public arguments for the separate signer. Transfer only the reviewed public fields to the owner. Electron sends nothing automatically. No passphrase, owner vault, signature or CLI credential belongs in this window.

1. On the owner device, use `bunker --node "$profile_dir" validate --form PLAN.json` on the first field with a [running local daemon](../../docs/development.md#foreground-node). Independently compare the effective limits, network and SHA-256 with the intended plan and second field.
2. The last three arguments to `bunker-authority approve-plan VAULT PIN NETWORK DIGEST EXPIRY` are the second field. The owner chooses the vault and trusted pin separately. The expiry is Unix seconds and cannot be extended by hiding and reopening the request. Recheck the plan if time runs out.
3. Use `bunker approve MANIFEST APPROVAL --profile /absolute/path` on the local node. The CLI takes the original public YAML and signed approval, then obtains its own caller-bound preview. An edited plan needs a matching signature. Clearing a request in the UI cannot revoke copies or signatures already issued. The component requires separate release approval.

For the focused Mac workflow, run `node apps/desktop/tests/electron.mjs --plan --capture` from the workspace root with the prerequisites below. It needs the local Rust test authority at `target/debug/bunker-authority`. It compares two CLI digests and exercises reconnect, editing and a simulated renderer clock jump with a disposable daemon. After Electron exits, a separate process creates a temporary test vault, signs only the pinned public plan and discards the vault. A fresh daemon accepts that signature for the original YAML and rejects it for the edited duration.

## Local build

Run these commands from the workspace root after installing the locked dependencies with lifecycle scripts disabled.

```sh
pnpm run typecheck
pnpm run lint
pnpm run test
pnpm --filter @bunker/desktop run build
pnpm --filter @bunker/desktop run build:native
```

Vite produces local CommonJS main and preload bundles in `.vite/build` and the browser UI in `.vite/renderer`. The native step is separate so that ordinary browser builds, tests and type checking work without a C compiler or Electron binary.

The native step requires `cc` and `node_api.h` under the Node installation's `include/node` directory. Build on the target operating system and CPU using the same architecture as Electron. The connector uses Node-API version 8, avoiding a dependency on private V8 or libuv layouts. It connects a nonblocking Unix stream and checks the connected peer's effective UID via `getpeereid` on macOS or `SO_PEERCRED` on Linux. Only Electron main receives the verified file descriptor. Main loads `../native/control-peer.node` relative to the compiled bundle. Forge rebuilds the adapter and unpacks this binary outside the ASAR. Missing adapter, unsupported OS or failed peer verification prevents a connection.

With a verified local development runtime, launch its executable with `apps/desktop --profile /absolute/path` from the workspace root. The macOS development runtime used by the GUI test lives at `apps/desktop/.vite/electron-test/Electron.app/Contents/MacOS/Electron`.

## Install the local build

After [building the app](#local-apple-silicon-app), set `APP` to the absolute path printed by the packager. From the project root, run the following once.

```sh
python3 -B apps/desktop/install_mac.py "$APP"
open local/Bunker.app
local/Bunker.app/Contents/Resources/bin/bunker --help
```

The [installer](install_mac.py) accepts a build from this workspace on a trusted Apple silicon Mac. It checks the bundle and its copy against the local build inventory and macOS code signatures. It places the app, inventory and licenses in a private `local` folder. An existing destination is always preserved. The installer does not change Applications, login settings, your shell or a node profile. Treat this as a developer install. The local inventory cannot establish the authenticity of a downloaded app.

## Local Apple silicon app

Packaging runs offline on Apple silicon and requires the exact inputs listed in the [build script](package_mac.py). Finish other builds first.

1. Prepare the [native toolchains](../../docs/development.md#native-builds), [locked frontend dependencies](../../docs/development.md#frontend-builds), Node headers and Xcode command line tools. Build the [reference component](../../docs/development.md#public-guest-fixture) at `target/paper-index.component.wasm`.
2. Cache `apps/desktop/.vite/electron-v45.6.1-darwin-arm64.zip`. The archive must match `ELECTRON_SHA`.
3. Prepare the [base C kit](../../sdk/c/README.md#provision-the-optional-kit) under `.build/mac-wasm/kit-<digest>`. Packaging requires the exact `REVIEW_KIT` digest. The kit includes locally built and signed binaries, so rebuilding on a different machine can produce a different digest.
4. Prepare the [compiler archives](../../runtime/builder/README.md#local-rust-and-typescript). With the archives cached, run `python3 -B runtime/builder/package_recipes.py` from the project root for all five additional images. Check the Rust, TypeScript, JavaScript, Python and Go images against `RECIPE_IMAGES`. Each `<language>-<digest>.cpio.gz` file belongs in `.build/mac-wasm/` beside the kit directory.

If any digest differs, stop and check the inputs. You can still [preview a plan](../../docs/development.md#preview-a-public-plan) with the Go CLI and daemon alone.

With all inputs ready, run `python3 -B apps/desktop/package_mac.py` from the workspace root. It also places one-session [Codex and Claude Code launchers](../../tools/harness/README.md) beside the output directory.

The [build script](package_mac.py) compiles the trusted product from this workspace. It uses Cargo’s reported executable paths, signs fresh copies of the Rust binaries with hardened runtime options, runs Electron Forge with Vite and verifies the assembled app and native payload. The native payload includes the CLI, daemon, worker, validator, reference WASM, native owner prompt, Rust signer and the pinned offline compiler kit. Credentials and profiles stay outside the bundle. This is a local developer build. Its ad hoc signatures and adjacent `build.json` help detect local changes. They provide no independent publisher identity.

The last line gives an absolute path to the app. Use it as `APP` in the following commands. For a first run with a disposable profile, use the [packaged workflow](../../tests/desktop/README.md#packaged-apple-silicon-app). For an ordinary foreground session, set `PROFILE` to an absolute, private local profile path. Start the daemon in one terminal and open the desktop in another with the same variables.

```sh
"$APP/Contents/Resources/bin/bunkerd" run --profile "$PROFILE"
```

```sh
"$APP/Contents/MacOS/bunker-desktop" --profile "$PROFILE"
"$APP/Contents/Resources/bin/bunker" status --activity --profile "$PROFILE"
```

The desktop command runs in the foreground. After quitting it, the status command checks the still-running daemon. Explicitly drain and stop the node with the bundled CLI when finished. An ordinary CLI launch leaves the paper service disabled. Activating a component requires its own configuration and trusted worker pin. Launching the Apple silicon bundle without a profile uses the [first-start flow](#first-start-on-a-mac). This workflow does not install a login service or register an updater.

## Trust boundaries

- [Local start](src/local-node.ts) is a native menu command in the Mac package. The **Start daemon** button on the Bunker screen calls `startNode()`, which takes no arguments and only asks main to show that same native dialog. Main requires a fresh trusted click on that button, the app's own frame and a visible, focused window, and refuses it beside a chosen profile. The main process checks the fixed executable under the bundle against the digest embedded by Forge, rejects unsafe file modes, links and changes during hashing, and launches it detached with no shell or inherited terminal streams. The application files, OS and local account must be trusted. The renderer cannot supply the path, digest, arguments or approval. A lock, sleep, user switch or quit invalidates a pending prompt.

- Main derives the profile ID from the resolved path, checks private directory, socket and credential ownership, and accepts only single-link 0600 sockets and credentials. It verifies the desktop role proof and answers one fresh challenge per operation on the same connection. See the [control protocol](../../protocol/README.md).
- Generated Protobuf descriptors select the v1 methods. The HTTP/2 transport is limited to the private Unix connection. Its authority string is never resolved. Replies are uncompressed, length-limited and validated against the expected profile, generation and canonical encoding. Status and Watch require desktop role mask 15. CLI uses 511. Admission and guest execution have their own policy checks.
- Main prefers `GetActivity` and `WatchActivity`. Only an explicit gRPC `UNIMPLEMENTED` before any response message permits a fresh challenge for the corresponding legacy method. A measured reservation count must fit within both the reported total and 256 slots. Legacy snapshots omit `reservedSlots` from the renderer projection.
- Main uses the separate `control-lifecycle.key` with role mask 384 for Drain and Stop, enabled agent operations and sponsored local payments. It checks the authenticated boot generation against the confirmed snapshot and never retries a mutation automatically. An idle drain is required by the server before lifecycle Stop. The daemon pins credential fingerprints in SQLite. Lost or changed enrolled keys block startup when the corresponding role is required. Restore the matching profile and original credentials from a trusted backup. A process with unrestricted access to the profile could use the grant outside the desktop and skip its native confirmation.
- [Wallet](src/main-purchase.ts) exposes a read-only `localWallet()`, `localPurchase()` for a browser wallet and `localKitPurchase()` for the built-in test wallet. Each purchase action requires a fresh trusted click and native confirmation. Main opens a one-use loopback page for browser approval or sends the built-in request to the packaged signer for review in Terminal. The desktop renderer never receives the link, signing documents or signatures.
- [Private actions](src/main-private.ts) use `privateAction()` with an allowlisted action and a matching click. Main checks the request and opens the [review session](src/terminal-review.ts) with the pinned CLI. Enter recovery words, passphrases and connector values there. Only the validated public result returns to the window.
- Each status transaction has a four-second deadline. A watch resumes from a generation and cursor, rotates after ten seconds and has a thirteen-second overall deadline. On reconnect main authenticates again and takes a full snapshot before following new changes. Transient errors back off from 250 ms to five seconds and pause after twelve consecutive failed attempts. A protocol, authorization or native connector failure pauses immediately. Choose **Reconnect** after correcting the cause.
- Only a sandboxed, context-isolated main frame receives [`window.bunker`](src/bridge.ts). It contains `platform`, argument-free `getStatus()`, `getProviderStatus()`, `getNodeReview()` and `getLaunch()`, `getAvailability("reader" | "standby")`, `previewPlan(manifestYaml)`, `queryLocalPaper(route, value)`, `startNode()`, `onReadInvalidated(callback)`, `onShowScreen(callback)` and the booleans `firstRun` and `appStart`. `onShowScreen` takes one listener and hears only `wallet`, `provide`, `tor` or `agents`, when the menu bar window or a notification asks for that screen. `firstRun` says that this Mac had no daemon profile when the app started. `appStart` is true in the first window after the app started, where the splash plays its whole opening. The plan editor, paper index and the visible Network, Provide or Security page can each subscribe. Each receives only a signal and can unsubscribe. Main checks the active sender, committed frame, exact URL and origin. Status polling reads a cached snapshot about once a second. The renderer cannot choose a profile, file, socket, arbitrary RPC method or authentication role.
- The [menu bar window](src/popover.ts) opens under the menu bar icon in the packaged Mac app. The menu moves to the icon's right button. The window loads the same page with `?menu`, has no preload and no bridge, and denies new windows, webviews and every navigation. Main tells it what to show: a headline, one line under it and whether the daemon takes work. It asks by trying to go to one of five fixed addresses under `/menu/`, which main stops and reads: open the window, open Wallet, Provide or Tor, or stop taking work, which shows the same native question as the menu. The headline counts clones only from an agent list main read in the last 16 seconds. From the same list main sends a notification when an agent escaped, and once for each run in its last quarter, at most six hours ahead.
- [Local paper reads](src/main-paper.ts) require the ready desktop activity flag. Main permits one active query and 30 starts per rolling minute with a five-second timeout. The daemon checks the exact role, profile, boot, public input and route independently. Main checks the identifier, generation, fixed component digest, canonical encoding, sorted IDs and document text. Loss of readiness clears the view and cancels pending requests.
- [Agent review](src/control/review.ts) requires explicit desktop scope. It allows one argument-free read, a 4,096-byte reply and up to 12 starts per minute in the main process. It invalidates stale reports and declines unknown flags, inconsistent counts and unrecognized records.
- [Provider status](src/control/provider.ts) checks the authenticated boot, scheduler limits, held amounts and reason. A fixed, argument-free read is available to the renderer. Only the native menu can ask the pinned daemon to [edit limits](src/provider-limits.ts) after local confirmation.
- [Launch and availability reads](src/main-launch.ts) each use the desktop credential and a method-specific proof. Main checks the original frame and current boot, permits one live request per method, limits each method to 12 starts per minute, applies a four-second deadline and cancels pending reads on navigation, destruction, suspend, screen lock and quit. The reply is limited to 512 bytes and validated before crossing IPC. No signing material, evidence packets or approval bytes reach the renderer.
- A preview accepts exactly one bounded string. Main makes a fresh authenticated `Plan` call under the desktop role, with a four-second overall deadline and no automatic retry. It permits one outstanding preview and at most 12 starts per rolling minute per app process. A busy response can also indicate exhausted daemon capacity. Wait before retrying.
- Main checks the frame, profile and boot generation around the call. Navigation, window destruction, loss of a ready session and application quit cancel pending work. Reconnecting clears the displayed preview, even if the same daemon boot becomes ready between two status polls. The unsaved draft stays in the editor. A successful response contains the validated normalized plan, a lowercase 32-byte digest in hex, the profile ID and the boot generation. Main checks the wire encoding, schema, numeric ranges and placement consistency. It relies on the authenticated daemon for digest calculation. Errors cross the bridge as fixed categories without manifest text or raw server details.
- Bundled renderer assets use a private, in-memory session with an allowlist, restrictive content policy, blocked navigation and denied permissions. Main never passes keys, profile paths, error objects, generic IPC or the Unix socket into this session.
- The daemon and main process must be trusted. Other processes with unrestricted access to the same user's files can steal role credentials. This protocol requires separate OS isolation for hostile jobs. Clearing the credential buffer shortens exposure, without promising complete erasure from the JavaScript engine or crypto library.

## Local integration checks

Build `.build/bin/bunkerd` and `.build/bin/bunker` first. Both tests start their own daemon using a disposable profile with P2P disabled. They require private Unix socket access.

```sh
pnpm --filter @bunker/desktop run test:control
pnpm --filter @bunker/desktop run test:electron
```

The first command bundles the main client for Node and compares status and plan previews with the CLI. It checks private files, missing adapter handling, role restrictions, watch renewal, restarts, stale generations and opt-in drain and stop. An additional synthetic local server tests rejected replies, expired challenges and timeout handling.

The second command requires a graphical session and a local development build of the exact Electron version pinned in `package.json`. Verify the official platform archive against the corresponding SHA-256 entry in `apps/desktop/node_modules/electron/checksums.json` before extracting it into `apps/desktop/.vite/electron-test`. The Linux executable belongs at `.vite/electron-test/electron`. The test opens real windows using temporary application data and exercises the example preview, editing, rejection, IPC isolation, navigation, window closure, a forced renderer crash, manual reconnection and UI quit. It then reopens the app for drain and stop. A temporary main-process test entry scripts confirmation choices and captures notification requests. Human interaction, OS notification delivery and distribution signing need separate verification. The local app bundle has a separate [packaged check](../../tests/desktop/README.md#packaged-apple-silicon-app).

See [desktop integration checks](../../tests/desktop/README.md) for the exact comparison fixtures, opt-in macOS window captures, invited loopback peers, CLI paper queries and the separate supervised-job daemon.

### Provider reservations on macOS

With the desktop, native connector and local Electron runtime already built, run `BUNKER_TEST_PROVIDER_DESKTOP=1 make mac-placement-check` on an unprivileged Apple Silicon Mac with a graphical session. The [placement integration](../../node/internal/provider/leases/daemon_placement_darwin_test.go) owns the running provider. Its [test hook](../../node/internal/provider/leases/stage_process_darwin_test.go) passes the disposable profile in `BUNKER_TEST_PROVIDER_PROFILE` to `node apps/desktop/tests/electron.mjs --provider --capture`. Use the fixture's normal macOS temporary directory. Personal profiles and noncanonical paths are refused.

The desktop runner uses a separate temporary home and the existing Vite bundles. It verifies the authenticated ready snapshot, tray and overview all show zero active jobs and two reserved slots. It captures only the app's own renderer with connection details closed, then quits Electron without issuing a daemon lifecycle command. The Go test checks the daemon's generation and counts again. The owner-only screenshot is saved as `.build/desktop-review/run-<suffix>/provider.png`. This check measures displayed reservation counts. Independent execution and recovery checks remain in the Go integration.

## Create and test an agent

Open **Agents → Deploy agent → Write it here**. Select **C11**, **Rust**, **TypeScript**, **JavaScript**, **Python** or **Go via TinyGo**. JavaScript and Python support synchronous byte handlers. The Go profile excludes heap allocation and limits imports to `math/bits`. Edit the working example or import a single public file. Switching languages preserves each draft and clears the previous result. Choose **Build** and choose a new folder. The three checks beside the source say whether it built once, built again with the same result and gave the right answer. Use **Send** under **Talk to it** to try another input without rebuilding, then choose **Reserve runtime**. See [the editor workflow](../../protocol/wasm-replicas.md#create-and-test-an-agent-in-electron) for limits and [the recipe table](../../runtime/builder/README.md#local-rust-and-typescript) for supported language features. The compiler runs inside offline VMs. It requires Hypervisor.framework, the reviewed QEMU runtime dependencies, 512 MiB of staging capacity and available host memory above the control reserve. JavaScript, Python and Go reserve 2.5 GiB each for one build at a time. C11, Rust and TypeScript reserve 4 GiB.

## Signed WASM deployments

The Apple silicon package pins the digest of the signed sibling worker in the daemon and the daemon digest in Electron main. Open **Agents → Deploy agent** to [prepare a build and authorize both decisions](../../protocol/wasm-replicas.md#deploy-from-a-mac-build-without-a-terminal). The page lists every agent that the local node runs, including the ones deployed from a terminal. Open an agent to see its clones, signed peers and routes, to start, stop or retire it, or to restart one clone. The node keeps the clones running after Electron exits. This page needs a node that was started by the app or with `bunker daemon start`. A separate native AppKit helper prompts for the passphrase and passes it directly to the Rust owner authority. Main authenticates to the daemon for builds, inspection, tests and owner decisions. The daemon pins the compiler kit and prompt, and the prompt pins the authority. No owner vault or key material is bundled.

The [Bunker Owner panel](native/owner-panel.m) is drawn in the independent signer. The CLI and desktop use the same signed helper for vault creation, public key lookup, release and activation. The helper embeds its own copy of the Moltbot mark. Check the vault path and, when signing, compare the complete public key and fingerprints. Cancel, Escape and Return dismiss the request. Each approval requires an explicit action. Recovery words stay in the terminal.

Main owns the native folder picker, the control connection to the node and the preliminary confirmation dialogs. The isolated renderer has separate typed setup and lifecycle operations. Every setup action requires a fresh matching trusted click. The editor can send a bounded public draft or test text. The release step takes only the original public input. The original source, input and expected reply are bound by SHA-256 digests. Main confirms each change natively and sends it once, bound to the agent and release that the owner reviewed. A private profile, activation evidence and process diagnostics never cross the bridge. Only the Mac package injects the required executable digest. The [headless authoring check](tests/authoring.mjs) uses a disposable node, the desktop transport and the packaged CLI to compare builds and test replies across restarts.
