# Desktop integration checks

Use `make mac-desktop-check` for the full local Mac sequence. Finish other Cargo builds and tests first. A concurrent build with different features can replace the debug executable after the fixture pinned it. A mismatch prevents startup. Rerun the sequence with the intended worker build and leave digest verification enabled.

## Browser wallet and sponsored checkout

On a Mac with Google Chrome installed, run the focused [browser pairing](../../docs/wallet.md#pair-a-browser-wallet-in-the-mac-app) checks from the repository root.

```sh
BUNKER_BROWSER_TEST=1 node_modules/.bin/vitest run \
  apps/desktop/src/browser-wallet.test.ts apps/desktop/src/control/purchase.test.ts \
  apps/desktop/src/preload.test.ts apps/desktop/src/v2/wallet-purchase.test.tsx
```

Chrome uses an empty temporary profile and an injected test provider. Cases include a changed chain or account, rejection and cancellation from either side. No extension, wallet or RPC endpoint is needed.

For a disposable [four-host lab](../docker/README.md), `node tests/desktop/paid/build.mjs` builds an isolated Electron test client in `.build/desktop-test`. It includes the Wallet screen, preload and purchase handler. The client needs a separate fixture driver on standard input and output, a deployed local test token and escrow, and a Linux integration binary built with `TestDesktopTransport`. The driver supplies a fresh provider, the reviewed build and a test signer. Only the Linux transport opens the test daemon's private socket. The production app never loads this transport.

## Native owner panels

Use `python3 -B tests/desktop/owner_panel.py "$APP"` for the [local Mac package](../../apps/desktop/README.md#local-apple-silicon-app). Add an existing, empty preview directory as the last argument to save PNGs with synthetic paths and digests. The driver requires AppKit but never presents a window. It tests the native panels and prompt code in a separate test executable. Both signing flows must show the exact vault path, public key and fingerprints before **Continue** opens the passphrase field. Only **Sign** approves. The test covers cancellation at either step, invalid input, retries and long paths. It uses the packaged Rust authority to create and reopen a disposable vault, then compares the public identities. Foreground focus and physical keyboard input remain outside this check.

## Recovery, local signatures and private storage

Use the signed Apple silicon build as `APP`, an offline Go module cache and a Python installation with TLS 1.3. These checks use private temporary directories, synthetic credentials, disposable owner profiles and local sockets.

```sh
python3 -B tests/desktop/review_terminal.py "$APP"
python3 -B tests/desktop/private_storage.py "$APP"
```

The first runs the desktop broker with a pseudo-terminal in place of Terminal.app. It checks recovery on a second profile, stale sessions, pairing and local payment approval and denial. It sends no transaction. The second runs three voters, two owner devices and a pinned connector on loopback. It checks the real reports against the desktop validators, including writer recovery, export, secret use, grant expiry and revocation. Both WASM operations require a Mac with available worker capacity.

Run `python3 -B tests/desktop/private_storage.py --window "$APP"` to include the [Settings window](private_window.cjs) in the three-voter test. The Electron test host loads the packaged main process, preload and renderer. It selects a disposable vault, answers the review prompts in a pseudo-terminal and checks discovery, file metadata, secret names, the owner key and the wallet address. Keep the test window in front during the run. The signer displays recovery words on its private terminal screen and clears that screen on exit. The window test rejects private values in the page or its input fields.

## Website package

Run `python3 -B tests/desktop/site.py "$APP"` in a graphical Mac session with the pinned Electron test host and the offline Go caches. The test drives the packaged folder picker with disposable selections, checks a changed package is refused, follows links in the script-disabled preview and verifies deployment through separate release and activation approvals. It checks the assigned URL in each approval and captures the copy action without writing the system clipboard. It compares the address with the CLI and checks the deployed image and the three serving clones. The test host supplies dialog choices and the native test helper drives a throwaway owner.

With Google Chrome installed, run `python3 -B tests/desktop/site_browser.py "$APP"`. The CLI check uses the local test signer, packaged tools and a separate temporary Chrome profile for each visit. It tests CSS, JavaScript and a multi-chunk image both before signing and after removing access to the build directory. See the [website fleet](../docker/README.md#test-a-website-package) for provider loss and recovery.

## Mac screen tour

Run the [tour](screens_tour.py) in a graphical session with the local Apple silicon package, the pinned Electron test host in `apps/desktop/.vite/electron-test/` and a reviewed Shift build containing `agent.wasm` and `receipt.json`. Set `GOMODCACHE` and `GOCACHE` if the offline Go caches are outside `.build/`.

```sh
python3 -B tests/desktop/screens_tour.py "$APP" --build "$SHIFT_BUILD" --with-fleet
```

The full run requires all 44 screens. The CLI deploys a private copy of the reviewed Shift component after checking both file digests. The [renderer driver](screens_tour.mjs) opens the packaged app on disposable profiles and checks headings and controls. The Electron test host checks reservation, signing, menu rows and recovery navigation. It cancels the storage discovery dialog and switches between Storage and Secrets using the deployment’s public IDs. For Talk, it cancels once, reviews the exact public message `xyz`, sends it to the Shift agent and checks for `abc` from the serving provider.

The offscreen AppKit test supplies the owner panel. The [fleet test](wasm_fleet.py) uses a test-only signer driver to deploy an agent and capture the moment it goes live. Test windows may appear. No real vault is needed. Use the [source build checks](#build-sign-and-serve-a-wasm-agent) to exercise the offline compiler.

Find the report and captures under `.build/mac-app/tour-*/`. The report distinguishes the offscreen panel from opened screens. Omit `--with-fleet` to skip the signed fleet run. A partial tour reports missing screens and its coverage count. Use `--host-only` in place of `--with-fleet` to check just the six Electron test host screens with a fresh Shift deployment.

## Headless handoff between clients

Use a locally signed Apple silicon package as `APP`. These checks use fresh private profiles and temporary directories. The desktop side uses the production control modules and packaged native peer verifier. No app or owner window opens.

```sh
node apps/desktop/tests/provider-control.mjs "$APP"
python3 -B tests/desktop/headless_owner.py "$APP"
```

The first check covers bootstrap, provider settings, disabled roles and lifecycle controls. The second runs the packaged CLI and desktop transport under macOS sandbox rules that limit network access to the profile socket and block helper execution. A fixture daemon pins a windowless driver to one disposable vault. The Rust authority signs the test release and activation independently. The test checks handoff in both directions, original expiry, replay after restart and an interrupted VM build. The driver never ships in the app. Use the separate native panel test for window behavior.

## Build, sign and serve a WASM agent

Use the [Apple silicon package](../../apps/desktop/README.md#local-apple-silicon-app) as `APP` with the pinned Electron test host in a Mac graphical session.

```sh
python3 -B tests/desktop/wasm_setup.py "$APP" --create
python3 -B tests/desktop/wasm_setup.py "$APP" --create-rust
python3 -B tests/desktop/wasm_setup.py "$APP" --create-typescript
python3 -B tests/desktop/wasm_setup.py "$APP" --create-javascript
python3 -B tests/desktop/wasm_setup.py "$APP" --create-python
python3 -B tests/desktop/wasm_setup.py "$APP" --create-go
```

These checks open visible Bunker windows and owner prompts. Choose only the mode you need. Each pass imports a copy of the selected starter, visits Agents and returns to the editor, compiles in two offline VMs, exercises two different inputs, checks the receipt and verifies that a different deployment probe disables signing. It stages three local providers, activates them and stops them. A disposable AppKit driver fills secure fields and the Electron host chooses test paths and confirms dialogs. The packaged Rust signer, Go tools, VM compiler and Wasmtime worker execute locally. The fixture retains renderer screenshots and a verified public copy of the source, request, receipt and component. Reuse that output for [MCP deployment checks](../../tools/harness/README.md#boundaries-and-verification).

For the selected package, `python3 -B tests/builder/mac_recipe_denials.py "$APP"` checks a changed Rust lockfile and two invalid TypeScript projects. It needs the same free memory as a regular build. An admission refusal cannot establish compiler rejection. For JavaScript, Python and Go run `python3 -B tests/desktop/wasm_recipe_refusal.py "$APP"`. It checks each unsupported import against the expected first-VM refusal and requires that only the original request remains.

## Developer console

With the existing local Electron test host and native addon in `apps/desktop/.vite`, run `pnpm --filter @bunker/desktop run build` then `node tests/desktop/developer.mjs` on Apple silicon. The [driver](developer.mjs) creates private, disposable application data and opens the production-built renderer. Its [test entry](developer.cjs) substitutes file selections using real temporary files. It exercises focused native clicks, cancellation with and without a loaded file, an unapproved programmatic request, read-only source, ordinary and hostile transcripts, close, and compact layout.

The hostile log includes title, hyperlink, cursor, screen and clipboard commands. The test requires the expected visible text and rejects payload leakage, blocked styling, navigation, extra windows, copy or cut events and attempted browser clipboard writes. It never reads the Mac pasteboard. Private screenshots are saved under `.build/desktop-review/developer-*/`. This is a local Electron integration check with a substituted dialog. It does not automate the OS file chooser.

## Packaged Apple silicon app

Build the [local app](../../apps/desktop/README.md#local-apple-silicon-app) and set `APP` to the printed absolute path under `.build/mac-app/run-*/out/Bunker-darwin-arm64/`. Use the freshly built output from this trusted workspace. The adjacent integrity manifest is local build evidence only.

```sh
python3 -B tests/desktop/package_smoke.py "$APP" --inspect
```

Omit `--inspect` for the headless variant. Both modes check the native inventory and macOS signature, create a private temporary profile, copy the public reference and hardened worker into it, start the packaged daemon and reject a second launch. After drain and stop, the same profile must have the same public peer identity and a later generation. The check needs enough available capacity for the paper service.

The graphical variant opens the packaged app with isolated Electron data. The [window check](package_window.mjs) uses private child pipes to compare the displayed profile ID and generation with CLI status, captures just that page under `.build/mac-app/screen-*/` and sends SIGTERM to its own Electron process. This tests process loss. The separate development checks exercise the Quit menu. The daemon must remain ready, return `p002` and `p003` for the search and stop cleanly. The harness disposes of its own temporary profile.

### The agent's story

Run `python3 -B tests/desktop/app_story.py "$APP"`. It starts a throwaway node in the app's own data folder, deploys one agent from a test command line and opens the packaged app on it. The [window check](app_story.mjs) reads the Bunker screen, the agent list and the agent's page. It kills one clone and expects the story to say that the clone went dark and that the agent escaped. It stops the daemon and expects every screen to say when the agent was last seen alive, with no claim that it is alive, then starts it again. Screenshots go under `.build/mac-app/screen-*/`. Nothing is signed in a native window, so it also runs while the screen is locked.

### Deploy from a link

Run `python3 -B tests/desktop/deploy_link.py "$APP"`. A small server on this computer stands in for both GitHub hosts, and the test command line is linked to use it. The check deploys a starter project from a link, expects the exact commit in the plan, in `show`, in `ls` and on the agent's page in the app, counts the three requests, restarts the node and refuses an unsupported project, a folder without a project, a missing repository and a plain `http` link before the builder starts. With `--follow` it then moves the stand-in to a new commit and expects it built and shown while the first version keeps answering, one build for one commit, a commit that can't be built said so after two requests, the daemon's own look a minute after a restart, and following turned off and on. It makes no request to the internet.

### First-run menu and reconnect

Run `python3 -B tests/desktop/package_start.py "$APP"` with the same prerequisites and the verified local development Electron host. The test loads the packaged ASAR in the development host and simulates native confirmations and a screen lock. Cancel and interrupted consent must leave the node profile absent. Two clicks on the same command must result in one confirmation and one successful first boot. The test uses the real private profile, daemon, credentials and native socket connector.

After the fixture quits, the CLI must still reach generation 1. The test then opens the unmodified packaged app without a profile selector using the same disposable application data. The profile ID and generation must match the CLI. The runner explicitly drains and stops only its temporary node. Both window captures go under `.build/mac-app/screen-*/`. This check never registers a login service or changes the user's real profile.

### Agent review

From `node`, use the absolute path printed by `apps/desktop/package_mac.py`. Use a freshly built bundle with matching schema and dependencies.

```sh
GOWORK=off GOPROXY=off GOTOOLCHAIN=local BUNKER_TEST_REVIEW_APP="$APP" \
  go test -mod=readonly -tags=integration -race -v -count=1 -timeout=75s \
  -run '^TestDesktopReview$' ./internal/workflow
```

The [fixture](../../node/internal/workflow/desktop_review_darwin_test.go) checks the bundle and signature, sets up a temporary profile, signs two public generations, revokes the latest one and queues signed model and email requests. No external connector receives a request. The packaged CLI and [Electron window](agent_review.mjs) must match. The test checks the alert list, grants, history details, narrow layout, tab switching and a second CLI read. Only synthetic identifiers appear in the saved local captures.

### Managed provider limits

Run `python3 -B tests/desktop/provider_limits.py "$APP"` with the same Mac package and development Electron host. The fixture verifies the package inventory, substitutes native dialog responses and uses a private profile. Cancellation must leave the profile absent. Paused must refuse paper startup. Standard then Expanded must change the settings, and the limit editor must be unavailable during a running boot.

Compare the authenticated CLI and packaged renderer across two ordinary starts and one paper start. The first two retain four slots. The paper boot allows one job without traffic while the saved settings stay unchanged. The test captures wide and compact Provider views, reopens the unmodified packaged app, checks search and document output and issues another CLI search after the window exits. No hosted account, peer or vendor service is involved. Battery and expired readings are covered separately using controlled scheduler signals and renderer tests.

### Packaged local Wasmtime search

Run `python3 -B tests/desktop/package_start.py "$APP" --paper` to exercise the opt-in checkbox. The runner verifies that the option defaults to off, simulates checking it for the confirmed start, quits and reopens the actual app. It enters `search`, checks for exactly p002 and p003, opens p002 and compares its title with Encrypted search. The CLI must still retrieve both IDs after the window exits. No node settings or worker installation are written by this mode. The same check without `--paper` requires the search view to be absent.

### Installed app and provider capacity

Run `python3 -B tests/desktop/test_mac_install.py` for the installer refusal cases. Follow the [local installation instructions](../../apps/desktop/README.md#install-the-local-build) and retain the original build directory for comparison. Connect the Mac to power. Run `python3 -B tests/desktop/package_start.py local/Bunker.app --paper --provider`. The same test also accepts the original packager output. The provider option simulates native consent, cancellation, duplicate clicks and a screen lock while the managed node runs. A passing result requires the real packaged daemon, validator, worker and paper component. The generation must stay unchanged, with zero peers and no new provider configuration or paper files in the local profile.

## Plan preview and status

Run from the project root with the locked workspace dependencies, Node headers and a C compiler. Both checks use disposable profiles and private Unix sockets. The second requires a graphical session with the [verified local Electron runtime](../../apps/desktop/README.md#local-integration-checks).

```sh
make go-build
pnpm --filter @bunker/desktop run test:control
pnpm --filter @bunker/desktop run test:electron
```

- **Control client** runs the bundled main-process client under Node against the regular daemon. It compares the effective [paper-index plan](../../paper-index.yaml) and its full SHA-256 digest with `bunker plan`. A temporary copy changes `fuel_per_event` to `9007199254740993`. Both clients must preserve the quantity and agree on a new digest. The test exercises malformed YAML, an incorrect role, a substituted disposable credential, cancellation and a stale generation after restart. Separate synthetic peer cases cover transport failures.
- **Electron** builds the desktop, opens a disposable window and loads the bundled example through **Plan review**. It checks the [reference digest](../../protocol/README.md#deployment-plan-and-authorization), three instances, two remote copies, 28,800 seconds, zero spend and zero guest effects. Editing the duration to 7,200 seconds must remove the prior digest and produce a different one after preview. A zero duration must leave an error without a stale digest. A multibyte edit above 128 KiB must preserve the previous draft and disable preview. **Clear** resets the editor. The test also checks the restricted bridge, navigation restrictions and daemon lifetime. It scripts native confirmation choices and intercepts notification requests.

Run `node apps/desktop/tests/electron.mjs --plan --capture` for the focused approval workflow. This also needs the Rust authority in `target/debug`. The two CLI previews must match Electron. Only the revalidated public request leaves the temporary Electron harness. A separate [fixture signer](../sdk/approval.py) accepts the reviewed reference digest and the proposed deadline. A fresh daemon registers the signature for the original manifest. The same signature must fail for the shorter duration. This path grants no build attempt, artifact approval or deployment.

## Optional renderer captures on macOS

The default runs save no screenshots. To record the fixture views, use an unprivileged graphical session and the same prerequisites as above. Run these commands in order from the project root.

```sh
node apps/desktop/tests/electron.mjs --capture
node apps/desktop/tests/electron.mjs --peers --capture
```

The first command builds the application and records `ready.png`, `review.png` and `draining.png`. The second reuses the build and records `peer-connected.png`. Each successful run prints its own fresh `.build/desktop-review/run-…/` directory. Directories use mode `0700` and each single-link PNG uses `0600` with an 8 MiB ceiling.

The temporary test entry uses `webContents.capturePage()` on the isolated Bunker renderer only. It checks the window source, disposable profile, generation, cursor and expected screen. Connection details stay closed. The plan capture requires the exact bundled public example text and expected plan digest. Changing the example's comments can change its source hash while leaving the plan digest unchanged. Review both pins in [the capture helper](../../apps/desktop/tests/review.cjs) when changing the fixture. The capture option is unavailable for paper queries or supervised jobs.

## Comparing a signed launch with the CLI

On an unprivileged Mac with local toolchains, cached dependencies, a working Electron runtime and a foreground graphical session, run `CARGO_NET_OFFLINE=true make mac-launch-check`. Both [fixed placement](../../node/internal/provider/leases/launch_process_darwin_test.go) and [scheduled handover](../../node/internal/provider/leases/handover_process_darwin_test.go) use real CLI commands and independently paired disposable profiles. The runner compares a hash of the six public fields and any three scheduled fields with the authenticated CLI response. It checks foreground Space-key refresh, expiry, recovery, reconnect and layout at a width of 520 pixels.

An independent visual review can run with already built binaries and the same approved Electron runtime. From `node`, run the following command.

```sh
GOWORK=off GOPROXY=off BUNKER_TEST_PROVIDER_DESKTOP=visual \
  go test -mod=readonly -race -v -count=1 -tags=integration -timeout=310s \
  -run '^TestDaemon(Launch|Handover)$' ./internal/provider/leases
```

The visual review compares the rendered evidence and schedule, checks reconnect and expiry, and saves owner-only application captures in `.build/desktop-review/run-*/launch.png`. It deliberately sends no keyboard input. A successful visual review leaves foreground keyboard behavior unverified. Only the full target exercises that interaction.

## Peer status before and after Electron quits

On macOS, run `pnpm --filter @bunker/desktop run test:electron-peers` after the standard Electron check above. The peer workflow reuses the built application and binaries. It needs IPv4 loopback access.

Two independent profiles collect their public identities offline. They restart with mutual invitations on IPv4 TCP loopback. The renderer must show zero connected peers, then one. CLI status and watch must agree with the desktop snapshot and cursor. After quitting Electron, both daemons must retain the same process IDs and boot generations and remain connected. Stopping the second daemon must return the first node's count to zero. This exercises peer discovery by explicit invitation on one Mac. Remote application serving and physical sleep require independent tests.

## CLI paper queries before and after Electron quits

Use an unprivileged graphical macOS session, Go with cgo, Rust 1.93.0 with the Wasm target, a C compiler and the [verified local Electron runtime](../../apps/desktop/README.md#local-integration-checks). Run from the project root after installing the locked dependencies.

```sh
make native reference
pnpm --filter @bunker/desktop run test:electron-paper
```

The test starts the regular Go daemon in a disposable profile with one job slot, a 512 MiB memory reservation and 128 MiB of staging space. It checks the public component against `sdk/rust/paper-index/component.sha256`, signs a private copy of the locally built Rust worker with an ad hoc hardened runtime signature, and pins that copy by SHA-256. The daemon checks the pin and sandbox requirements before each invocation. A missing security control or unavailable live capacity fails the test. The developer signature supplies no independent proof of who built the executable.

Electron opens an authenticated status window on the existing daemon. The test checks the desktop role, the restricted renderer bridge and the profile ID and boot generation against the CLI. The profile has no desktop lifecycle credential. Only the CLI calls `bunker invoke search search`, once with the window open and again with a fresh request ID after the Electron process has exited. Both replies must contain p002 and p003 in that order, match the component digest, and leave the same daemon PID and generation with zero active jobs and no staging files. The CLI then stops the disposable daemon.

This is a local development check using the public corpus. A temporary Electron main entry coordinates the two calls and selects Quit through the native menu. It adds no renderer methods. Anyone with unrestricted access to the profile could read its credentials, so the test assumes a trusted main process and local account.

## Supervised jobs during window close, renderer crash and application quit

Use an ordinary macOS cgo build of the CLI, the locally built debug Rust worker and the public paper-index Wasm component. From the project root run `python3 -B tests/desktop/build.py` to produce `.build/bin/bunkerd-fixture`. The build pins the current local worker digest. Rebuild the fixture after rebuilding the worker. The fixture verifies the public component digest independently and applies an ad hoc hardened runtime signature to a private copy of the worker. It uses no signing identity.

Run `python3 -B tests/desktop/smoke.py` to exercise three jobs and authenticated CLI status without a GUI. Run `pnpm --filter @bunker/desktop run test:electron-jobs` to automate the same jobs with Electron. To use the fixture manually, start it from the project root.

```sh
.build/bin/bunkerd-fixture run --profile "$PROFILE" --desktop-lifecycle --fixture-control "$CONTROL"
```

Use separate, disposable absolute paths for a fresh profile and an existing owner-only 0700 control directory. Create empty `start-1`, `start-2` and `start-3` files in order, waiting for `done-N` before advancing. Each job obtains a single real scheduler reservation with synthetic telemetry. After a 2.2-second admission hold for the UI action, the daemon launches the sandboxed Wasmtime worker. It requires the public query to return p002 and p003 without effects. It creates a private completion marker only after worker exit and reservation release. Verify `activeJobs` transitions from zero to one and back to zero using the CLI.

These controls exist only in the `bunker_fixture` build on macOS with cgo. Normal builds have no trigger flag or synthetic workload.
