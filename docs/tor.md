# Test an onion origin on loopback

`bunker browse-public --tor-offline` lets you check how the public paper index answers requests addressed to a fresh v3 onion origin. The daemon registers the service in a disposable Tor process with networking, descriptor publication and SOCKS disabled. **The address is unreachable from the Tor network.** The check sends HTTP directly to the local port Tor would forward to. It establishes neither circuit connectivity nor anonymity.

## Run a session

Use the [invited reader setup](development.md#read-an-invited-public-service) and confirm a native query first. The daemon needs a trusted Tor executable at `/opt/homebrew/bin/tor` on macOS or `/usr/bin/tor` on Linux. It ignores installed Tor configuration and starts a separate process for each session. If Tor is missing or fails the offline checks, the session fails.

```sh
.build/bin/bunker browse-public "$uri" --public --tor-offline \
  --profile "$profile_dir" --activation "$schedule_sha256"
```

Keep the single JSON line private. Its `url` contains a temporary read token after the `#`. The remaining fields are `generation`, `expires_at`, `tor_offline` and `loopback_port`. To test the forwarded hop, connect only to `127.0.0.1` on that port. Use the onion host as the HTTP `Host`, the matching HTTP origin as `Origin` and the fragment as `X-Bunker-Session`. Never resolve the hostname or pass the token in a request URL.

The [reader limits](interfaces.md#local-public-browser-reader) still apply. Only the bundled page and public `/search` and `/document` queries are available. Providers can read the input. Tor stays offline while the enrolled reader uses its existing peer connections. The agent receives no proxy or new network permissions.

Stop with Ctrl+C. The daemon closes the listener and removes the temporary Tor state. A session also ends when its authenticated control stream closes, the signed schedule expires or 15 minutes pass, whichever comes first.

## Verify the complete local path

On Apple silicon, follow the [native build instructions](development.md#native-builds) and run `make native reference` to prepare the binaries and reference paper component. With an installed Tor binary and cached Go dependencies, run the following from the repository root.

```sh
cd node
BUNKER_TEST_TOR_OFFLINE=1 GOWORK=off GOPROXY=off \
  go test -mod=readonly -tags=integration -race -v -count=1 -timeout=150s \
  -run '^TestDaemonOfflineTorAdapter$' ./internal/provider/leases
```

The [integration test](../node/internal/provider/leases/tor_process_darwin_test.go) places a signed paper index on three local daemons, restarts one provider and enrolls a fresh reader. It checks native reads before and after the onion session. The session returns `p002` and `p003` for `search`, looks up `p002`, refuses an unrelated host and a management route, then verifies shutdown. The test keeps the session link in memory.
