# Creations

[Mac app](../apps/desktop/README.md#creations) · [SDKs](../sdk/creations.md) · [MCP tools](../tools/harness/README.md#creations)

Open `bunker create` or press `c` in the dashboard. Use the arrow keys to select a row. Enter leaves the dashboard and opens the prompt. You can also use individual commands in scripts.

## Start a project

| Command | Result |
| --- | --- |
| `bunker create agent pulsar --lang rust` | Ask the running node for a starter project and a test. Equivalent to `bunker new pulsar --lang rust`. |
| `bunker create website ./dist --out ./atlas` | Check and pack the built folder. Preview it with `bunker site preview ./atlas`. |
| `bunker create token --agent pulsar --name "Pulsar Scout" --symbol PULS --category Research` | Save an unsigned draft and print a local review link. |

Agent builds and website packages use the usual [deployment](../README.md#cli-reference) and [site](sites.md) approval paths. A token does not start an agent, purchase runtime or publish a website.

## Drafts and recovery

The agent label is an optional local reference. Choosing it never proves ownership. Supply both `--name` and `--symbol` explicitly so that a local label cannot become public by accident. Check the printed values before opening a link.

- Use `bunker creations drafts` to find the ID, then `bunker creations resume ID` to reopen the saved details. The same inputs produce the same ID. Changing a field creates a separate draft.
- Use `bunker creations drafts --actor codex` to see an assistant's proposals. Supply the same `--actor` to `resume` or `discard`. Other namespaces are `claude-code`, `mcp` and the default `local` for the desktop, human CLI and SDKs.
- `bunker creations discard ID` asks before removing the local file. It cannot revoke a wallet signature, undo a claim or remove a registered token.
- Each namespace stores up to 100 drafts under `~/.bunker-creations/`. These are private files on this computer, intended only for public token metadata. The namespaces share one OS account. The review link can remain in browser history. Never include a key, recovery phrase, signature or private agent data.

## Base Sepolia V3

Use the public issuer address of the wallet that will create the token. Obtain the HTTPS origin and the lowercase deployment digest from a trusted operator for a reviewed V3 installation. Verify them independently. A link from an agent or a catalog response cannot configure this destination.

```sh
bunker creations launcher --origin "$ORIGIN" --deployment "$DEPLOYMENT"
bunker creations launcher
bunker creations launch "$ID" --account "$ACCOUNT"
```

The first command checks the build marker, chain 84532 and deployment manifest before saving the pair locally. The second shows the saved settings. The last checks the installation again and prints a review link. For another client's draft, add its `--actor` to both launch commands. A missing pin, older Launcher, redirect or changed deployment stops the review.

Open the link on the device with your wallet. Verify the origin and compare the name, symbol, issuer and fees. V3 uses a single direct launch. Connecting the wallet and opening the form do not issue a token. Review the simulation before deciding whether to approve the transaction. Only the name, symbol, issuer and network details go into the V3 fragment. Keep links out of logs and chat history.

```sh
bunker creations launch-status "$ID" --account "$ACCOUNT" --json
```

The lookup uses the chain, controller, issuer and symbol to locate the agent ID. A `recent` result can disappear in a reorganization. `finalized` means the pinned catalog reports the market in finalized events. Check the returned token and pool against your wallet receipt. `not_found` means the index has no matching entry yet. After any interruption, inspect the wallet receipt before considering another attempt. The clients never resubmit a launch.

The operator can supply `BUNKER_CREATIONS_ORIGIN` and `BUNKER_CREATIONS_DEPLOYMENT` together for a session. Unset both to use the saved profile. Only isolated rehearsals use `http://127.0.0.1:14532`. No RPC credentials, wallet keys or contract addresses belong in a draft.

## Local wallet review

Use a compatible local Launcher on `127.0.0.1:4350` with a disposable wallet on chain 31337. The local draft fragment contains the name, symbol, category and description. The browser checks the fields, clears the fragment and shows an editable form. For a previous installation set `BUNKER_CREATIONS_PORT=4310` and enter the details manually if needed.

Review registration first. Review the separate launch terms, including gas and liquidity, before any issuance. If you already registered, continue the existing token from that wallet in Launcher. If a transaction was interrupted, check its receipt there before taking another action. A local draft is never proof that a transaction completed.

## Check tokens and fees

These commands read the local chain only. Use your public test address for `ACCOUNT`. Copy the complete pool ID from earnings for `POOL`.

```sh
bunker creations list --account "$ACCOUNT"
bunker creations earnings --account "$ACCOUNT" --json
bunker creations activity --account "$ACCOUNT"
bunker creations claim --account "$ACCOUNT" --pool "$POOL"
```

The catalog shows issued tokens for that creator. Earnings are exact decimal BUNKER amounts. Activity shows up to 100 recent events for that wallet. A claim request only returns a link to the matching fee panel. It requires a positive balance. Check the selected creator, pool and amount in Launcher, then approve separately in your wallet. Refresh earnings and activity to confirm settlement.

Drafts remain usable offline. If the catalog is unavailable, stale or inconsistent, refresh after the local service catches up. For a separate local test stack, set `BUNKER_CREATIONS_PORT=14310` before starting a client. Keep the same stack, account and deployment throughout a review.
