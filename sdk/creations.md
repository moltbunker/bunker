# Creations for coding agents

Prepare a public token draft on the local computer, resume it after interruption and read creator earnings from a local catalog. A claim request returns a link for owner review. None of these clients opens the link, signs or sends a transaction.

Use an operator-selected, absolute path to the installed `bunker` CLI. These clients run on the host. No guest imports or wallet credentials are needed. Never let a model choose the executable, environment or home directory. For a tool-only integration, use [MCP over stdio](../tools/harness/README.md#creations).

## TypeScript

Use a TypeScript-aware Node.js runner with the [workspace package](typescript/package.json). The optional second argument accepts `signal` and `timeoutMs`.

```ts
import { Creations } from "@bunker/sdk/creations";

const client = new Creations({ binary });
const result = await client.request({
  action: "prepare", agent: "pulsar", name: "Pulsar Scout",
  symbol: "PULS", category: "Research",
});
const id = result.drafts?.[0]?.id;
if (id) {
  const review = await client.request({ action: "launch", id, account });
  // Present review.reviewUrl to the owner. Check status after wallet review.
}
```

## Python

Add [sdk/python](python/) to the host application's import path. Use the standard library with Python 3.9 or later.

```python
from bunker_creations import Client

client = Client(binary)
result = client.request({"action": "drafts"})
for draft in result.get("drafts", []):
    print(draft["symbol"], draft["id"])

async def earnings(public_account):
    return await client.request_async({"action": "earnings", "account": public_account})
```

Use `request_async` inside an event loop. Both methods accept a `timeout` in seconds.

## Go

The standalone [Go module](go/creations/) uses only the standard library. In the host application's module, require `bunker.local/sdk/creations v0.0.0` with a local `replace` pointing to this checkout's `sdk/go/creations` directory.

```go
import "bunker.local/sdk/creations"

client := creations.Client{Binary: binary}
reply, err := client.Request(ctx, creations.Request{
    Action: creations.List, Account: publicAccount,
})
if err != nil {
    return err
}
for _, market := range reply.Markets {
    fmt.Println(market.Symbol, market.Claimable)
}
```

## Request format

Each CLI exchange sends a single JSON object to `bunker creations request` on standard input and reads one JSON result. Set `version` to `1` when invoking the CLI directly. The SDK supplies it automatically. All other request fields are strings. Extra fields are rejected.

```json
{"version":1,"action":"prepare","agent":"pulsar","name":"Pulsar Scout","symbol":"PULS","category":"Research"}
```

| Action | Required fields | Result |
| --- | --- | --- |
| `prepare` | `name`, `symbol` | One local draft and `reviewUrl`. Optional `agent`, `category` and `description`. |
| `drafts` | None | `drafts` with stable 32-character lowercase hex IDs. |
| `resume` | `id` | One saved draft and `reviewUrl`. |
| `launch` | `id`, `account` | A V3 wallet `reviewUrl`, `chainId`, `deployment`, `account`, `agentId` and the matching draft. |
| `launch_status` | `id`, `account` | The same identifiers and draft with `status`. When observed, includes `token` and `poolId`. |
| `list`, `earnings` | `account` | Creator `markets` with `poolId`, `token` and exact decimal strings for `earned`, `claimed` and `claimable` BUNKER. |
| `activity` | `account` | Up to 100 `events` with kind, transaction hash, block and Unix time. |
| `claim` | `account`, `poolId` | One matching market with unclaimed fees and a browser `reviewUrl`. |

Use a public wallet address and the full pool ID from `earnings`. Never pass a private key, seed, signature or approval. Keep BUNKER amounts as strings or exact decimals. Empty result arrays may be absent. Unavailable or stale data returns an error.

A draft takes a trimmed public name up to 48 UTF-8 bytes and a symbol of 2–10 uppercase letters or digits starting with a letter. Choose Research, Monitoring, Development, Creative or Other. The default is Other. A plain description can contain up to 1,000 UTF-8 bytes. The local agent label stays out of the review link. It grants no launch authority. The link encodes the public details. Keep unrelated data out of it.

The CLI and these clients share drafts for the current OS account. Identical inputs return the same draft. Each request has a 15-second deadline or a shorter caller limit. After a lost draft reply, check `drafts` and use `resume`. Local market and fee commands use port 4350 on chain 31337.

For [Base Sepolia V3](../docs/creations.md#base-sepolia-v3), configure the Launcher first. Use the same draft ID and public issuer for both actions. In Go, use `creations.Launch` and `creations.LaunchStatus`. The SDK reads the CLI's operator settings before checking the result against them. Only the home directory, local service port and optional V3 origin and deployment settings reach the CLI. Never take those settings from a model. Treat `recent` as provisional and compare `finalized` against the wallet receipt. A `not_found` response never authorizes another transaction.

## Verify the clients

From the repository root, run the three SDKs and standalone MCP against a trusted CLI. This creates temporary homes for the drafts. Use the installed workspace dependencies, Python, Node.js and Go.

```sh
python3 -B tools/harness/check_creations.py "$BUNKER"
```

The offline check covers prepare, duplicate submission, listing and recovery. With a disposable local catalog on port 14310, provide a public address for the account views. Add a pool with positive claimable fees to check the review link without submitting a claim.

```sh
python3 -B tools/harness/check_creations.py "$BUNKER" --account "$ACCOUNT" --pool "$POOL"
```
