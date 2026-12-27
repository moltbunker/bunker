# Bunker TypeScript client

Use `@bunker/sdk/local` from a trusted Node.js application with a TypeScript-aware bundler or runner. It calls the installed CLI and never accepts a vault passphrase. For the separate Wasm example, see [TypeScript guest compatibility](guest/README.md).

Use [`@bunker/sdk/creations`](../creations.md#typescript) to draft a token, request a Base Sepolia V3 wallet review, track issuance or read a public wallet's local markets, earnings and activity.

## Local Node controller

The `@bunker/sdk/local` entry point requires a trusted local process with operator permission to run the installed CLI. Supply an absolute CLI path and an absolute enrolled profile directory. Keep both out of browsers, guest code and untrusted input. The adapter starts only fixed commands with an empty environment. It never uses a shell.

```ts
import { LocalBunker } from "@bunker/sdk/local";

const local = new LocalBunker({ binary, profile });
const draft = await local.plan(manifestPath);
const approval = await local.approve(manifestPath, signedApprovalPath);
if (approval.plan_sha256 !== draft.plan_sha256) throw new Error("Plan changed");
const intent = await local.deploy({
  id: durableRequestId,
  digest: draft.plan_sha256,
  approval: approval.approval_id,
});
const snapshot = await local.inspect(intent.deployment_id);
```

Obtain the signed plan file separately from the owner. Persist the exact request ID, digest and approval ID before calling deploy. A newly recorded intent is pending with zero ready instances and zero retained copies. Placement and activation require the [separate approvals](../../docs/development.md#prepare-and-commit-a-launch). Use `cancel(deploymentId)` to cancel a pending intent, and `inspect` to confirm the final phase. Aborting a client call only interrupts the wait and its local process. It cannot undo accepted work.

Local commands accept an optional `{ signal, timeoutMs }` object. The default timeout is five seconds. Commands return typed `BunkerError` failures with a sanitized kind and optional status and operation ID. A local `UnconfirmedMutationError` means the outcome is unknown. Reconcile deployment using the original ID and exact inputs. Inspect a cancelled intent before taking further action. Do not retry with a new ID. Keep fields represented as decimal strings lossless, including explicit zero values.

### Authorized models and tools

Use `LocalBunker.workflow` from the trusted Node controller with a workflow-enabled daemon. The signed request selects one approved binding, `model-complete`, `email-send` or `repository-read`. The client accepts no destination URL or credentials. Obtain the signed packet and its stable 64-character lowercase hex operation ID from the authorized workflow. Keep that ID for the entire operation and use a fresh RPC ID for each call.

```ts
import { randomUUID } from "node:crypto";
import { LocalBunker, UnconfirmedMutationError } from "@bunker/sdk/local";

const local = new LocalBunker({ binary, profile });
const { generation } = await local.status();
const target = { generation, operation };
const submitted = await local.workflow({
  ...target, id: randomUUID(), action: "submit", packet: signedPacket,
});
if (submitted.phase === "queued") {
  try {
    const result = await local.workflow({ ...target, id: randomUUID(), action: "dispatch" });
    displayPhase(result.phase);
  } catch (error) {
    if (!(error instanceof UnconfirmedMutationError)) throw error;
    const current = await local.workflow({ ...target, id: randomUUID(), action: "status" });
    displayPhase(current.phase);
  }
} else {
  displayPhase(submitted.phase);
}
```

| Phase | Next step |
|---|---|
| `pending_approval` | For email only. Obtain a separate owner signature for the exact operation, then use `action: "approve"` with that signed packet. |
| `queued` | Dispatch manual calls explicitly. The owner daemon dispatches scheduled calls when due. |
| `cancelled` | The schedule was withdrawn before delivery. The operation ID remains spent. |
| `uncertain` | Pause and obtain a signed completion receipt from the original recipient. Use `action: "reconcile"` with that packet and the same operation. Repeating the operation under another ID can duplicate a real effect. |
| `completed` | Consume `Buffer.from(result.reply, "hex")` privately. Earlier phases have an empty reply. |

For [one-shot delivery](../../protocol/workflow.md#one-shot-delivery), use `action: "schedule"` with a signed version 2 packet. Use `action: "cancel"` with the same operation ID and a fresh request ID to withdraw a pending or queued schedule. A version 1 call still requires `submit` and manual dispatch.

Submit, schedule and reconciliation packets are `Uint8Array` values of 1 to 32,768 bytes. Approvals accept 1 to 4,096 bytes. They travel through a private stdin pipe. Never log the packets, raw replies or full result objects. A workflow timeout must be between 1 and 15,000 ms and defaults to 5,000 ms. Aborting a call cannot recall an effect. If the daemon restarted, refresh `generation` before checking the same operation. The SDK performs no automatic retries.

## Checks

From the project root, run `pnpm exec tsc --noEmit -p sdk/typescript/tsconfig.json` and `pnpm exec vitest run tests/sdk/workflow.test.ts`. The [workflow tests](../../tests/sdk/workflow.test.ts) exercise CLI responses and interruptions with a simulated child process. The [local deployment test](../../tests/sdk/local.integration.test.ts) requires the Mac CLI, daemon and Rust authority builds.
