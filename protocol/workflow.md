# Local workflow bindings

The authenticated CLI can ask an owner Mac to deliver a signed agent request to one locally configured recipient. The owner supplies the connector, trusts it with the request plaintext and keeps any service credentials there. The daemon distributes no credentials. This profile requires macOS with cgo, a running owner daemon and a local connector for delivery. It excludes peer networking, provider, relay and guest execution roles. Electron and the portal have no workflow permission. Opting in to the [local review](README.md#node-review) separately discloses only binding states, expiry and aggregate queue counts to the desktop.

## Provision the owner profile

Use an existing initialized profile with a pinned node identity and enrolled CLI. Keep the canonical absolute directory private, mode `0700`, without symlinks or extended ACLs. Install two owner-only regular files with one link each, mode `0400` or `0600` and no extended ACLs.

| File | Contents |
|---|---|
| `workflow.key` | 32 random raw bytes for the encrypted journal. All-zero keys are invalid. Keep an independent protected backup. The daemon never regenerates the key. |
| `workflow.cbor` | Unsigned deterministic enrollment, at most 65,536 bytes. Independently pin its SHA-256 digest after owner review. |

Provision the owner public key, network and enrollment digest through a trusted channel independent of the submitted request. Use lowercase hex for both 32-byte pins.

```sh
bunkerd run --profile ABS --owner OWNER_PUBLIC_HEX --owner-network NETWORK \
  --workflow-sha256 ENROLLMENT_SHA256
```

## Wire records

Use the [v1 deterministic CBOR and COSE Sign1 profile](README.md). Each row lists **all map labels in order starting at 1**. Keys and digests are 32-byte byte strings. Certificates, envelopes and replies are byte strings. Times are exclusive Unix-second expiries. `H(x)` means SHA-256 of the exact bytes of `x`.

| Record | Values in label order |
|---|---|
| [Enrollment](../node/internal/workflow/workflow_types.go) | `bunker/workflow-enrollment`, 1, network, owner key, node audience key, agent subject key, policy generation, H(policy head payload), signed policy head, H(journal key), array of 1–3 bindings |
| Binding | name, target alias, DER leaf certificate, recipient signing key, owner-signed direct grant |
| [Agent-signed call](../node/internal/identity/workload/workflow_types.go) | `bunker/workflow-call`, 1, network, audience, head digest, operation ID, binding name, target alias, destination digest, expiry, input text, reply byte limit, wall milliseconds, amount in microunits, owner key, H(signed grant envelope) |
| Agent-signed schedule | Same call with version 2 at label 2 and a signed `NotBefore` Unix second at label 17. Version 1 omits label 17. |
| Owner-signed approval | `bunker/workflow-approval`, 1, H(signed call envelope) |
| Unsigned dispatch | `bunker/workflow-dispatch`, 1, signed call envelope, signed approval envelope for email or CBOR null otherwise |
| Recipient-signed completion | `bunker/workflow-completion`, 1, H(entire encoded dispatch), reply bytes |

Use distinct owner, audience, subject and recipient Ed25519 keys. Each binding name occurs once. Targets match `^[a-z][a-z0-9-]{0,62}$`. The connector resolves the exact alias to a fixed target. The owner signs the [policy head and grant](../node/internal/policy/policy_types.go) with envelope limits of 16,384 and 4,096 bytes respectively. Both authorize the same scope with operation `Workflow` (6), class `OwnerPrivate` (3), phase mask 15 and delegation depth zero. Hash each of these deterministic CBOR arrays to derive its scope digest.

| Scope field | Array |
|---|---|
| Resource | `["bunker/workflow-resource", 1, name, target]` |
| Destination | `["bunker/workflow-destination", 1, name, recipient_key, H(certificate)]` |

The agent signs a fresh nonzero 32-byte operation ID and an expiry within its grant. Policy and grant may narrow the per-call ceilings of 16,384 input bytes, 1–16,384 reply bytes and 1–5,000 ms. Fuel, Wasm memory and spend are zero. `repository-read` accepts only `HEAD`. `model-complete` and `email-send` require nonblank UTF-8 without `://`, Unicode format characters or controls except LF and tab. For email, the separate owner signer uses [ReviewEmail](../node/internal/workflow/recipient.go) with independently trusted enrollment, reviews the authenticated call and resolved destination, then signs the returned approval payload.

## CLI and recovery

```sh
bunker workflow ACTION --profile ABS --generation BOOT --id REQUEST_ID \
  --operation OPERATION_HEX --timeout 15s
```

Read the current daemon generation with `bunker status --profile ABS`. Use a fresh [control request ID](protobuf/bunker/control/v1/control.proto) for every invocation. Keep the same 64-character lowercase hex operation ID across retries and restarts. Pass packets on stdin as one lowercase hex line, with optional final LF. Limits below apply after hex decoding. Keep stdin and stdout private.

| Action | Packet | Result |
|---|---|---|
| `submit` | Signed version 1 call, 1–32,768 bytes | Email enters `pending_approval`. Other calls enter `queued`. Dispatch is manual. |
| `schedule` | Signed version 2 call, 1–32,768 bytes | The same approval rules apply. The owner daemon attempts delivery when due. |
| `cancel` | None | Cancels a pending or queued schedule. A successful response has phase `cancelled`. |
| `approve` | Signed approval, 1–4,096 bytes | Queues the exact approved email. |
| `dispatch` | None | Attempts delivery only from `queued`. An absent or refusing socket leaves the operation queued. |
| `status` | None | Reads the authenticated journal entry without sending. |
| `reconcile` | Signed completion, 1–32,768 bytes | Resolves `uncertain` or confirms an identical recorded completion. |

Success emits one JSON line with `operation`, `binding`, `phase` and `reply`. The reply is empty until `completed`, then lowercase hex. After cancellation, timeout or restart, check status first. The daemon commits `uncertain` before writing application bytes. Delivery may have occurred. Obtain the recipient's saved completion and reconcile before expiry. Never retry an uncertain effect under a new ID. All actions require current authorization, including status and reconciliation. Expired operations can remain unresolved.

## One-shot delivery

Sign a new operation with the [workload signer](../node/internal/identity/workload/workflow.go). Choose a time at least one minute and at most 30 days after admission, strictly before the call expires. Allow for transit and whole-second rounding. The authenticated owner CLI explicitly opts in to automatic delivery with `schedule`.

```sh
bunker workflow schedule --profile "$profile" --generation "$boot" \
  --id queue-1 --operation "$operation" < signed-call.hex
bunker workflow status --profile "$profile" --generation "$boot" \
  --id check-1 --operation "$operation"
```

The [owner timer loop](../node/internal/workflow/timers.go) accepts up to 16 live schedules per enrollment, including email awaiting approval. It reads the encrypted journal at startup and checks for overdue calls. Each delivery uses the current grant and pinned recipient. Early dispatch leaves the call queued. If the connector is offline, the timer checks again while authority remains valid. A lost acknowledgement leaves the call `uncertain` and stops automatic delivery.

To withdraw an unsent schedule, use the same operation ID with a fresh request ID.

```sh
bunker workflow cancel --profile "$profile" --generation "$boot" \
  --id cancel-1 --operation "$operation"
```

Cancellation and dispatch compete for the same journal transition. Only one can succeed. Cancellation survives restart and cannot revoke a claimed delivery. Interrupting a CLI process only ends that request. Repeating the original signed call returns its recorded phase. Changing the bytes under the same ID conflicts.

Manual calls keep their existing wire encoding. Upgrade the daemon, CLI and recipient together before scheduling. Older readers cannot interpret scheduled calls or their cancellation records. This profile runs on one trusted owner node and does not provide replica failover.

## Recipient contract and limits

Listen on `ABS/NAME.sock` with a total path length of at most 102 bytes, one link, mode `0600` and the daemon's effective UID. The daemon checks the peer UID and requires TLS 1.3 with exactly the pinned non-CA leaf, at most 8,192 DER bytes, valid for `NAME.bunker.invalid`. Each connection carries one dispatch of 1–40,960 bytes and one signed completion of 1–32,768 bytes. Prefix each with its four-byte unsigned big-endian length.

Before any effect, use [RedeemDelivery](../node/internal/workflow/recipient.go) with the recipient's own trusted enrollment, expected binding, clock and durable private directory. It verifies the signature, node audience, recipient, time window, current grant and approval, then exclusively creates and syncs an empty `OPERATION.spent` marker. Keep this directory separate from the sender and preserve it across restarts. A replay or conflicting packet for a spent operation cannot authorize another effect. `VerifyDelivery` alone only checks authorization.

Enforce the signed limits and retain the signed completion securely for recovery. A crash after redemption can leave a spent operation without a receipt. Investigate it with the recipient before taking further action. A receipt authenticates the recipient's statement. External effects still depend on that recipient's correctness and durable records.

The daemon admits four concurrent calls. The [encrypted journal](../node/internal/storage/workflow_types.go) retains at most 256 operation IDs per profile including completed and expired entries. There is no automatic eviction. Enrollment authenticates every grant, including its scope and signed interval within the current policy. Each operation requires its own live grant. Expiring one binding leaves other current bindings usable across restart. Changing the enrollment digest prevents access to prior entries. A complete journal rollback or deletion requires independent evidence to detect. The host and processes running as the same user remain trusted. Protect the profile, key, trusted pins and recipient records together.
