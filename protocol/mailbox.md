# Encrypted owner inbox

[Local provider setup](../docs/development.md#run-a-storage-only-mailbox-relay) · [Private records](../node/internal/mailbox/mailbox_types.go)

## Delivery states

| Evidence | Who has it | Permitted conclusion |
|---|---|---|
| Queued | Sender E | E can resend the original encrypted bytes after restart. |
| Stored | E or owner A | A named provider signed a fresh readback of that opaque object. Keep E's copy. |
| Processed | A | The private handler committed the message at one journal revision. Reconstruct the outgoing receipt if its separate write was interrupted. |
| Confirmed | E | E verified A's encrypted signature against the complete queued tuple and replaced the outbound copy atomically with the encrypted proof. |

A provider can withhold data, misreport persistence or correlate both paths. A current readback proves possession only at that observation. No provider vote, clock, signature or peer count authorizes an owner transition.

## Enrollment and transport

Provision a fresh random 32-byte slot selector, network, uploader and collector transport pins, ordered provider pair and a Unix-second interval with exclusive end. The operator installs these public fields on B and C. Use a distinct selector for each message. Relay storage uses a digest of the complete grant, so changing the endpoints, provider pair or times cannot inherit an old object. Provision the private channel separately on trusted E and A. Bind the agent, sender and owner Ed25519 pins, receiving policy audience, and separate X25519 keys for the submission and reply. Authenticate the channel out of band. Relay responses cannot enroll or rotate keys.

The [libp2p method](../node/internal/p2p/mailbox.go) uses `/bunker/<network>/mailbox/1.0.0`. One stream carries a fresh 32-byte server nonce, a one-byte action, a 32-byte selector, a 32-byte client challenge and opaque data. The reply starts with SHA-256 of that request frame. Require end of stream and enforce the action bound before releasing a reply.

| Action | Caller | Body | Reply |
|---|---|---|---|
| 1 · Store | E | 64–32,768 bytes | Signed readback up to 2,048 bytes |
| 2 · Collect | A | Empty | Stored submission |
| 3 · Return | A | 64–4,096 bytes | Signed readback up to 2,048 bytes |
| 4 · Fetch | E | Empty | Stored confirmation |

The [provider readback](../node/internal/identity/peer/mailbox.go) covers the network, grant digest, provider, writing peer, direction, deadline, fresh challenge and challenge-bound digest of the bytes read from SQLite. The caller checks every field against its local grant and request.

## Private processing

1. E signs deterministic CBOR using the [COSE profile](../node/internal/records/cose.go). The body contains the full channel, protocol domain and version, logical ID, exclusive expiry, SHA-256 payload digest and up to 24 KiB of input. E seals it to A with X25519 HPKE, HKDF-SHA256 and ChaCha20-Poly1305. Each box binds its operation domain, version, network and slot through HPKE info. A separately signed and encrypted local copy holds the exact wire bytes and private tuple.
2. A opens the [submission](../node/internal/mailbox/envelope.go) and verifies E’s signature against the pinned identity. Check the entire channel, time, ID, payload length and digest. Require A's independently pinned policy head, direct sender grant and the exact zero-price `owner-inbox` binding. The grant allows only an `OwnerPrivate` transition during invocation, with zero delegation depth. The policy clock rechecks the message deadline through the commit.
3. The [local inbox handler](../node/internal/storage/private_inbox.go) records the authenticated content and occupied return slot in the encrypted owner journal. It cannot invoke a guest, propose a send or dispatch a tool. The stream binds network, owner, receiving audience and agent. The original signer and logical ID identify the event within that stream. Conflicting bodies, expiries and slot reuse fail. Concurrent equal submissions retrieve one revision.
4. Only after commit, A signs the original message tuple and revision and seals the confirmation to E. A persists a separate encrypted outgoing record before sending. Replaying a committed input under a still-live grant can recover an interrupted receipt without a second transition. If authority or time expires before recovery, retain the sender copy for reconciliation.
5. [E verifies](../node/internal/mailbox/sender.go) the signature, version, scope, revision and complete original message tuple before the local compare-and-replace. A terminal slot remains occupied. Historical verification permits no new write or network request.

## Limits

[Migration 21](../node/internal/storage/migrations/00021_mailbox.sql) bounds each profile to 256 records per role, up to 18 MiB of ciphertext across the four roles. The fixed handler admits at most 256 distinct slots per private stream. There is no automatic garbage collection, secure disk erasure or reuse of confirmed slots. Relay access ends at expiry. Previously copied bytes can survive indefinitely. The network exposes transport identities, provider membership, time, sizes, slot correlation and traffic patterns.

These are trusted local endpoints with explicitly enrolled keys. The tests use disposable signers and a controlled policy clock. An endpoint compromise or the loss of a static recipient key can expose earlier messages. Whole-profile rollback requires an independent current head. Use `Owner.Checkpoints().Restore` with the [independently retained head](recovery.md#restore-a-trusted-journal) before accepting new deliveries. A duplicate from another enrolled channel returns the original commit. Production key provisioning, independent clocks and separate machines remain open. The standalone relay is available in `bunkerd`. Endpoint operations are Go library calls pending integration with the separately authorized signer, daemon and user interfaces.
