# Owner recovery checkpoints

[Owner journal](../docs/interfaces.md#owner-journal)

This profile covers the local writer and a separate owner authority. The current worker accepts public test events. The optional provider service accepts only encrypted objects on explicitly approved placements. A guest, renderer or portal has no checkpoint method. The trusted Go controller can restore a writer. Daemon configuration, automatic rejoin and operator controls remain open.

## What the receipt establishes

A successful local commit gives the trusted caller a revision and an event digest. The digest covers the journal's authenticated identity, encrypted input, state, reply and ordered command IDs and boxes. It excludes delivery status. Retain the original receipt outside the database. A newly read receipt cannot establish which branch was originally accepted.

| Waiting for | Durable local evidence | Permitted action |
|---|---|---|
| Encryption | The committed event matches its original pin | Freeze a single proposal for the next revision |
| Signature | The encrypted proposal is committed under its local journal seal | Compare the persisted proposal with an independently retained draft digest and sign it |
| Remote retention | The exact COSE signature and encrypted object are committed | Record independent readback evidence from both approved providers |

[BackupStatus](../node/internal/storage/checkpoint.go) requires a valid approval and an independently known predecessor. It checks the latest local draft or its immediate successor. An error establishes no backup status. A signature never establishes remote retention. The separate [retention status](../node/internal/storage/backup.go) requires both provider acknowledgements. A signed public component retention record cannot discharge a private backup.

## Approval and key roles

The [Rust authority](../runtime/crypto/authority/src/recovery.rs) accepts `approve-recovery VAULT OWNER NETWORK DIGEST PACKET`. The operator must independently review the pins and exact public key list. The vault stays on the owner's trusted device. The digest is SHA-256 of the canonical packet. The packet and digest use lowercase hex. The authority reads its passphrase through the existing private pipe. The [Go verifier](../node/internal/recovery/authority.go) checks the exact request digest and the independent owner, network, audience, generation and policy head.

The canonical integer-keyed CBOR map has the following fields. All key and digest values are 32-byte strings.

| Keys | Ordered fields |
|---|---|
| 1–3 | `bunker/recovery-authority`, version 1, network |
| 4–6 | Distinct owner, audience and dedicated checkpoint Ed25519 public keys |
| 7–12 | Agent, stream, program, release, state schema and policy head digests |
| 13–15 | Positive generation, inclusive start and exclusive expiry in Unix seconds, at most 86,400 seconds apart |
| 16 | One to four strictly increasing X25519 public keys. Reject low-order points, alternate encodings and literal or converted signing keys |
| 17 | Optional exact earlier event digest for generation 2 or later. Required to back up an older policy generation. Forbidden for an event in the current generation |

An ordinary transition grant confers no backup authority. The independently signed approval must be live when a draft is frozen and when an envelope is committed or returned. Renewal under the same roles can finish a frozen draft. The immutable scope is SHA-256 over fields 1–11 and 16 with field 1 replaced by `bunker/checkpoint-scope`. Changing a recipient, signing key or program blocks reuse. If a reader has been revoked, never discard and replace the old draft to force a signature. Changed reader sets for an interrupted draft require a future explicit recovery procedure.

## Checkpoint bytes

The [encrypted record](../node/internal/storage/checkpoint_record.go) begins with `bunker/owner-event/v1` and a zero byte, then 32-byte inbox, input and original policy head digests, the original uint64 generation, input, resulting state and reply. Each of the last three fields has a uint32 byte length. An absent reply is the single byte 0. A present reply begins with byte 1, including an empty reply. A one-byte command count precedes up to 64 ordered operation IDs, each followed by a uint32 length and body. Integers use big-endian order. The combined command budget is 1 MiB. No delivery flag, grant, journal key or database file is exported. Restore proposals as inert history until independently reconciled.

The [manifest](../node/internal/recovery/checkpoint_types.go) contains the header, SHA-256 of the encrypted record, byte length and ordered key wraps. Header keys 1–10 bind `bunker/checkpoint`, version 1, immutable scope, stream, revision, predecessor, event digest, release, schema and checkpoint signer. Revision 1 requires the SHA-256 of `bunker/checkpoint/genesis/v1`, one zero byte and the stream digest. Later revisions require the independently pinned SHA-256 of the previous signed envelope. Verify the pinned predecessor against its stored proposal, ciphertext and local event before advancing.

[Encryption](../node/internal/recovery/checkpoint.go) uses a fresh random 32-byte key and XChaCha20-Poly1305 with the canonical header as associated data. The 24-byte nonce prefixes the ciphertext. Each recipient gets its own HPKE wrap using X25519, HKDF-SHA256 and ChaCha20-Poly1305. The information parameter binds a versioned suite label, the header, ciphertext digest and recipient. Each recipient can independently read the entire record. This provides no threshold secrecy. A compromised recipient retains access to prior records.

The proposal is bounded to 4,096 bytes, signed envelope to 4,352 bytes and ciphertext to 3,565,158 bytes. [Migration 19](../node/internal/storage/migrations/00019_owner_checkpoint.sql) stores the encrypted object separately from its manifest in the same local transaction. The 256 MiB profile ceiling still applies. Storage exhaustion can leave new work unbacked. There is no automatic checkpoint deletion. Signatures cover the manifest and all wraps. Neither a plaintext state hash nor a live SQLite copy is sent to a provider.

## Encrypted placement and readback

A separate [placement](../node/internal/recovery/placement.go) pins the owner, requester transport identity, two distinct provider identities and lease IDs, network, stream, revision, signed head, encrypted object digest and exact byte length. The owner signs the canonical placement with `approve-backup VAULT OWNER NETWORK DIGEST PACKET`. Both peers are required, the price is zero and the maximum storage window is eight hours. Each operator must accept the exact placement locally. A public app reservation never enables this service.

The [invited transport](../node/internal/p2p/backup.go) uses a dedicated checkpoint protocol with at most 64 KiB in each chunk. The opaque object starts with a big-endian uint32 signature length, followed by the signed manifest and ciphertext. A provider stages a bounded prefix in memory, verifies the complete object and commits it to [separate storage](../node/internal/storage/backup_copy.go). A restart discards partial uploads. Resending the complete object is safe. The operator sets an aggregate capacity up to 32 MiB per profile. Expired data continues to occupy capacity until a future reclamation procedure.

The [requester](../node/internal/backup/client.go) reads back every byte, then challenges the provider to sign a digest of a fresh nonce and the entire stored object. The provider reads its committed copy again. The writer compares the returned bytes and checks the signed placement, lease, slot, object, challenge and time. Only verified observations enter the locally authenticated evidence journal. Counts refer to distinct commitments under this exact placement and expire with it. They cannot establish operator independence or guarantee future reads. [Migration 20](../node/internal/storage/queries/backup.sql) separates the opaque copies and owner evidence from the original journal.

## Restore a trusted journal

The [writer](../node/internal/storage/restore.go) requires a separately retained stream, revision and hash of the last accepted signed envelope. For provider retrieval, pass [backup.FromProviders](../node/internal/backup/restore.go) to `Writer.RestoreFrom`. The stream pauses before lookup. The controller checks the reviewed placement and approval chain against the trusted head before any reads. For each revision it tries B, reserving half the remaining time for C if B stalls. Both must match the same approved object digest. The journal transaction starts after retrieval. For already collected links use `Writer.Restore`. Supply every link from genesis through that revision, plus the ordered original receipts of any newer local commits. Each replayable inbox entry needs its own authenticated history. A newer local commit without its receipt halts recovery. A missing local row cannot be rebuilt from a receipt alone.

Restore pauses writers sharing the store and stream. It checks continuity, authority, recipient, local history and event identities before publishing a single SQLite transaction. The limits are 4,096 events including the local suffix, 256 MiB of signed objects and approvals, and 30 seconds. Imported fields are encrypted again under the local journal key and bound to the original event and signed envelope digests. A cold start needs independent pins again. Failed verification leaves the stream paused until a successful retry.

Quiesce dispatch before restoring. Recovered commands remain held for reconciliation, including commands in the local suffix. Restore runs no guest or tool and cannot recall an effect already sent. Only resume inbox processing after the trusted revision has been established.

## Trust and recovery limits

The controller must protect the first event receipt, reviewed authorization, frozen proposal digest and last signed envelope hash against rollback. The tests keep pins in a separate controller across profile restarts. Production pin and signer custody are still required. A complete rollback of the database together with all independent pins can permit a second branch. A valid signature authenticates the authorized writer's assertion that the logical bytes came from the committed boxes. A recipient cannot recompute that assertion from plaintext alone. The tests use disposable keys and do not establish hardware isolation, remote durability or automatic private failover.
