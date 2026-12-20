# Agent data keys

[Owner authority](../runtime/crypto/authority) · [Recovery kit](recovery-kit.md) · [Encrypted recovery](recovery.md) · [Threat model](../protocol.md)

The [recovery kit](recovery-kit.md) derives two independent sets of keys for each agent.

- **Owner storage** protects the replicated values and files managed by `bunker data` and the local connector vault managed by `bunker secret`.
- **Hosting grants** let selected nodes open material sealed to an agent's X25519 key for one epoch. The grant does not unlock the owner's replicated store or local secrets. It does not give a WASM component a filesystem.

## Owner storage

The packaged CLI requires the full owner public key and agent ID as 64 lowercase hex characters each. Use `--vault` for a vault outside `~/.bunker-owner/owner.vault`. The CLI starts its pinned signer at the owner's foreground terminal. Check the owner, agent and operation before entering the passphrase. Keep terminal recording off. The `--yes` and `--json` flags never skip this step.

The signer accepts `storage-access VAULT OWNER AGENT` only with a kit-backed vault, a matching owner pin and a nonzero agent ID. The three 32-byte keys use the kit's HKDF-SHA512 construction with salt `bunker/kit/v1`. The info is the concatenation of `bunker/storage/v1`, one zero byte, `wasm`, one zero byte, the raw agent ID and one of these ASCII labels.

| Label | Use |
|---|---|
| `writer` | Ed25519 seed for signing storage catalogs |
| `data` | Encryption key for catalog names and content |
| `local` | Encryption key for the agent's connector vault on this device |

The owner signs a canonical CBOR map in the existing COSE_Sign1 profile. Its integer fields 1 through 7 are `bunker/storage-writer`, version 1, `wasm`, the owner public key, the agent ID, the writer public key and a commitment to the two encryption keys. The commitment is SHA-256 over `bunker/storage/keys/v1`, one zero byte, the data key and the local key, in that order. The verifier checks the signature against the pinned owner and matches the scope before accepting the writer. Device write access also requires the current device identity and catalog revision.

The signer writes a private binary reply to the calling program through an anonymous pipe. It contains `BSA1`, the three keys in the order above and the public certificate. Never capture this reply or pipe the signer to another command. The CLI verifies the entire reply, including the writer key and commitment. The CLI and local daemon handle these agent keys in memory for the request. Treat both as trusted. Storage members receive ciphertext, public certificates and signed metadata, including IDs, sizes, revisions and expiry times. The owner signing seed, kit and local connector vault stay off the storage members.

### Recover on another device

1. On a replacement device, run `bunker kit restore --json` before creating a new vault. Enter the words in the signer and choose a new passphrase. Compare the returned public owner key with a trusted copy.
2. Configure the local daemon for the same owner and storage group. The replacement needs its own enrolled TLS client identity, the group's trusted CA and addresses, and a reachable storage quorum. The words cannot recreate that enrollment. A new device also lacks the former device's local revision history.
3. Use the restored public key as `$owner`. Discovery checks the group's signed catalogs through the configured daemon without unlocking the vault. Choose an agent ID from the result and set `$agent`. Inspect the current revision before taking write access.

```sh
bunker data discover --owner "$owner"
bunker data list "$agent" --owner "$owner"
bunker data recover "$agent" --owner "$owner" --revision "$revision"
```

Recovery replaces the previous writer. For a planned transfer, the current writer can instead run `bunker data handoff` with the new device's public ID from discovery as `--peer`. Reads and exports do not require a change of writer. After a timeout, check the current revision before retrying a change. During the 30 days after expiry, recover or export the data and renew before the grace period ends.

The kit recreates keys only. It cannot restore an erased store, missing replicated data or a missing local secret vault. Re-enter missing connector secrets from their original source, then authorize the required bindings. If both the kit and every usable owner vault are lost, the stored ciphertext cannot be recovered through these commands.

## Hosting keys

| Key | Rule |
|---|---|
| Data key | The kit's key with info `data`, as the [kit](recovery-kit.md#keys) defines it. It never leaves the signer. |
| Agent key | HMAC-SHA512 under the data key over `bunker/agent-data/v1`, one zero byte, the 32-byte agent ID and the epoch as 8 bytes, big-endian. The first 32 bytes are an X25519 secret. Its public half is the agent's data key in that epoch. |
| Node box | Each node's own X25519 key: HKDF-SHA256 of its identity seed with info `bunker/node-box/v1`. The node signs it with its identity key in a `bunker/node-box` record: domain, major 1, network, node key, box key. It is not the identity key converted. |

A vault from before the kit has no data key. The signer refuses both commands below for it.

An epoch is a number from 1. A node that was given the key of one epoch can keep it. Taking the key back therefore means a new epoch: data sealed from then on is sealed to a key that the node never had.

## Record

The owner signs one record for an agent and epoch. It is a COSE_Sign1 message in the same closed profile as the other owner records, over this canonical CBOR map:

| Field | Value |
|---:|---|
| 1 | `bunker/agent-data` |
| 2 | Version, 1 |
| 3 | Network |
| 4 | Owner key |
| 5 | Agent ID |
| 6 | Epoch |
| 7 | The agent's public data key in this epoch |
| 8 | Holders: the boxes of at most four nodes that were given the private half, in rising order. Empty when only the owner's devices can open the data |
| 9 | Time of issue in seconds |

A reader refuses a record whose field 7 or any holder is a key the signer would refuse: not canonical, of low order, or the owner's key as written or converted.

A record with a higher epoch replaces an earlier one. In the same epoch, the later time of issue wins. The record has no expiry: a key that was given cannot be taken out of a node's memory by a date.

For each holder the signer seals the 32-byte private half with HPKE in base mode (RFC 9180: DHKEM X25519 HKDF-SHA256, HKDF-SHA256, ChaCha20-Poly1305) and no associated data. The info is `bunker/agent-data/key/v1`, one zero byte, the SHA-256 of the record's signed body and the holder's box. A wrap is 80 bytes: the sender's public key, the sealed key and its tag. It opens only for that node and only under that record. A node keeps the key only if its public half equals field 7.

## Hosting signer commands

Both ask for the owner passphrase and refuse a vault without a kit.

| Command | Answer | Refused when |
|---|---|---|
| `approve-data VAULT PIN NETWORK AGENT EPOCH ISSUED HOLDERS` | A CBOR array of the signed record and the wraps, in the order of field 8 | `PIN` is not this vault's owner key, the network name is not valid, the agent ID is zero, `EPOCH` is zero or above 2^63 - 1, `ISSUED` is in the future or more than 300 seconds old, there are more than four holders, a holder is not a canonical X25519 key or is a point of low order, the holders are not in rising order, or a holder is the agent's own key or the owner's key in either form |
| `data-open VAULT PIN AGENT EPOCH INFO WRAP` | The 32-byte key that was sealed to the agent's data key under `INFO` | The wrap was sealed to another agent, epoch or info, or was changed |

`HOLDERS` is `-` for none, or the box keys joined as lowercase hex. `data-open` is the owner's way in: a [checkpoint](recovery.md) that names the agent's data key as its reader carries such a wrap for each revision.

## Hosted agents

Use `bunker data allow AGENT` to share a new epoch key with all hosting nodes, including the spare. Use `bunker data seal AGENT` to start another epoch with no holders. Both accept a deployment name or ID and an optional `--vault`. Check the signer’s agent ID, epoch and list of recipient boxes. A holder can keep earlier keys and any plaintext it saw. The result reports the new epoch, number of authorized holders, delivery confirmations and pending nodes.

For `allow`, the owner's daemon uses `PlanAgentData` to ask each hosting node for its box. Each node must be on the signed hosting list and its box must verify under the listed key. For `seal`, the plan names no holders and needs no node response. The CLI checks the network, next epoch, freshness and complete holder count, then verifies that the owner signed that plan for the selected agent. The daemon checks the signed record again on `ChangeAgent` with `CHANGE_DATA`, including current trust for every named holder. It stores the decision and sends each node the record and any wrap for that node in a `data` [request](wasm-replicas.md#requests). The daemon retries unconfirmed deliveries.

An agent whose clones all run on the owner's own computer is refused: that computer already holds the key. Taking the key back does not need every node to answer. The desktop role may not call either method.

## Hosting limits

- The signer does not know which nodes are trusted. The program that asks for a record with holders must have checked each box against a node key from the signed list of hosting nodes.
- The signer keeps no list of the epochs it signed. Asked again, it signs an earlier epoch. Only a node that holds a newer record refuses the older one, so a node that never saw the newer record accepts it.
- The agent's key is worked out from the agent ID and the epoch, not from the network. An agent ID must not be used on two networks.
- A node that was given a key can copy it. Deleting it there cannot be proved. Data sealed in that epoch stays readable to whoever kept the key.
- A node that runs an agent sees what the agent handles while it runs, whatever the keys are. Sealing protects stored data from nodes that only keep it.
- `data-open` hands one item's key to the owner's own programs. They hold it in memory while they decrypt.
