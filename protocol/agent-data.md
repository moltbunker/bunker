# Agent data keys

[Owner authority](../runtime/crypto/authority) · [Recovery kit](recovery-kit.md) · [Encrypted recovery](recovery.md) · [Threat model](../protocol.md)

Each agent has its own data key. Private data of the agent is sealed to it. The private half is made by the owner's signer from the [recovery kit](recovery-kit.md), so the kit brings every agent's key back and a node that only stores the data cannot read it. The owner can sign a record that gives the private half to named nodes, so that the agent can open its own data while the owner's devices are off.

Built today: the keys, the signed record, the wrapped copies for nodes, and the owner's way to open what was sealed. Agents cannot save data yet, so nothing in the product is sealed to these keys.

## Keys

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

## Commands

Both ask for the owner passphrase and refuse a vault without a kit.

| Command | Answer | Refused when |
|---|---|---|
| `approve-data VAULT PIN NETWORK AGENT EPOCH ISSUED HOLDERS` | A CBOR array of the signed record and the wraps, in the order of field 8 | `PIN` is not this vault's owner key, the network name is not valid, the agent ID is zero, `EPOCH` is zero or above 2^63 - 1, `ISSUED` is in the future or more than 300 seconds old, there are more than four holders, a holder is not a canonical X25519 key or is a point of low order, the holders are not in rising order, or a holder is the agent's own key or the owner's key in either form |
| `data-open VAULT PIN AGENT EPOCH INFO WRAP` | The 32-byte key that was sealed to the agent's data key under `INFO` | The wrap was sealed to another agent, epoch or info, or was changed |

`HOLDERS` is `-` for none, or the box keys joined as lowercase hex. `data-open` is the owner's way in: a [checkpoint](recovery.md) that names the agent's data key as its reader carries such a wrap for each revision.

## Hosted agents

The owner's daemon applies the rule for trusted nodes, twice. `PlanAgentData` asks every node that hosts the agent for its box and refuses unless each node is on the signed list of hosting nodes and its box verifies under the key listed there. It answers with the network, the next epoch, a time of issue and the holders to sign. `ChangeAgent` with `CHANGE_DATA` takes the signer's answer and checks the record again: owner, agent, network, a newer epoch, a time of issue no more than 300 seconds off, and holders that are either none or exactly the boxes of the agent's nodes as they are listed now. Only then does it store the record and send each node its wrap in a `data` [request](wasm-replicas.md#requests). It repeats that until every node has answered.

An agent whose clones all run on the owner's own computer is refused: that computer already holds the key. Taking the key back does not need every node to answer. The desktop role may not call either method.

## Limits

- The signer does not know which nodes are trusted. The program that asks for a record with holders must have checked each box against a node key from the signed list of hosting nodes.
- The signer keeps no list of the epochs it signed. Asked again, it signs an earlier epoch. Only a node that holds a newer record refuses the older one, so a node that never saw the newer record accepts it.
- The agent's key is worked out from the agent ID and the epoch, not from the network. An agent ID must not be used on two networks.
- A node that was given a key can copy it. Deleting it there cannot be proved. Data sealed in that epoch stays readable to whoever kept the key.
- A node that runs an agent sees what the agent handles while it runs, whatever the keys are. Sealing protects stored data from nodes that only keep it.
- `data-open` hands one item's key to the owner's own programs. They hold it in memory while they decrypt.
