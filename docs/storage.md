# Encrypted agent storage

A kit-backed owner can save a value, upload a file or run a local WASM
component on one value. A dedicated group of three storage daemons keeps the
encrypted data. A second owner device can read it and take over writing.
[Connector secrets](secrets.md) stay in a separate vault on the device.

```mermaid
flowchart LR
    K["Recovery kit"] -. restore .-> S["Owner signer"]
    S -->|Per-agent keys| D["Local owner daemon"]
    D <-->|One value| W["Sandboxed WASM"]
    D -->|Signed catalog and ciphertext| L["Storage leader"]
    L <-->|Raft over mTLS| B[("Voter 2")]
    L <-->|Raft over mTLS| C[("Voter 3")]
    D -->|Authorized use| T["Pinned connector"]
```

A write succeeds after a majority commits it. The third member catches up
from the log or a snapshot. Reads also require a majority. If two members
are unavailable, bring a member back before reading or writing. A fresh
group cannot reconstruct the old group from a recovery phrase.

**Upgrading an existing group** requires a coordinated restart. Stop writes,
stop all three voters, preserve their state directories and update all three
binaries before restarting them. This version reads earlier logs and
snapshots. Earlier binaries cannot replay the new conditional writes.
Wait for a healthy majority before resuming writes.

## Prepare a group

Use one dedicated group per owner. Use private IPs on three distinct
machines for independent failures. Each member needs persistent local disk
for the state, Raft log and temporary snapshots. The tier limits logical
content per agent. Budget additional disk for replication, compaction,
staged uploads, deleted blocks awaiting collection and other agents.

| Tier | Combined values and files per agent |
|---|---:|
| `minimal` | 1 GiB |
| `standard` | 5 GiB |
| `performance` | 20 GiB |

Create the owner vault with `bunker setup` and complete `bunker kit make`
and `bunker kit check` in a private terminal. Keep the 12 words offline and
record the verified public owner ID separately. For an existing vault,
use its current kit. [Recovery](#recover-or-transfer) starts with restore.

Prepare separate configuration and state directories owned by the account
running each process. Use mode `0700` for directories and `0600` or `0400`
for regular files. Avoid symlinks, extra hard links and extended ACLs.
Provision certificates through your own private certificate authority.
The [disposable lab](../tests/docker/README.md#encrypted-storage) creates
short-lived test identities for its own network.

| Files in the configuration directory | Who needs them |
|---|---|
| `settings.json` | Each process has its own settings |
| `ca.pem`, `cert.pem`, `key.pem` | Dedicated API CA certificate and the process's own leaf certificate and private key |
| `peer-ca.pem`, `peer-cert.pem`, `peer-key.pem` | Voters only, with a second CA dedicated to Raft |

Use separate client certificates with client authentication for each owner
device. Give API servers and connectors server authentication and an IP SAN
matching their private address. Peer certificates need client and server
authentication and an IP SAN matching that voter. Keep both CA signing keys
off the members. Anyone with an enrolled API client certificate can discover
IDs and request ciphertext. Writer and content keys require the owner vault.

For example, the first voter's `settings.json` can contain the following
values. Substitute your owner ID and private addresses. Use the same
owner, tier and peer map on all three voters. Change `id` and `listen` on
the second and third voters. Use canonical IP addresses and ports above 1023.

```json
{
  "owner": "<64 lowercase hex characters>",
  "tier": "minimal",
  "id": "n1",
  "listen": "10.20.0.11:7412",
  "peers": {
    "n1": "10.20.0.11:7411",
    "n2": "10.20.0.12:7411",
    "n3": "10.20.0.13:7411"
  }
}
```

Set `config` and `state` to absolute paths. Start each process in its own
terminal or service. Bootstrap **once**, on the first member of a brand new
group. Start the others normally.

```sh
# First voter, first start only
bunkerd storage-node --config "$config" --profile "$state" --bootstrap

# Other voters and all subsequent starts
bunkerd storage-node --config "$config" --profile "$state"
```

To replace one failed voter, retire the old process first. Start a single
replacement with its original member identity and addresses, valid
certificates and an empty private state directory. The two survivors supply
the data automatically. Never bootstrap the replacement or run two processes
with the same identity. Wait for catch-up before taking another voter down.
The mutually authenticated `GET /v1/health` endpoint reports the local
`id`, `keys`, `applied` command index and current `leader`. Compare those
fields when the group is idle. A health response alone proves no write.

## Connect the owner

Use a separate local profile on a trusted device. A node running
`--host-agents` cannot also enable owner storage. The owner configuration
has a list of the three API addresses, plus any optional
[connector bindings](secrets.md#configure-a-connector).

```json
{
  "owner": "<the same public owner ID>",
  "tier": "minimal",
  "servers": ["10.20.0.11:7412", "10.20.0.12:7412", "10.20.0.13:7412"]
}
```

For local WASM runs only, the profile needs a pinned worker, a working
sandbox and a job budget. New profiles reserve zero jobs by default.
An example `node.toml` for a dedicated local worker follows. On Linux,
the daemon also needs user namespaces and delegated CPU, memory and PID
controllers. See the [Linux guide](linux.md).

```toml
version = 1
[limits]
max_jobs = 1
memory_bytes = 1073741824
storage_bytes = 536870912
```

Start the owner daemon with absolute paths. Use the same profile in every
CLI command. The vault defaults to `~/.bunker-owner/owner.vault`. Supply
`--vault /absolute/path/owner.vault` for a different vault. The signer
requires your foreground terminal even when the CLI writes JSON.

```sh
bunkerd run --profile "$profile" --storage-config "$config"
```

## Use the Mac app

For an app-managed daemon, choose **Node → Start with private storage…** and select the trusted owner configuration directory with mode `0700`. Keep it outside the daemon profile. The selection applies to one start. If the daemon is already running, review active jobs, stop taking work and stop the drained daemon first. A manually started daemon needs the same storage configuration and the appropriate desktop permissions.

Open the agent’s **Storage** tab. Choose **Check storage** to read its current catalog or **Set up storage** to create a store. Select private input files in the native chooser. Downloads and exports create plaintext copies at new destinations. Keep them private.

After **Settings → Restore keys**, use **Settings → Stored agents**. Enter the recovered public owner key, choose **Find stored agents** and select the agent. Review the device IDs and current revision. Recovery changes the writer and leaves earlier devices able to read. The three storage servers and their state must still be available.

## Save a value and a file

Set `owner` to the verified public owner key and `agent` to the full 64-digit
lowercase hex agent ID. A store is scoped by those IDs. Creating it does
not deploy a program, start billing or grant a hosting node access.
Use the revision returned by the previous successful command. The example
starts with a new store and no concurrent writers.

```sh
bunker --node "$profile" data init "$agent" --owner "$owner" --days 30
bunker --node "$profile" data put "$agent" counter --owner "$owner" \
  --file "$private/counter" --revision 1
bunker --node "$profile" data put "$agent" observations.bin --owner "$owner" \
  --file "$private/observations.bin" --artifact --revision 2
bunker --node "$profile" data list "$agent" --owner "$owner"
bunker --node "$profile" data get "$agent" observations.bin --owner "$owner" \
  --out "$private/recovered.bin"
```

- One group can hold up to 1,024 agent catalogs, including catalogs in
  their recovery period. Erased catalogs no longer use a slot.
- Values are at most 1 MiB. Files with `--artifact` are at most 100 MiB.
  Each agent has up to 1,024 entries. Use 1–128 ASCII letters, digits,
  underscores, dots or hyphens. The names `.` and `..` are reserved.
- Use an absolute path in a private directory. Downloads and exports write
  plaintext. Choose a new destination. A failed authentication check leaves
  the final destination unpublished. Exports also require unique file names
  on the destination filesystem, including case folding.
- A signed revision records its predecessor, writer, expiry, encrypted names
  and ciphertext digests. The daemon authenticates 256 KiB chunks with
  XChaCha20-Poly1305. Storage members see IDs, sizes, file flags, revisions,
  expiry and access patterns. Keep the owner daemon and its local profile
  trusted. [Key separation](../protocol/agent-data.md#owner-storage) describes
  the storage keys passed from the signer for one command.
- The daemon tries to release an interrupted upload immediately. A crash
  or a lost quorum can leave it reserved for up to ten minutes. If a
  request times out, run `data list` before retrying. The write might
  already have committed even if the reply never arrived.

## Run one state transition

After reviewing the program, supply its independently verified SHA-256.
The local [WIT 0.1](../agent.wit) component receives route `storage`, an
empty payload and just the selected value as its snapshot. A missing value
starts empty. The snapshot interface uses revision 1. The daemon separately
checks the catalog revision when committing the result. The only permitted
output is an explicit next state of up to 1 MiB. A reply, a tool request
or a stale catalog rejects the update.

```sh
bunker --node "$profile" data run "$agent" counter --owner "$owner" \
  --program "$private/counter.wasm" --sha256 "$digest" --revision "$revision"
```

For a single tool action use [`secret run`](secrets.md). The component
receives no credential. The pinned connector receives the credential only
after the daemon checks the grant. These commands require the owner online.
The separate `data allow` and `data seal` commands manage
[hosting keys](../protocol/agent-data.md#hosting-keys). Public queries and
hosted clones have no automatic access to this store.

## Recover or transfer

1. On a clean device, run `bunker kit restore --json` before creating a
   vault. Compare its public key with your trusted copy. Enroll a fresh TLS
   client for the same group, then [connect its daemon](#connect-the-owner).
2. Run `data discover` and `data list`. Check the agent, latest revision
   and writer. A fresh device relies on the surviving quorum for freshness.
   Existing profiles remember the last verified revision and digest.
3. Read or export before taking over. For a planned transfer, run
   `data handoff` on the current writer using the replacement's `device`
   ID from discovery. If the original is gone, use `data recover` from the
   restored device instead. Both advance the signed revision.

```sh
bunker --node "$profile" data discover --owner "$owner"
bunker --node "$profile" data list "$agent" --owner "$owner"
bunker --node "$profile" data export "$agent" --owner "$owner" --out "$private/export"
bunker --node "$profile" data recover "$agent" --owner "$owner" --revision "$revision"
```

A transfer fences ordinary writes from the previous device. A device still
holding an enrolled certificate and the owner vault can request recovery.
Retire lost credentials separately. Keep an independent backup of critical
data. The group tolerates one crash and assumes honest voters. It cannot
protect against losing the entire group or a malicious quorum. Re-enter
missing device-local secrets from their original source.

## Expiry and deletion

The CLI reports warnings when seven days and one day remain. Check
`data list` for the actual expiry. Writes stop at expiry. For the next
30 days you can recover, export, erase or renew. Renewal sets a new end
measured from now, between 1 and 366 days, and must extend the previous end.
The storage lifetime is independent of the runtime payment period.

```sh
bunker --node "$profile" data renew "$agent" --owner "$owner" --days 60 --revision "$revision"
```

Use `data delete AGENT NAME` for one item or `data erase AGENT` for the
entire catalog, with the current `--owner` and `--revision`. Erasure and the
end of grace permanently retire that agent ID in this group. A tombstone
prevents an old catalog from returning. The leader removes abandoned and
retired blocks in the background. Historical ciphertext can persist in
logs, snapshots, disk pages and backups. Erasure does not wipe those media,
plaintext exports or the separate secret vault.
