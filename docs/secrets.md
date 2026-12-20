# Agent secrets on the owner device

Use `bunker secret` when a trusted service needs a credential for one agent.
The owner chooses a connector in advance and authorizes each use from a
terminal. **The connector receives the raw credential.** Only grant access to
a service you trust with those bytes. Use disposable values for local tests.

## Use the Mac app

Choose **Agents → Connections → Add a secret** or use **Settings → Stored agents → Secrets** with the public owner key and agent ID. Enter a name, choose the credential file in the native picker and review the signer prompt. Keep the source file private. Bunker leaves it in place.

Choose **Check secrets** to see names and grant status. Review the configured connector, node and duration before granting access. An approved connector receives the credential. Revocation stops future requests and cannot recall an earlier delivery. Keep a separate backup. Neither restoring a recovery kit nor transferring a replicated store transfers local secrets.

## Configure a connector

Start with a [storage-enabled owner daemon](storage.md). Add a `connectors`
array to the private `settings.json` in its `--storage-config` directory
before starting it. Each entry authorizes a
single combination of agent, peer and service. Replace the two placeholders
with verified identifiers. The loopback address assumes a connector running
in the daemon's network namespace.

```json
{
  "connectors": [
    {
      "agent": "<full agent ID>",
      "node": "<SHA-256 of the connector certificate's DER SubjectPublicKeyInfo>",
      "binding": "search",
      "address": "127.0.0.1:9443"
    }
  ]
}
```

- Use 64 lowercase hex characters for both IDs. Obtain the public key pin
  from the connector operator through a trusted channel. The pin identifies
  the TLS key, so a change of key requires a new entry and grant.
- Use a private or loopback IP and port 1024–65535. The certificate must
  cover that IP and chain to the owner's configured API CA. The connector
  must require and validate the owner's client certificate. Use TLS 1.3.
- Configure at most 64 entries. Restart the owner daemon to load changes.
  Removing an entry disables its use. Revoke the grant too, otherwise
  restoring that entry can reactivate an unexpired grant.

## Set, grant and use a credential

Set `profile` to the owner node profile, `owner` to its public owner key,
`vault` to the owner vault path and `agent` and `peer` to the verified IDs
above. Set `input` to an absolute path that the daemon can read. Each command
prompts for the owner passphrase.

Use a regular single-link file with mode 0400 or 0600 in a private 0700
directory owned by the daemon user. Avoid symlinks, extra ACLs, agent
source directories, backups and synchronized folders. The input file stays
on disk until you remove it. Only its path belongs on the command line.
Values may contain binary data. A trailing newline is part of the value.

```sh
bunker --node "$profile" secret set "$agent" search_token --file "$input" \
  --owner "$owner" --vault "$vault"
bunker --node "$profile" secret grant "$agent" search_token \
  --peer "$peer" --binding search --for 5m --owner "$owner" --vault "$vault"
bunker --node "$profile" secret list "$agent" --owner "$owner" --vault "$vault"
bunker --node "$profile" secret use "$agent" search_token \
  --peer "$peer" --binding search --owner "$owner" --vault "$vault"
```

| Command | Effect |
|---|---|
| `set` | Store 1 byte to 16 KiB. Replacing a value clears its grant, even if the bytes match. Each agent can have up to 128 secrets. |
| `grant` | Replace the previous grant. Choose a duration in whole seconds from `1s` through `720h`. No credential is sent yet. |
| `list` | Show names and grant metadata. In JSON, `until` is Unix time in seconds. `active` checks the local clock and configured connector. The TLS check happens during use. |
| `use` | Send one request after checking the latest grant and authenticating the peer. The grant can cover multiple explicit requests until it expires. |

Secret names and bindings are case-sensitive. Use 1–64 ASCII characters.
Start with a letter, then use letters, digits, dot, underscore or dash.
Choose labels that are safe to display.

The daemon sends `POST /v1/use/search` for the example above. The request
body contains the exact bytes with content type `application/octet-stream`.
The connector should perform only the designated operation and return
HTTP 204. The daemon discards response bodies, refuses redirects and does
not automatically retry. If a timeout occurs, verify the outcome with the
connector before repeating the command. A failed response can follow a
successful operation.

## Let a local WASM component request a call

Use `secret run` for one invocation of a reviewed [WIT 0.1 component](../agent.wit)
on the owner device. Set `program` to an absolute path to the component
and `digest` to its independently verified SHA-256 in lowercase hex. The
program must fit in 16 MiB and meet the same file permission rules as the
input above. Confirm the program, agent, secret, peer and binding before
entering the passphrase.

```sh
bunker --node "$profile" secret run "$agent" search_token \
  --program "$program" --sha256 "$digest" --peer "$peer" --binding search \
  --owner "$owner" --vault "$vault"
```

The local worker gets a request on route `storage` with an empty payload,
snapshot revision 1 and no data. It must return exactly one `tool` effect
with the approved binding and an empty payload. The worker accepts binding
names matching `^[a-z][a-z0-9-]{0,62}$`. Omit both the reply and the next
state, including empty replies and empty writes.

The daemon checks the connector and active grant before starting the worker.
After the worker returns, the daemon validates its proposal and checks the
grant again. Revocation or expiry during execution blocks delivery. The
guest receives no credential, URL or connector response. This call leaves
public clone requests stateless.

## Revoke, rotate and recover

```sh
bunker --node "$profile" secret revoke "$agent" search_token \
  --owner "$owner" --vault "$vault"
bunker --node "$profile" secret remove "$agent" search_token \
  --owner "$owner" --vault "$vault"
```

`revoke` keeps the value and withdraws the grant. `remove` deletes both from
the current store. These commands apply to future requests. An authorized
request in flight can finish, and a recipient can retain bytes it received.
For a compromised connector or device, also invalidate the credential at
its issuer and issue a new one.

The owner profile holds an encrypted snapshot for each owner and agent.
XChaCha20-Poly1305 authenticates the values, labels and grants against the
owner and agent identities. Directory names reveal those identities and
file sizes can reveal approximate data size. The daemon keeps this store
separate from replicated data, exports, writer transfers and guest files.
The recovery kit can rederive the local key for an intact store. It cannot
recreate missing credentials or grants on a replacement device.

Keep the clock accurate and protect the profile against rollback.
Restoring an old profile can restore an old grant. After device loss,
rotate credentials at their issuers, set fresh values on the replacement
and review each grant again.

## Test locally

Run the store tests and the temporary mutual TLS connector tests from
`node/`. They use synthetic inputs, disposable directories and loopback.

```sh
go test -race -count=1 ./internal/secretstore ./internal/agentstore
```

For the sandboxed worker test on Apple silicon with cgo, install
`wat2wasm` and build the local worker and validator. From the repository
root, with Cargo dependencies cached, run

```sh
cargo build --locked --offline --bin bunker-worker --bin bunker-validator
cd node
go test -tags=integration -count=1 -run '^TestPrivateAgent' ./internal/runtime
```

The [fixture packer](../tests/fixtures/private/build.py) wraps two small
public programs in the WIT interface. Both answer `ok` on a public probe.
On a private call, [append](../tests/fixtures/private/append.wat) appends
one `x` to a snapshot and [search](../tests/fixtures/private/search.wat)
requests the `search` tool. The test checks the state limit, wrong binding
and attempts to mix state changes and tool requests.
