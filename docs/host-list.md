# Sign a hosting list offline

A deploying daemon uses a signed list to pin the peers that can host its
agents. The operator chooses the peers. An independent Ed25519 issuer signs
the list. The four `bunker host-list` commands work offline on Linux and
macOS, with no daemon, network requests or access to a signing key.

## Collect the public keys

Obtain each hosting node's public peer key and exact listener address from
its operator. The operator can use `bunkerd run --show-contact` with that
node's normal startup options. Confirm the keys through a trusted channel.
Use a separate issuer public key and pin it independently on each deploying
computer. All keys below are 32-byte public keys in lowercase hex.

Each entry represents one computer. Remote placement needs at least four
distinct hosts for three clones and their spares. A signature authenticates
the entries. It cannot establish that the hosts are independent, reachable
or able to isolate a worker. Check the [Linux worker requirements](development.md#let-a-linux-node-isolate-agents)
on each host.

## Prepare and inspect

Work in a private directory. Set `issuer` and `peer1` through `peer4` to the
verified public keys. Replace these documentation addresses with the exact
IPv4 multiaddresses. A [hosting daemon](../protocol/wasm-replicas.md#clones-on-hosting-nodes)
binds one listener. Use its TCP address with a port from 1024 through 65023.
The next 512 TCP ports on that address must be available to its clones.
The record can hold one to sixteen hosts. The signature covers their order.

```sh
umask 077
bunker host-list prepare --issuer "$issuer" --generation 1 --out request.cbor \
  "$peer1=/ip4/192.0.2.11/tcp/4100" \
  "$peer2=/ip4/192.0.2.12/tcp/4100" \
  "$peer3=/ip4/192.0.2.13/tcp/4100" \
  "$peer4=/ip4/192.0.2.14/tcp/4100"

bunker host-list inspect request.cbor --issuer "$issuer"
```

Inspect the request on the signing computer. Check the issuer, network
`wasm`, generation, every peer and its addresses against the approved
inventory. Compare the SHA-256 of the file with the reviewed request.
The request is still unsigned.

## Sign, assemble and verify

Have the independent signer sign the **exact binary contents of
`request.cbor`** with plain Ed25519. The file already contains the complete
COSE `Sig_structure` for `bunker/hosting-nodes` version 1. Do not prehash,
hex-encode or wrap it again. Return only the raw 64-byte signature as
`signature.bin`.

```sh
bunker host-list seal request.cbor --issuer "$issuer" \
  --signature signature.bin --out nodes.cbor
bunker host-list verify nodes.cbor --issuer "$issuer" --json
```

`seal` verifies the signature before creating the signed list. Output files
must have new names. The JSON report includes `signature_verified`, the
issuer, generation as a decimal string, hosts and the SHA-256 of the exact
file. Only `seal` and `verify` return `signature_verified: true`.

## Adopt on the deploying computer

Verify the signed file again with the locally pinned issuer. Use an
absolute path to the list and an independently managed deploying profile.
Each hosting daemon needs `--agents --host-agents`, the same network and
reach, one `--listen` address, and invitations for the peers it accepts.
Ensure the deploying peer is invited before attempting placement.

```sh
bunkerd run --profile "$profile" --agents --network wasm --reach network \
  --nodes-issuer "$issuer" --nodes "$PWD/nodes.cbor"
```

On subsequent starts, keep `--nodes-issuer`. Omitting `--nodes` reuses the
list kept in the profile. See [deploy with an independent signer](external-agent.md)
for the placement and activation steps.

Lists have no expiry. For a replacement, increase `--generation` and add
`--after nodes.cbor` to each offline command with the previous signed list
as the reference. This requires the same issuer and a strictly newer
generation. The daemon retains its existing signed list when offered an
older or conflicting generation. Preserve the latest trusted copy when
provisioning a new profile.
