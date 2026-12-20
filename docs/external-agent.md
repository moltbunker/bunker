# Deploy a tested WASM agent with an independent signer

The Linux and macOS CLI can exchange public release and activation records with an independent owner authority. The CLI never needs the owner's private key. For the interactive Mac signer, use [the bundled deployment flow](../README.md#cli-reference).

The [Docker example](../tests/docker/README.md) runs the full sequence with a disposable signer. The commands below assume an existing owner daemon started with `--agents` and a signed four-node list, a reviewed build containing `agent.wasm` and `receipt.json`, and an independent signer that understands [WASM replicas](../protocol/wasm-replicas.md). Each host must accept the owner and meet the [Linux worker requirements](development.md#let-a-linux-node-isolate-agents).

## Prepare and review

Use a private working directory. Supply the trusted owner **public** key and the reviewed build digests as lowercase hex. The agent and test input are public to providers. Use the exact test input, including an explicit empty string for a zero-byte probe.

```sh
umask 077
bunker agents prepare "$build" --profile "$profile" --public --nodes \
  --name shift --input xyz --request-id shift-1 --minutes 30 \
  --owner "$owner_public" --sha256 "$component_sha256" \
  --receipt-sha256 "$receipt_sha256" > draft.json
```

Reuse the request ID for the same preparation if a response is lost. Changed choices require a new ID. Omitting `--nodes` selects local placement. The clock starts at preparation.

The response includes the full `agent` ID, `release_sha256`, `release_hex`, routes, memory in bytes per clone and Unix expiry. Keep `draft.json` private because the release contains peer details. Set `id` and `release` from the reviewed response. The signer must decode the canonical body, verify its digest and match the build, owner, placement, limits, routes, probe and expected reply independently before signing.

## Enroll and check readiness

Save the signed release envelope as lowercase hex in a regular file. Both approval paths must be absolute. Never put a signing key in an approval file.

```sh
bunker agents enroll "$id" --profile "$profile" --release "$release" \
  --approval "$release_file"
bunker agents list --profile "$profile" --json
```

Once all three clones are ready, obtain fresh evidence for the same release.

```sh
bunker agents prove "$id" --profile "$profile" --release "$release" > proof.json
```

The signer verifies `evidence_hex` against the signed release and the independently derived activation digest. A failed proof grants no authority. The signer can now sign the activation record. See [the working verifier](../node/cmd/bunker/agents_docker_linux_test.go) for the exact check.

## Activate and query

```sh
bunker agents activate "$id" --profile "$profile" --release "$release" \
  --approval "$activation_file"
bunker agents ask "$id" xyz --profile "$profile"
```

The shift fixture replies `abc`. To stop and then remove it, run the following while the hosting nodes are reachable.

```sh
bunker agents stop "$id" --profile "$profile"
bunker agents remove "$id" --profile "$profile"
```

Stopping preserves the deployment for `agents start` until expiry. Removal drops the placement. If a host is unavailable, check the current state and retry when it returns.
