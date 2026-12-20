# Local test wallets

The [local EVM](#pay-for-a-deployment-on-a-local-evm) runs token and escrow contracts for a signed agent deployment. The [SIM wallet](#local-wallet-simulation) exercises a separate accounting model without a blockchain. Both are for disposable test funds only.

## Pay for a deployment on a local EVM

This exercise uses Anvil at `127.0.0.1:8545`, chain ID `31337`, a deployed test BUNKER token and a compatible three-slot escrow. Keep Anvil isolated in the owner daemon's private network namespace. Anvil trusts local RPC callers with its unlocked accounts. Never expose the port, use a real wallet or reuse a recovery kit from another environment. The runtime expects the contracts to be deployed separately.

Choose the payer before creating the profile.

- **Direct.** Anvil unlocks the payer. The CLI can request an exact token approval and a separate escrow transaction. The payer covers gas.
- **Sponsored.** Anvil unlocks the gas sponsor. A [separate signer](#pair-a-disposable-payer) controls the payer, which needs test BUNKER but no native gas. The escrow allowance must start at zero. Funding and extensions use an exact token permit inside the sponsored transaction. An unavailable sponsor blocks the action. The daemon never falls back to spending gas from the payer.

Start a dedicated owner profile with the [four-host setup](../tests/docker/README.md), adding `--local-evm /absolute/path/to/manifest.json` to `bunkerd run --agents`. The mode requires a signed node list and remote placement. Use a regular private manifest file with mode 0600. It contains only these public values from the reviewed local deployment.

| JSON fields | Values |
|---|---|
| `genesis`, `token_hash`, `escrow_hash` | Block zero hash and Keccak-256 hashes of deployed contract code, in lowercase hex with a 0x prefix |
| `token`, `escrow`, `payer` | Distinct lowercase 0x addresses for the test token, escrow and local account |
| `sponsor` | Optional distinct lowercase 0x address of the unlocked local gas sponsor. Omit for direct mode. |
| `providers` | Array of three distinct payout addresses in release slot order |
| `hourly_per_slot` | Positive decimal string in units of 10⁻¹⁸ BUNKER per clone-hour |

Keep the profile and chain together. Reopening the agent service requires the same manifest values. A fresh chain needs a fresh profile. The daemon checks the network, genesis, bytecode, versions, token linkage, symbol, decimals and unlocked transaction sender. Sponsored mode also checks the token and escrow signing domains. The daemon accepts neither a remote RPC URL nor arbitrary call data.

To invite local watchers to new paid placements, pass `--local-evm-checker KEY` three times at startup with distinct peer public keys in lowercase hex. These are network identities. The payout addresses in `providers` are EVM accounts.

### Use a recovery wallet on the Mac

Open **Wallet → Check built-in wallet** and select an existing kit-backed vault. Confirm the request and unlock the vault in the signer’s terminal. A standard app-managed node can show this address without connecting to a chain. Treat the address as a test account and keep it separate from real funds.

For purchases, follow steps 1 and 2 of the [sponsored setup](#pair-a-browser-wallet-in-the-mac-app) with a disposable payer matching this address. Check the vault again on the selected profile, choose **Built-in wallet** and then **Pair built-in wallet**. Review the payer, sponsor, chain and amount before signing. The signer may require all twelve words for a payment. Enter them only in the independent signer. Use **Reserved runtime** to resume, extend or refund a purchase. After a cancellation, refresh the order before trying again.

### Pair a browser wallet in the Mac app

Use a **disposable sponsored profile** on chain `31337`. The app needs the owner daemon's private Unix socket on the same Mac. A separate Docker container's profile is inaccessible to the app. Use the four-host setup above for remote placement. Keep the chain and all hosts private.

1. Set `APP` to the [local app bundle](../apps/desktop/README.md#local-apple-silicon-app) and `profile` to the owner's absolute profile directory. Use **`"$APP/Contents/Resources/bin/bunkerd"`** for the owner. The packaged daemon checks the bundled worker, build tools and owner signer against pinned hashes. A plain Go build lacks these pins.
2. Start that daemon with `run --profile "$profile"`, the signed node list, `--agents`, `--local-evm /absolute/path/to/manifest.json` and **`--desktop-lifecycle`**. The manifest must name a sponsor. The lifecycle flag grants desktop control over deployments and node operations for this boot. Quit any open copy of Bunker and run `"$APP/Contents/MacOS/bunker-desktop" --profile "$profile"`. Direct mode remains read-only in Wallet. The default app-managed node has no payment controls.
3. Use a disposable browser profile with an injected EIP-1193 wallet in your default browser. Select chain `31337` and the manifest's payer as the first account. The wallet must support `personal_sign` and `eth_signTypedData_v4`. Keep real accounts and recovery words out of this exercise.
4. Choose **Wallet → Pair browser wallet**. Check the payer and sponsor in the native dialog. A one-use page opens on `127.0.0.1`. Expand **Review all details**, compare the profile, genesis, token and escrow with your fixture, then choose **Pair wallet**. Sign the challenge in the extension. Return to Bunker to verify pairing.

Pairing lasts 15 minutes on this daemon boot and authorizes no payment. Review each request within three minutes or before its earlier chain deadline. Changing account or chain interrupts the review. Start again from Bunker if a link expires. Never share the link. **Disconnect** clears the daemon's pairing and queued approvals. It cannot revoke a signature already sent or reverse a transaction.

### Deploy and manage paid runtime

1. Choose **Wallet → Deploy agent**. Enter a unique name, the build's exact public probe input and **1–8,783 whole hours**. Choose the folder containing `agent.wasm` and `receipt.json`, then select the release owner's existing `owner.vault` in a separate private directory. All three providers can read the probe.
2. Review the build digests, owner and signed lifetime. The app allows up to 24 extra hours for review and extensions, capped at 8,784 hours from preparation. Only the quoted hours are billed. The paid clock starts at activation. Any remaining paid time must fit before the signed release expires.
3. Check the native quote for all three providers. In the browser, verify the release, price and deadlines, then sign the escrow authorization and exact token permit. The sponsor submits the transaction and pays gas. Check **Activity** for the deposit.
4. Approve the release with the independent owner prompt. After all three clones prove readiness, review activation in Bunker, sign the activation in the browser wallet and approve the evidence as owner. Wait for Bunker to confirm deployment.

Use **Refresh** after an interruption. Check **Activity** and **Reserved runtime** before retrying. A browser confirmation means the signature was sent. The daemon still has to verify the result.

| What you see | Next step |
|---|---|
| Draft | Choose **Resume**, enter the intended hours and review the quote. |
| Funded, awaiting activation | Choose **Resume** with the same owner vault. The app reuses the deposit. You can also choose **Stop and refund**. |
| Active | Choose **Manage** and enter a new **total** term. Only the additional hours require payment. Extending escrow leaves the signed release deadline unchanged. |
| Ready to close | Choose **Stop and refund** and review the maximum refund. The app stops the agent before requesting the wallet signature. If you cancel signing, the agent stays stopped. Retry the refund to return the deposit less confirmed charges. |

If pairing expires, pair again before resuming. For an uncertain payment, [check the order status](#check-status-and-recover) before making another request.

### Sponsored checkout on Linux

Use the [Linux installation](linux.md) with a disposable recovery-backed vault. Run `bunker setup`, `bunker kit make` and `bunker wallet evm address` in an isolated test account. Choose that address as the payer before deploying the local test fixture. For the commands below, set `profile` to the absolute path of the running sponsored owner profile with a [signed host list](host-list.md). Use a reviewed build with the public test input `xyz`.

```sh
bunker --node "$profile" deploy ./build --name shift --input xyz --nodes --days 31 --plan
bunker --node "$profile" deploy ./build --name shift --input xyz --nodes --days 31 --prepare-only --json
```

Set `id` and `release` to the returned `id` and `release_sha256`. Review the quote below, then choose your own `limit` in smallest BUNKER units. Thirty-one signed days leave a day for setup and any later extension of a 720-hour purchase.

```sh
checkout() {
    bunker --node "$profile" wallet evm checkout "$id" --release "$release" "$@"
}
checkout --hours 720 --plan
checkout --hours 720 --max-wei "$limit"
bunker --node "$profile" resume "$id" --release "$release"
bunker --node "$profile" ask shift xyz
```

The signer asks separately for pairing, funding and permission to activate the escrow. Review the payer, providers, contract and amounts on the terminal. The owner still signs the release and the fresh activation evidence during `resume`. Use `--vault` on each signing command to choose a different vault. Pairing and activation consent expire. If funding succeeded and activation was interrupted, repeat checkout with the same target to refresh consent without paying again.

For two additional hours, review `checkout --hours 722 --plan` and choose a new limit. If a host missed an extension, keep the owner running to retry delivery. The host enforces its previously received deadline until it accepts the update.

```sh
checkout --hours 722 --max-wei "$extra_limit"
bunker agents stop shift --profile "$profile"
checkout --refund
bunker --node "$profile" wallet evm status "$id" --release "$release"
```

### Pair a disposable payer

Skip this section in direct mode. To create a payer for the sponsored fixture, set `vault` to an unused absolute path ending in `owner.vault` in a private directory outside the node profile. Use the [Rust authority](../runtime/crypto/authority/src/wallet.rs) at a trusted foreground terminal. These examples use `jq` to extract public decisions.

```sh
bunker-authority init "$vault"
bunker-authority kit-make "$vault"
bunker-authority wallet-address "$vault"
```

Use the **wallet address** as `payer` in the manifest and fund that address with local test BUNKER. The public owner key printed by `init` has a separate role. The signer derives the test account at `m/44'/60'/0'/0/0`. A kit-backed vault restored with `bunker-authority kit-restore "$vault"` yields the same address. Check it against a known public address with `bunker-authority wallet-address "$vault" "$payer"`. A legacy vault without a kit cannot sign these decisions.

With the owner daemon running, set `profile` to its absolute profile directory. Pairing proves control of the payer for 15 minutes on this daemon boot. The challenge expires in three minutes and authorizes no payment.

```sh
challenge=$(bunker wallet evm challenge --node "$profile" --json | jq -er '.decision') &&
    bunker-authority wallet-sign "$vault" "$challenge" |
    bunker wallet evm pair --signature-stdin --node "$profile" --json
```

Compare the displayed chain, genesis, payer, token, escrow and sponsor with your trusted fixture. Type `approve` only if they match. The signer reads your passphrase at the terminal and asks for the disposable kit words when a token charge is involved. Keep terminal recording off. Never pass the words or passphrase through the CLI, arguments, environment, files or pipes. Only signatures travel down the anonymous pipe.

### Fund, activate, extend and refund

1. Follow [Prepare and review](external-agent.md#prepare-and-review) with `--nodes` and a signed lifetime long enough for the purchase. Use `--days 32` in place of `--minutes 30` for this 30-day example. The signed deadline starts at preparation. The escrow clock starts at activation.
2. Set `id` and `release` to the draft's full `agent` and `release_sha256` values. Quote all three slots. The charge is `3 × hourly_per_slot × additional hours`. Set `limit` independently to the maximum additional amount you approve, in the same units as `cost_wei`. Keep amounts as decimal strings.

```sh
bunker wallet evm balance --node "$profile" --json
payment() {
    action=$1
    shift
    bunker wallet evm "$action" "$id" --release "$release" --node "$profile" --json "$@"
}
payment quote --hours 720
```

For **sponsored mode**, define this helper once. It requests a review, pipes the signer's response into the CLI and queues one approval in daemon memory. It sends no transaction. Review the agent, release, providers, price, additional hours, exact amount and deadlines at the signer. Each new preparation replaces the previous decision.

```sh
authorize_payment() {
    purpose=$1
    shift
    decision=$(payment prepare --for "$purpose" "$@" | jq -er '.decision') || return 1
    bunker-authority wallet-sign "$vault" "$decision" |
        bunker wallet evm authorize --signature-stdin --node "$profile" --json
}
authorize_payment fund --hours 720 --max-wei "$limit"
```

In both modes, run the matching action only after review. Skip all `authorize_payment` calls in direct mode.

```sh
payment fund --hours 720 --max-wei "$limit"
payment status
```

3. [Enroll and check readiness](external-agent.md#enroll-and-check-readiness) using separate owner approvals. Funding permits enrollment. For sponsored service, queue `activate` before submitting the signed activation. The owner must still approve the fresh clone evidence. Set `activation_file` to the absolute path of that approval. The `agents activate` command starts the escrow clock.

```sh
authorize_payment activate
bunker agents activate "$id" --profile "$profile" --release "$release" \
    --approval "$activation_file"
payment status
```

4. To add two hours without restarting, quote the new **total** of 722. Review the additional charge before setting `extra_limit`. Repeating the same target cannot purchase another two hours.

```sh
payment quote --hours 722
authorize_payment extend --hours 722 --max-wei "$extra_limit"
payment extend --hours 722 --max-wei "$extra_limit"
bunker agents stop "$id" --profile "$profile"
authorize_payment refund
payment refund
payment status
bunker agents remove "$id" --profile "$profile"
```

Stop a signed deployment before refunding it. Before the signed deadline, the daemon checks that the assigned hosts have stopped. An unsigned draft can be refunded directly. Refunds work during a payment pause and close the order. The owner receives the deposit less confirmed charges. A missing quorum earns nothing. A charged slot pays a 5% fee, rounded down in token units. Four fifths of the fee is burned, rounded down, and the treasury receives the rest.

End a sponsored session with `bunker wallet evm disconnect --node "$profile" --json`. A disconnect, a fresh challenge or a daemon restart clears pairing and queued decisions. It cannot reverse a mined transaction or revoke a signature already sent to a relayer.

### Use an external test signer

For pairing, use `personal_sign` on the exact UTF-8 bytes of the challenge's `decision`. For each action, request the signing objects from the same `prepare` call. For example, replace the sponsored funding helper with the following preparation.

```sh
payment prepare --for fund --hours 720 --max-wei "$limit" --typed-data
```

Review `typed_data` and, for charges, `permit_typed_data` with a disposable account using `eth_signTypedData_v4`. The first object authorizes the exact escrow call. The second permits the escrow to collect the exact additional amount. The local signer reconstructs these messages from `decision`. The `digest` and `permit_digest` fields allow comparison.

Have the signer pipe one lowercase hex line followed by LF and EOF into `bunker wallet evm pair --signature-stdin --node "$profile" --json` or `bunker wallet evm authorize --signature-stdin --node "$profile" --json`. Use 65-byte `r || s || v` signatures with `v` equal to 27 or 28, without a `0x` prefix. For funding and extensions append the permit signature to the authorization on the same line. Pairing, activation and refunds each take one signature. Never place signatures on the command line.

### Check status and recover

| `payment status` state | Meaning |
|---|---|
| `missing` | No confirmed reservation. Check `allowance_wei` for an outstanding direct approval. |
| `funded` | The deposit is in escrow. The service clock has not started. |
| `active` | Activation was confirmed. The paid term may have elapsed even if the order remains open. |
| `refunded` | The order is closed. `refunded_wei` may be zero if all hours were paid. |

Review and submit a decision within three minutes. The escrow signature also has a chain deadline ten minutes after the observed block timestamp. The local signer checks its own clock, so a stale development block can require a fresh block and new preparation. If the pairing expires, pair again and prepare the intended action anew.

The daemon saves each intended call and sender nonce before transmission. Keep the profile private because this journal can contain signed authorizations. After a lost reply, check status. This can reconcile an already mined payment without sending another transaction. If an operation remains unmined, retry the same action and target with a fresh authorization when required. A conflicting nonce or a displaced receipt blocks spending. Never discard the journal to force a retry.

### Check a service hour

Run three isolated instances of `bunkerd local-checker --profile NEW_DIRECTORY --index N` with indices 0, 1 and 2. Use a fresh directory per process and a trusted local input pipe. The first output line contains a peer public key and a temporary Ethereum voting address separated by a space. Invite the three peer keys with `--local-evm-checker` on the owner daemon. Register the three voting addresses with the disposable escrow. Keep each process running for the life of that escrow. The voting key exists only in memory.

The local coordinator sends one [JSON request](../node/internal/checker/checker_types.go) per line. Supply the owner key, agent ID and release digest in lowercase hex, the signed release and activation approval in hex, the escrow address, the three ordered payout addresses and the zero-based service hour. Use 0x prefixes for Ethereum addresses. The first request pins the escrow. Only use trusted jobs on an isolated network with private IPv4 provider endpoints.

Each checker verifies the owner signatures, a fresh readiness claim and the signed probe's expected result. The reply includes a unique exchange ID per successful query and an EIP-712 signature over the reservation, slot, hour, provider and observation. A missing reply leaves that slot unsigned. A relay submits the signed votes. Two distinct checkers must agree before the escrow pays a slot. The relay cannot cast a vote with its own address.

The default is one round. To require repeated checks, start a checker with
`--observations 2 --interval 1s` for a short lab run. Choose 2 to 12 rounds
and a delay of at least one second. Allow 30 seconds per round plus all
delays within the hour. Each checker controls its own timer. The optional
`Samples` array records one row per round in slot order. A slot earns a
vote only when every round returns a distinct, valid reply.

**Paid deadlines.** The owner checks escrow on queries, starts and periodic expiry checks. Each primary and spare saves the earlier of the signed expiry and the paid cutoff reported by the authenticated owner daemon. A disconnected host uses its local clock and that saved limit. An accelerated chain clock, a refund or an extension cannot be observed there until communication resumes. Providers trust the placing daemon's settlement checks.

**Compatibility.** Use matching daemon versions across a paid fleet. Earlier paid placements lack the saved cutoff. Stop, refund and retire those orders before deploying fresh releases. Free placements keep their previous record format.

**Limits.** The coordinator supplies the eligible hour and payout assignments. Samples demonstrate service at specific times. The lab trusts Anvil's ledger, unlocked sender and block clock. Live Base transactions and rollup finality remain outside this test.

## Local wallet simulation

Run a payment from quote to refund, interrupt the daemon, or replace a simulated block. **SIM has no monetary value.** The simulator never connects to a blockchain, signs a payment, starts an agent or grants a lease. Its account identifier cannot receive assets.

A dedicated `bunkerd wallet-sim` process owns a private SQLite journal and an authenticated Unix socket. The CLI must name the profile with `--node`. The desktop control role can inspect the same snapshot. Only the CLI role can change the simulation. The ordinary daemon keeps wallet operations disabled.

## Start with an empty profile

Use the `bunker` and `bunkerd` binaries from the same build. In one shell, start the simulator in the background. Keep the profile outside the repository.

```sh
profile=$(mktemp -d /tmp/bunker-sim.XXXXXX)
bunkerd wallet-sim --profile "$profile" --credit-units 1000000 --hourly-units 300 &
sim_pid=$!
```

Wait for the `ready` message. The two amounts are required together on the first start. The hourly price covers all three simulated slots. A positive multiple of 300 keeps every share exact in whole SIM units. For a profile that accepts only quotes from a pinned test issuer, see [Signed SIM offers](sim-offers.md).

## Quote 30 days and close after one

The example uses a shell function to select the same profile on every call. The quote reserves nothing. Review the order, amount, expiry and digest before requesting a hold.

```sh
sim_wallet() {
    bunker --node "$profile" wallet "$@"
}
sim_wallet
quote=$(sim_wallet quote order1 --id op1 --hours 720 --json)
printf '%s\n' "$quote"
digest=$(printf '%s\n' "$quote" | sed -n 's/.*"terms_sha256": "\([0-9a-f]*\)".*/\1/p')
```

Submit within five minutes. Before submission, `sim_wallet cancel op1 --digest "$digest"` releases the hold. Expired quotes and holds are released on the next wallet call.

```sh
sim_wallet request op1 --digest "$digest"
sim_wallet submit op1 --digest "$digest"
sim_wallet settle op1 --digest "$digest"
```

Once submitted, the transaction stays pending until the simulator verifies its receipt. To exercise a fork, run the optional recovery steps below **before** closing the order. The refund command supplies synthetic usage for all three slots. Use zero hours for a full refund or the booked duration for full service.

```sh
sim_wallet refund op1 --digest "$digest" --served-hours 24
sim_wallet operation op1 --json
```

| Step | Available SIM | Allocation |
| --- | ---: | --- |
| Quote | 1,000,000 | 720 hours at 300 SIM per hour |
| Request | 784,000 | 216,000 reserved |
| Submit | 784,000 | 216,000 pending |
| Settle | 784,000 | 216,000 in escrow |
| Close after 24 hours | 992,800 | 208,800 returned and 7,200 used |

The fixture divides the used amount into 6,840 for providers, 288 burned and 72 for the treasury. Cumulative refunds are already included in the available balance. Amounts, nonces, revisions and Unix timestamps are decimal strings in JSON. The CLI prints the terms digest as lowercase hexadecimal.

## Require an independent SIM payer

Use a separate empty test profile. The optional `--payer` flag takes a disposable Ed25519 **public** key as 64 lowercase hex characters. Keep the private key in the independent test process. When also using [signed provider offers](sim-offers.md), supply a different public key for `--offer-issuer`. Both pins are fixed at creation and restored on restart.

```sh
payer_profile=$(mktemp -d /tmp/bunker-payer.XXXXXX)
bunkerd wallet-sim --profile "$payer_profile" --credit-units 1000000 \
  --hourly-units 300 --payer "$payer_public" &
payer_pid=$!
```

After the ready message, quote and request a hold. Here the hourly rate comes from the test profile.

```sh
payer_wallet() {
    bunker --node "$payer_profile" wallet "$@"
}
quote=$(payer_wallet quote order1 --id op1 --hours 720 --json)
printf '%s\n' "$quote"
digest=$(printf '%s\n' "$quote" | sed -n 's/.*"terms_sha256": "\([0-9a-f]*\)".*/\1/p')
payer_wallet request op1 --digest "$digest" --json
```

While the operation is reserved, `payment.decision` contains the exact [canonical CBOR decision](../node/internal/wallet/payer.go) in lowercase hex. The payer must decode the bytes and review the domain `bunker/sim-pay`, version 1, profile, account, network, asset, keys, operation, order, terms digest, hours, total, cap, expiry, nonce, daemon generation and challenge. For a fixed-price quote without an offer, the decision limit equals the quoted total.

Sign those decoded bytes directly with the disposable Ed25519 test key. Have the independent process pipe the signature to the following command as **one line of 128 lowercase hex characters followed by LF**, then close the pipe. The CLI accepts this input only from an anonymous pipe. The [Linux integration test](../node/cmd/bunker/wallet_linux_test.go) demonstrates the entire exchange.

```sh
payer_wallet submit op1 --digest "$digest" --signature-stdin --json
```

The daemon accepts one matching signature before the quote expires. It keeps a fingerprint of the decision and its public context in the journal. Neither the signature nor a signed authorization is retained. The independent approval covers just this simulated submission. The ordinary CLI credential and the provider offer cannot approve it.

If the command loses its response, check `payer_wallet operation op1 --json`. A submitted order keeps its transaction and rejects another signature. If the order remains reserved after a daemon restart, fetch the new decision and obtain a fresh signature. The old challenge no longer works. Use the same settlement and refund commands as above with `payer_wallet`.

## Recover after interruption or a simulated fork

Stop the dedicated process and reopen the same directory without funding flags. Wait for readiness before calling `sim_wallet operation op1` again.

```sh
bunker stop --profile "$profile"
wait "$sim_pid"
bunkerd wallet-sim --profile "$profile" &
sim_pid=$!
```

A fresh boot changes the generation. The account, operation ID, transaction and last committed revision survive. Retry a lost response with the same operation ID and terms. A repeated action returns the current state without charging twice, except that a consumed payer signature is refused. A changed order or digest is rejected. Each disposable profile allows up to 256 operations.

To replace the latest confirmed deposit before its order closes, run the following once. This models a single-block fork with two deterministic local receipt observers.

```sh
sim_wallet reorg op1 --digest "$digest"
sim_wallet operation op1 --json
sim_wallet reconcile op1 --digest "$digest"
```

During a dispute the deposit leaves escrow and stays unavailable. New spending pauses. Earlier confirmed orders can still close. Reconciliation checks the original payer, transaction, nonce and amount against the replacement block. The recovered operation shows a new block hash and retains the orphaned hash. Repeating the recovery cannot create another deposit.

## Run the offline Linux check

The [guest script](../tests/linux/wallet-sim.sh) runs in an unprivileged container with an empty temporary filesystem. It interrupts a pending transfer, restarts the daemon, replaces a receipt, checks that spending pauses, restarts again and verifies the refund and duplicate handling. It needs a local Linux arm64 Docker engine, the exact Alpine image already present and cached Go dependencies.

From the repository root, build the test binaries and stream only those binaries and the script into the disposable container.

```sh
bundle=$(mktemp -d)
(
    cd node
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOWORK=off GOPROXY=off \
        go build -mod=readonly -trimpath -o "$bundle/" ./cmd/bunker ./cmd/bunkerd
)
image=sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
COPYFILE_DISABLE=1 tar -cf - -C "$bundle" bunker bunkerd -C "$PWD/tests/linux" wallet-sim.sh |
    docker run --rm --pull never --network none --read-only \
        --tmpfs /lab:exec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size=200m \
        --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges -i "$image" \
        sh -ec 'cd /lab && tar -xf - && timeout -s KILL 60 sh wallet-sim.sh'
```

This checks local behavior under controlled failures. This basic check uses an unpinned test profile. The [signed offer and payer check](../tests/docker/README.md) runs separately. Neither fixture uses a real price feed, verified service evidence, live escrow or public-chain finality.
