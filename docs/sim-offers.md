# Signed SIM offers

A [wallet simulator](wallet.md) can require every quote to match an independently pinned test provider. Only a new simulator can opt in. Restarting it reads the same public key from the journal. Ordinary runtime offers still require zero charges.

## Try it locally

The [Docker fleet test](../tests/docker/README.md) runs `TestSignedOfferCLI` in restricted mode. A disposable provider offers 30 days of service. A [separate payer](wallet.md#require-an-independent-sim-payer) approves one order after a restart. The test rejects a stale signature, replaces a simulated block and checks that the CLI and the desktop control role report the same refund. No funds or chain access are needed.

For a separate fixture, supply the provider's Ed25519 public key as 64 lowercase hex characters. Keep its private key outside both programs.

```sh
profile=$(mktemp -d /tmp/bunker-offer.XXXXXX)
bunkerd wallet-sim --profile "$profile" --credit-units 1000000 \
  --hourly-units 300 --offer-issuer "$issuer" &
```

After the ready message, read the synthetic account with `bunker --node "$profile" wallet --json`. Have the fixture issuer bind the offer to that account, operation `op1` and order `order1`. Set `offer` to the lowercase hex envelope. This example asks for 720 hours at 300 SIM per hour for all three slots combined.

```sh
bunker --node "$profile" wallet quote order1 --id op1 --hours 720 \
  --offer "$offer" --max-units 216000 --json
```

A limit of 215999 fails. Quoting reserves nothing. The response includes the original offer, limit, terms digest, price and expiry. Review them before [requesting the hold](wallet.md#quote-30-days-and-close-after-one). Retrying with a different limit or signature requires a new decision. An expired offer releases an unsubmitted hold on the next wallet operation. The issuer cannot change a submitted order.

## Provider format

The [PriceOffer schema](../node/internal/wallet/offer.go) fixes the integer keys and types. Use the same deterministic CBOR and Ed25519 envelope as [other signed records](records.md). The [executable example](../node/cmd/bunker/wallet_linux_test.go) constructs the full public payload, signs it with a throwaway issuer and exercises both programs.

| Field | Required value |
| --- | --- |
| Domain and version | `bunker/sim-price`, version 1 |
| Network and asset | `bunker-sim-v1`, `SIM` |
| Audience | Exact simulator account, operation ID and order |
| Service | Three slots, 1–8784 whole hours, profile's combined hourly rate |
| Validity | Unix seconds, from issue up to but excluding expiry, at most 300 seconds |
| Cancellation | `refund-unserved-whole-hours` |
| Renewal | `false` |

The offer is at most 512 bytes before hex encoding. The payer's maximum is a separate whole-unit limit bound to the acceptance digest. A provider signature proves the offered price only. The simulator cannot pay a provider or activate an agent.
