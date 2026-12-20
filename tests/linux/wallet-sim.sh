#!/bin/sh
# Guest-side check. Run in a disposable, offline Linux container as described
# in docs/wallet.md. The profile lives entirely on the container's tmpfs.
set -eu
[ "$(id -u)" = 1000 ] && [ "$PWD" = /lab ] && [ ! -e /lab/sim ] || exit 2
[ -x ./bunker ] && [ -x ./bunkerd ] || exit 2
export HOME=/lab TMPDIR=/lab
profile=/lab/sim

wallet() {
    ./bunker --node "$profile" wallet "$@" --json
}

refuse() {
    if wallet "$@" >/dev/null 2>&1; then
        echo "Unexpected acceptance of wallet $1" >&2
        exit 1
    fi
}

start_simulator() {
    : > ready
    ./bunkerd wallet-sim --profile "$profile" "$@" >ready &
    pid=$!
    attempts=0
    until grep -q '"msg":"ready"' ready; do
        kill -0 "$pid"
        attempts=$((attempts+1))
        [ "$attempts" -le 100 ] || exit 1
        sleep 0.1
    done
    wallet > result
    grep -q '"network": "bunker-sim-v1"' result
    grep -q '"asset": "SIM"' result
}

start_simulator --credit-units 1000000 --hourly-units 300
grep -q '"available_units": "1000000"' result
wallet quote order1 --id op1 --hours 720 > result
grep -q '"total_units": "216000"' result
digest=$(sed -n 's/.*"terms_sha256": "\([0-9a-f]*\)".*/\1/p' result)
[ "${#digest}" -eq 64 ]
refuse quote order1 --id other --hours 720
refuse request op1 --digest 1111111111111111111111111111111111111111111111111111111111111111
wallet request op1 --digest "$digest" > result
grep -q '"reserved_units": "216000"' result
wallet submit op1 --digest "$digest" > result
grep -q '"pending_units": "216000"' result
refuse cancel op1 --digest "$digest"
# Abruptly interrupt just the fixture daemon. The new boot must recover the
# one pending transfer, reject conflicting terms and never fund itself again.
kill -KILL "$pid"
wait "$pid" 2>/dev/null || true
start_simulator
grep -q '"generation": "2"' result
wallet submit op1 --digest "$digest" > result
grep -q '"pending_units": "216000"' result
grep -q '"revision": "4"' result
wallet settle op1 --digest "$digest" > result
grep -q '"escrow_units": "216000"' result
grep -q '"head_number": "1"' result
old_block=$(sed -n 's/.*"block_hash": "\([0-9a-f]*\)".*/\1/p' result)
[ "${#old_block}" -eq 64 ]
wallet reorg op1 --digest "$digest" > result
grep -q '"head_number": "0"' result
grep -q '"disputed_units": "216000"' result
grep -q '"escrow_units": "0"' result
grep -q '"available_units": "784000"' result
refuse refund op1 --digest "$digest" --served-hours 0
wallet quote order2 --id op2 --hours 1 > result
second=$(sed -n 's/.*"terms_sha256": "\([0-9a-f]*\)".*/\1/p' result)
[ "${#second}" -eq 64 ]
refuse request op2 --digest "$second"
wallet cancel op2 --digest "$second" >/dev/null
./bunker stop --profile "$profile" >/dev/null
wait "$pid"
start_simulator
grep -q '"generation": "3"' result
grep -q '"disputed_operation_id": "op1"' result
for action in reconcile reconcile reorg; do
    wallet "$action" op1 --digest "$digest" > result
    grep -q '"revision": "9"' result
    grep -q '"state": "confirmed"' result
    grep -q '"escrow_units": "216000"' result
    grep -q '"disputed_units": "0"' result
    grep -q "\"orphaned_block_hash\": \"$old_block\"" result
    grep -q "\"transaction\": \"sim-tx-$digest\"" result
    new_block=$(sed -n 's/.*"block_hash": "\([0-9a-f]*\)".*/\1/p' result)
    [ "${#new_block}" -eq 64 ] && [ "$new_block" != "$old_block" ] || exit 1
done
refuse refund op1 --digest "$digest" --served-hours 721
for retry in 1 2; do
    wallet refund op1 --digest "$digest" --served-hours 24 > result
    grep -q '"revision": "10"' result
    grep -q '"available_units": "992800"' result
done
refuse refund op1 --digest "$digest" --served-hours 0
wallet operation op1 > result
grep -q '"state": "closed"' result
grep -q '"refunded_units": "208800"' result
grep -q '"provider_units": "6840"' result
grep -q '"burned_units": "288"' result
grep -q '"treasury_units": "72"' result
./bunker stop --profile "$profile" >/dev/null
wait "$pid"
echo "Wallet simulation passed. One SIM transfer after restart and fork, 208800 returned and 992800 available."
