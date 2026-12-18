# Linux guest discovery, transport, provider and scheduler suites

Run the same Go tests as on the host in an isolated Linux guest. Reuse the
[pinned kernels](../../README.md), unprivileged [mesh runner](../init.go) and
the local module cache. Run from the project root.

```sh
python3 -I -B tests/linux/mesh/probes/test.py both
```

Each architecture boots two TCG guests with loopback only. The first runs
discovery, transport, provider and scheduler suites. The second runs the
[lease suite](../../../../node/internal/provider/leases/) and the lease-related
storage tests. Both use UID 1000, disposable profiles and synthetic identities. No test binaries or keys persist in the
guest. Only fixed pass markers or bounded test names and source locations
leave the guest.

The simulated NAT target has no inbound listener. It connects out to an
invited relay and holds one stream for a single signed challenge and answer.
The client starts with an independent issuer pin and a blank contact cache.
A relay cannot issue its own liveness statement for the target. It can drop a
request or consume an allowed slot. These tests cover the probe exchange,
including unavailable routes and reservation cleanup. They do not measure
Internet traversal, general circuit relays, public discovery or hardware.

The signed resource-offer exchange uses a real scheduler and a synthetic
local qualification signal for the public fixture. It withholds offers when
the readiness signal is missing, unqualified or stale. These tests do not
certify worker isolation or authorize admission to a production node.
