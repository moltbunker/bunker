# Monitor a deployment on Linux or macOS

Run `bunker monitor` on the **deploying computer**. It reads the local
daemon's authenticated agent snapshots over its Unix socket. It never
starts or stops a daemon, contacts providers, sends an agent a request,
or reads back an agent's answer.

## Check one deployment

Use the same account and absolute profile path as the deploying daemon.
Choose a name or the full agent ID from `bunker ls`. Once the agent is
activated, check the last known state of its three clones.

```sh
bunker --node "$profile" monitor shift --nodes
```

`--nodes` requires placement on at least four hosts. Omit it for three
clones running locally. The first successful match pins the agent and
release for this run. Replacing the deployment under the same name cannot
count as recovery.

For a short repeatable check, use a one-second interval.

```sh
bunker --node "$profile" monitor shift --nodes --duration 3s --interval 1s --json
```

## Keep a week of evidence

Choose a deployment with more than seven days of runtime remaining. Run
from a private directory and choose a new output file for every observation.

```sh
(
  umask 077
  set -C
  bunker --node "$profile" monitor shift --nodes --duration 168h --interval 30s \
    --json > shift-week.jsonl
)
```

With `--json`, standard output contains one compact JSON object per line.
Each sample records a UTC timestamp, state, serving clone count, replacement
count, hosting node count, and whether a daemon boot change or recovery
was observed. The final summary gives sample, failure, boot change and
recovery totals. The report omits agent names, IDs, peer addresses, routes,
profile paths and raw errors. Diagnostics on standard error stay separate.

| Observation | Meaning |
|---|---|
| `healthy` | All three original clones were serving at the daemon's last checks. |
| `degraded` or `starting` | Fewer than three clones were serving. |
| `replacement` | All three slots were serving and a spare had taken over. |
| `placement_mismatch` | The deployment did not meet the four-host requirement. |
| `missing`, `ambiguous` or `changed` | The selected release could no longer be identified uniquely. |
| `daemon_unreachable`, `daemon_busy` or `timeout` | No current observation was possible. Zero counts in these rows mean unknown. |
| `boot_changed` | The local daemon reported a different boot since its last successful snapshot. |
| `recovered` | The selected release returned to healthy after at least one unhealthy sample. |

Omit `--duration` for one check. For repeated checks the interval defaults
to 30 seconds. Each control request has a three-second timeout. Failed
requests increase the wait between attempts up to one minute or the
requested interval, whichever is longer. A successful read restores the
normal interval. The last check can finish just after the requested window.

The command exits successfully only if every sample was healthy. An
interrupted run reports `complete: false` when it can write its summary.
Missing summaries indicate incomplete evidence. A successful run only
describes the sampled state. Brief interruptions can occur between samples.
When the deploying daemon is offline this monitor cannot see the hosts.
The [Docker fleet test](../tests/docker/README.md) exercises failover and
checks actual replies independently.
