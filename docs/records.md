# What a node writes down about its own work

A node keeps a record of the steps it takes for a request, counts how they ended, and can write a report for someone who helps to find a problem. All of it stays on the computer. Nothing is sent anywhere, and a record never holds what a caller sent or what an agent answered.

## Steps

A step is one piece of work with a start, an end and a one-word outcome. `ok` means that it did what was asked. Four kinds exist today:

| Step | Where | What it is | Outcomes besides `ok` |
|---|---|---|---|
| `control.<Call>` | node | One call on the control socket, from the CLI or the Mac app | the gRPC code name, such as `DeadlineExceeded` or `ResourceExhausted` |
| `clone.query` | node | One try to get an answer from one clone | `timeout`, `cancelled`, `busy`, `expired`, `refused` |
| `clone.answer` | clone | The clone's side of that try | `refused`, `running`, `traffic`, `expired`, or the word of its worker run |
| `worker.run` | clone or node | One run of the agent's program in the worker | the worker's own code (`limit`, `trap`, …), `watchdog`, `memory`, `pressure`, `quarantine`, `timeout`, `cancelled`, `worker`, `unusable`, `failed` |

A step holds only fixed words, numbers and IDs. A value that is not a short word of letters, digits and `_ . : -` is stored as the word `invalid`. Folder names, keys, signatures, inputs and replies are never given to a step.

Calls that never passed the control socket's check are counted without a request ID. Watch streams are not recorded.

## Following one request

Every control call carries a request ID that the caller made. The trace of a request is derived from that ID, so the CLI, the node and anyone who reads the records get the same trace without anything extra being sent.

A clone is another program, often on another computer, and what the node sends it has no room for a trace. Both ends already compute the same ID for each exchange from what they send each other. The node's `clone.query` step stores that ID as `exchange` and as a link. The clone's `clone.answer` step uses the first 16 bytes as its trace and the next 8 as its own ID, which is exactly what the link names. The worker run is a child of that step and stores the ID that the worker was given and had to echo, as `worker_request`.

So a request is followed like this:

1. The CLI prints `Request ID: …` when a request ran out of time or no clone could take it. With `--json` it is the field `request_id`.
2. In the node's records, the `control.…` step with that request ID says how the call ended and how long it took. The `clone.query` steps of the same trace say which clones were tried.
3. Each `clone.query` links to the `clone.answer` in that clone's records, and its `worker.run` says what the worker did: for example `watchdog` after six seconds.

The asker still gets one of two refusals from a clone, as before. Why it was refused stays in the clone's own records.

## Where the records are

Each program keeps its records in the `logs` folder of its own private profile: the node in its profile, each clone in its own folder inside it. A hosting node keeps the records of the clones it runs. The deploying node has only its own side.

- `steps.jsonl` is the newer file and `steps.old.jsonl` the older one. The newer one becomes the older one at 1 MiB, so a folder never holds more than 2 MiB.
- Each line is one OpenTelemetry trace export in JSON with one span, so the usual tools read the files as they are. The attributes are `bunker.outcome`, `bunker.request_id` and the step's own words and numbers.
- A step that failed or took a second or longer is always kept. `bunkerd run --trace` keeps every step, and the node starts its clones the same way. On a Mac: `bunker daemon start --trace`.
- The node also writes one line to its standard output for every step that failed or was slow, with the request ID, the trace, the outcome and the milliseconds.

Writing a record never holds up the work it is about. Records go through a short queue to one writer. If the queue is full or the folder cannot be written, the record is dropped and counted, and the work goes on.

## Counts

`bunkerd run --metrics 127.0.0.1:PORT` answers `GET /metrics` in the Prometheus text format. It is off unless asked for, accepts only an address of this computer, and refuses a request that names another host. If the port is taken the node says that metrics are off and runs without them.

| Name | Meaning |
|---|---|
| `bunker_steps_total{step,outcome}` | Finished steps |
| `bunker_step_seconds_total{step,outcome}` | Time spent in them |
| `bunker_records_dropped_total` | Records that could not be queued or stored |
| `bunker_jobs_active`, `bunker_memory_reserved_bytes` | Worker runs in progress and the memory held for them |
| `bunker_peers_connected` | Connections to other nodes |

These are the node's own counts. A clone counts its steps in its records only, so requests that reach a clone straight from another computer are not in the node's counts.

## The report

With the daemon running, `bunker doctor --export FILE` writes diagnostics and the newest node and clone records to a new private file of at most 4 MiB. The daemon filters the records before sending them to the CLI. If the daemon stops between pages, the CLI leaves no report.

The report omits keys, folder names, questions and replies. It includes timestamps, outcomes and caller-selected request IDs. Review those fields before sharing it.

## Not built

- The worker program writes nothing itself. Its supervisor records the run and the ID the worker echoed.
- Nothing shows one request as a tree. The records are read with a tool for OpenTelemetry files, or by ID.
- The Mac app does not start the node with `--trace` or `--metrics`.
- Clones have no counts endpoint.
