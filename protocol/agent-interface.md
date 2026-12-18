# What an agent can ask for

[Wire profiles](README.md) · [Version 0.1](../agent.wit) · [Version 0.2](wit/agent-0.2.wit) · [Security protocol](../protocol.md)

Version 0.2 of the agent interface adds saved values, files, web requests, timers and model calls.

**Status.** The interface, its limits and the checks on what an agent returns are written. The daemon and the worker still run version 0.1 only, and refuse a 0.2 component. The signed form of the grants isn't specified yet.

## How it works

An agent has no imports, so it can't open a file, a socket or a clock. It returns a **step**, which is one of two things:

- **Pause.** A list of asks, plus a memo to itself. The daemon checks the asks, does the work, and calls the agent again with the answers and the memo.
- **Done.** A reply and a list of actions. This ends the event.

Every call starts with fresh memory. Only the event, the memo and the answers carry over.

| Wanted | Asks, answered during the event | Actions, done at the end |
|---|---|---|
| Saved values | `get-value`, `list-values` | `put-value`, `delete-value` |
| Files | `read-file`, `list-files`, `stage-part` | `put-file`, `delete-file` |
| Web | `fetch` | |
| Models | `infer` | |
| Timers | | `set-timer`, `cancel-timer` |
| Other | | `send`, `tool`, `build`, `propose-release`, `start-service` |

## Rules

1. **Nothing is allowed unless the owner allowed it.** With no grants an agent can only reply. One thing that isn't allowed refuses the whole step.
2. **Actions happen together or not at all.** The daemon saves the reply, values, file names and timers in one transaction. It applies them in the order given. `send` and the other commands are queued in that transaction and run after it.
3. **Asks happen at once.** A `fetch` or `infer` can't be undone if the agent fails later. Each ask gets a stable ID from the event, the step and its position. The daemon records an answer before using it, so a retry gets the same answer and nothing is sent twice. If it can't tell whether a request arrived, the answer is `uncertain`.
4. **Saved data is private by default.** Every write says who can read it: `owner` or `anyone`. Saving for `anyone` needs its own permission. `sealed` means that only the owner's devices can open the data.
5. **One clone acts.** A clone that stands by can read saved data and reply. Everything else belongs to the acting clone.
6. **Agents use names, never addresses.** A site, model or command is a name that the owner chose. The daemon holds the address and any secret, and an agent never sees a secret.
7. **The web stays outside.** Sites use HTTPS. The daemon checks the address it connects to and refuses private, local and link-local networks. It doesn't follow redirects. It answers `refused` instead.
8. **Paths can't be disguised.** Dot segments, double slashes, backslashes and encoded dots, slashes, semicolons or percent signs are refused before the path is compared with the allowed ones. Headers that ask a server to use another method or path are refused too. A site can still offer its own ways around this, such as a `_method` field in a query, so allow only sites and paths that you trust with the methods you pick.
9. **Only the daemon reports results.** An agent can't make up a completion, a sender or an answer.

## Limits

Nothing can raise these. The owner, the tier and the node can lower the number of calls, the number and frequency of timers, the output tokens for each model and the payload size for each command. If the owner lowers the number of timers, the ones already set stay until they are cancelled, and no new one fits.

| For one step | Limit |
|---|---|
| Asks | 16 |
| Actions | 64 |
| Everything returned | 7 MiB |
| Memo | 1 MiB |
| Reply | 2 MiB |

| For one item | Limit |
|---|---|
| Saved value | 1 MiB |
| File | 100 MiB, in 50 parts of 2 MiB |
| One file read | 2 MiB |
| One list | 100 names |
| Name of a value or file | 256 bytes. Letters, numbers and `. _ : - /`. Capitals count, so `Notes/a` and `notes/a` are different |
| Name of a timer, site, model or command | 63 bytes. Lowercase letters, numbers and `-`, starting with a letter |
| Web request | 1 MiB body, 2 KiB path, 32 headers, 8 KiB of headers |
| Web answer | 2 MiB |
| Model call | 64 turns, 32,768 output tokens |
| Command or timer payload | 1 MiB |
| Timer | 1 minute to 30 days, 16 for each agent |

| For one event | Limit | Checked by |
|---|---|---|
| Calls to the agent | 24 | Step check |
| Incoming payload | 1 MiB | Daemon, when 0.2 runs |
| Answers for one step | 5 MiB. The rest get `no-room` | Daemon, when 0.2 runs |
| Waiting for one web answer | 30 seconds | Daemon, when 0.2 runs |
| Waiting for one model answer | 2 minutes | Daemon, when 0.2 runs |
| Whole event | 10 minutes | Daemon, when 0.2 runs |

Storage used, daily model spending and traffic change over time, so the daemon part that does the work checks them. It answers `over-limit` when one is used up. If an action would pass a storage limit, the whole decision is refused.

## Checks

[The shared cases](../tests/fixtures/agent-steps.json) list allowed steps, steps that aren't granted, sizes around the limits, and malformed steps.

- [Rust](../runtime/wasm/src/step.rs) checks form and size.
- [Go](../node/internal/agentstep/check.go) checks form and size again, then compares the step with the grants.

The worker must also check every count and size before it copies a step out of the agent's memory. Otherwise a small agent could point many entries at the same memory and make the worker copy gigabytes. That part comes with the runtime.

A limit changes in the interface, both checks and the shared cases together.

## Version 0.1

Version 0.1 doesn't change. A component names its version in its export, so the runtime always knows which rules apply. An agent built for 0.1 keeps its own effects and gets none of the new ones. Moving to 0.2 means a rebuild and a new release that the owner approves.
