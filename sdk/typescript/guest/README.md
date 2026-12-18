# TypeScript paper-index guest experiment

[paper.ts](paper.ts) is checked both as TypeScript and as the restricted input language supported by AssemblyScript. The same lookup runs in the Vitest corpus check and the portable guest. The [AssemblyScript adapter](assembly/adapter.ts) implements the canonical wasm32 ABI for [agent.wit](../../../agent.wit). It handles the presence of empty replies, validates raw UTF-8 before conversion and returns no state or effects. Bump allocation relies on a fresh instance per event. There is no JavaScript engine, Node API or arbitrary npm module support inside the component.

This is a fixed, public development fixture. The production source builder and deployment recipe remain Rust-only. No host compiler can be selected by an agent. Never give these development commands an author-supplied project.

## Reproduce on Apple silicon

Use the repository's pinned development tools and populated local package caches. From the project root, build the trusted reference and test workers first when starting from a clean target.

```sh
CARGO_NET_OFFLINE=true make guest-artifacts rust-build
make typescript-guest-check
make mac-typescript-guest
```

The [fixture recipe](build.mjs) copies two verified source files into a private temporary directory. AssemblyScript 0.28.9 compiles them to Wasm. Its pinned Binaryen dependency evaluates the reviewed allocator initializer at build time after checking the exact module digest. An unexpected compiler, module or output stops the build. No per-request initialization code runs outside Wasmtime.

The [test linker](../../../runtime/wasm/tests/typescript_link.rs) accepts only the expected memory and three functions, rejects start functions and imports, and attaches only the two approved WIT metadata records from a verified Rust reference. It passes the resulting core through the existing component encoder, preflight and interface checks. The output must match [component.sha256](component.sha256). The linker refuses a conflicting existing output. The compatibility test is compiled only after linking, with a separate Cargo feature.

## Observed Mac results

One local debug-profile Wasmtime Pulley sample, with a fresh process for each guest. Cold compilation starts at component validation. First invocation includes creating the store and instance. The figures exclude process startup, the Mac supervisor and IPC.

| Guest | Component bytes | Core bytes | Imports | Initial 64 KiB pages | Cold compile | First invocation |
|---|---:|---:|---:|---:|---:|---:|
| Rust reference | 29,083 | 26,896 | 0 | 17 | 304.874 ms | 2.205 ms |
| TypeScript subset | 14,151 | 11,965 | 0 | 2 | 74.304 ms | 3.815 ms |

Both guests passed all seven [canonical cases](../../../tests/fixtures/papers.json), Unicode whitespace, malformed UTF-8, invalid events and unsupported routes. The host rejected an added import, invalid state, oversized input and exhausted memory, fuel and reply limits. Four invocations of the TypeScript fixture through the [isolated Mac worker](../../../node/internal/runtime/typescript_guest_darwin_test.go) took 790–999 ms end to end using temporary, locally signed workers. These are individual observations on one Mac.

**The guest remains disabled.** In an extra stress case with 262,144 ASCII bytes, the Rust reference hit the one-second deadline while this guest returned an empty reply. A test-only diagnostic with the original 10 million fuel and a 15-second deadline returned identical empty replies. The compatibility test records this machine's observed difference explicitly. Faster hardware or an optimized runtime can change that timing. These measurements do not establish production latency, compatibility for arbitrary TypeScript or permission to release this component.
