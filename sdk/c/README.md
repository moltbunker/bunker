# Build and run local agents on Apple silicon

[Provision the optional kit](#provision-the-optional-kit) first. Run these commands from the project root in one shell. The CLI uses the matching local daemon for builds and tests. The example uses a disposable node profile and the reviewed [transform example](examples/transform.c). Electron and an owner key are unnecessary.

The first command that needs the node can start it automatically. The daemon keeps running after the CLI exits. Keep `profile_dir` set for all steps and [stop the test node](#stop-the-test-node) when finished.

## Build a C program

```sh
B=.build/mac-wasm/bunker
profile_dir="$(mktemp -d)"
"$B" --node "$profile_dir" wasm build --public \
  --sha256 c0151f3d59e392cf2f26ec5911b1e9ec875ab5b1e9a23a96acd2df1bb1d9327a \
  --route upper --input 'Bunker 2.0' --expect 'BUNKER 2.0' \
  --out .build/mac-wasm/my-app sdk/c/examples/transform.c
```

The operator reviews the public source and supplies its SHA-256, one route and an exact test result. Use `--expect-sha256` for binary or long replies. A pipe may provide source through the positional file name `-`. Only one UTF-8 C11 file of at most 64 KiB is accepted. Include [bunker.h](bunker.h), implement `handle`, and write at most 65,536 bytes to the supplied reply buffer. The target is freestanding wasm32 with no libc, packages, imports or startup function. Request and reply bytes can include zeroes.

Every new output directory represents fresh local authorization. The directory is claimed before compiling and remains consumed after failure. The two compiler boots are disposable and offline. The same compiler and machine are used for both, so a match establishes repeatability within this environment. It cannot prove the compiler is honest. After matching, the isolated Rust validator packages the core and the sandboxed Wasmtime worker checks the operator's test. A successful directory contains `request.json`, `receipt.json` and `agent.wasm`. The receipt is unsigned.

## Run a component

```sh
"$B" --node "$profile_dir" wasm run --public \
  --sha256 cd5e8d438c2edb90f8dfaea1a9a749a6c46acd77be5b025e7816aa2e38069d56 \
  --route reverse --input Bunker .build/mac-wasm/my-app/agent.wasm
```

The example returns `reknuB`. Use the digest of the actual reviewed artifact if your approved toolchain differs. The executable verifies the component before running. File inputs must be ordinary non-executable files without symlinks, extra hard links or group/world write access. For binary payloads pipe bytes through `--stdin`. JSON replies include base64 and, when valid, UTF-8 text.

Other compatible components may implement any computation within the [agent.wit](../../agent.wit) profile. Limits are 64 MiB per component, of which at most 48 MiB is code, 256 KiB per request, 64 KiB per reply and 512 MiB Wasm memory in a local run, 10 million fuel and a one-second guest deadline. Each invocation is stateless and has no granted effects, WASI, filesystem, network or credentials. Pass only public input. Treat all output as untrusted.

## Let an agent propose a new program

The [author](examples/author.c) accepts a digit and generates a new C program that shifts lowercase letters. Its `write` route returns the proposed file. The operator chooses where to put it. No build starts from a proposal alone.

```sh
"$B" --node "$profile_dir" wasm build --public --out .build/mac-wasm/writer \
  --sha256 d72c3ead6ebdbd85de06357d4d7a4b46e6f2af4068039546cc3c6792e55399ba \
  --route write --input 3 --expect-sha256 67a4354d444aab8108f1871df6b16b290977454807d5d4b1e48db3be950bc120 \
  sdk/c/examples/author.c

"$B" --node "$profile_dir" wasm run --public --source-out .build/mac-wasm/proposed \
  --sha256 62690ef0de2510556d8f38ab6d2fee9cde983e0645bfd7f5edb08c676143ecc2 \
  --route write --input 3 .build/mac-wasm/writer/agent.wasm
```

Review `proposed/agent.c` before authorizing compilation. The proposal records the author's component digest, route, input digest and output digest. The following authorization matches only the reviewed shift-by-three source.

```sh
"$B" --node "$profile_dir" wasm build --public --out .build/mac-wasm/shift \
  --sha256 67a4354d444aab8108f1871df6b16b290977454807d5d4b1e48db3be950bc120 \
  --route shift --input xyz --expect abc .build/mac-wasm/proposed/agent.c
```

An application with local shell access has the operator's authority. Never grant shell access or let a guest supply CLI flags, expected pins, output locations or authorization. The local operator controls the request directories. They are a retry guard within a trusted local account, separate from the signed controller's durable budget. A local receipt alone grants no release or network authority. Continue with [signed WASM replicas](../../protocol/wasm-replicas.md) to review the component, enroll providers, activate and query the application.

## Stop the test node

After the last test, drain and stop the daemon on the disposable profile.

```sh
"$B" drain --profile "$profile_dir"
"$B" stop --profile "$profile_dir"
```

## Provision the optional kit

Use the existing Go, Rust, protoc and Python development environment on Apple silicon with Hypervisor.framework enabled. The [offline packager](../../runtime/builder/package_mac.py) pins the local Homebrew QEMU executable, the previously cached ARM64 kernel at `.build/linux/debian-20250803+deb13u8-arm64` and the [ARM64 Zig 0.14.1 wheel](https://files.pythonhosted.org/packages/94/84/2ca431d4f7984a260b5115a5ab130c1459d0b0ed08c5ae7d4093e52cb4a3/ziglang-0.14.1-py3-none-manylinux_2_17_aarch64.manylinux2014_aarch64.musllinux_1_1_aarch64.whl) in a private `.build/mac-wasm/compiler.whl` cache. The expected archive SHA-256 is `7994b27f3cbfcedea43f9b7552e38b45857bdf0e9a45065474092dd74e7048cf`. The guest uses only the extracted static executable. The packager does not install it or fetch dependencies. Changes in any tool pin require review.

Run `make mac-wasm` to rebuild the CLI, daemon and separate owner authority from local dependencies. Keep the matching `kit-*` directory beside the CLI and daemon. The VM has two virtual CPUs, 1,536 MiB RAM and no network, attached disks or host shares. A build reserves 4 GiB of host memory and 512 MiB of staging capacity. A private per-user temporary workspace coordinates guardians. The [focused Mac integration](../../tests/builder/mac_agent.py) runs with `python3 -B tests/builder/mac_agent.py` and retains its two applications for inspection.

The C kit supports the examples above. The [desktop package](../../apps/desktop/README.md#local-apple-silicon-app) also needs a matching base kit digest and five additional compiler images.
