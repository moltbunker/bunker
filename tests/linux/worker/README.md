# Linux worker prerequisites

Run `python3 -B tests/linux/worker/guest.py both` from the project root with cached Go dependencies and [pinned Debian kernels](../README.md). Select `arm64` or `amd64` for one guest. Each QEMU TCG guest has a private RAM filesystem, no network adapter, no host shares and no writable disk. No host administration is required.

Guest PID 1 delegates a cgroup v2 subtree to UID 1000. The unprivileged process creates a group for one synthetic workload, sets and reads back controller values, uses clone-into-cgroup for process placement, checks peak RSS, CPU controller availability, memory accounting and task count, kills the workload through the group and verifies removal while the control process stays up. This mode exercises prerequisites independently of the [launcher suite](../isolation/README.md).

## Static worker build

The optional cross-build targets an Apple silicon host with Rust 1.93.0, its bundled rust-lld, Apple clang, ar, sed, Python 3, protoc and a cached Cargo registry. `python3 -B tests/linux/worker/build.py both --check` checks the offline cache. All three source archives must be present in `.build/linux/worker`. The two Rust target digests in [fetch.py](fetch.py) match the Rust 1.93.0 rustup channel manifest. The [Buildroot release hash](https://raw.githubusercontent.com/buildroot/buildroot/2025.02/package/musl/musl.hash) pins musl 1.2.5. The separate fetch script is the only part that makes network requests. It must not be used in an offline run.

Supply missing registry archives in the same private directory or in the public crates.io registry cache. Required target-specific packages include `memfd-0.6.6.crate` and `core_detect-1.0.0.crate`. Every staged crate must match the workspace lockfile.

Run `python3 -B tests/linux/worker/build.py both` with all dependencies available. It shares a temporary Cargo build directory, retains host tools between targets and discards target objects after each build. It checks free space against a 1.5 GiB reserve and rejects dynamic ELF images. No global installation is used. The output path is `.build/linux/worker/<arch>/bunker-worker`.

Run `python3 -B tests/linux/worker/guest.py both --worker` to require the actual static worker's version output inside each delegated group. The optional cross-build and worker version probe remain unverified until the pinned inputs are available. A version check cannot establish Wasmtime execution, sandbox compatibility or physical hardware support.
