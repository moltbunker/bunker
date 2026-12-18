# Offline paper-index guest checks

These are separate from host qualification. A passing KVM guest never clears a host failure such as denied namespaces. A TCG prerequisite result covers only the monitor and launcher. Neither mode downloads tools, changes host security policy or needs host root.

Run from the project root using an unprivileged account, cached Go dependencies, a writable Go cache, locally installed QEMU and the appropriate [pinned Debian image](../README.md#kernel-preparation) in `.build/linux`. Each Go build checks for the 1.5 GiB workspace reserve plus 768 MiB of working space. The native toolchain, kernel, QEMU and local checkout are trusted inputs.

## Host-side input checks

```sh
python3 -B tests/linux/paper/test_paper.py
```

These unit tests reject invalid ELF headers, missing digest pins, linked files, excessive permissions or sizes and ambiguous mode requests. They never boot a guest.

## TCG prerequisites

```sh
python3 -B tests/linux/paper/paper.py prerequisites amd64
python3 -B tests/linux/paper/paper.py prerequisites arm64
```

This mode adds a temporary Go test through a build overlay without replacing any source file. `TestPaperGuestCapacity` uses the real Linux monitor and reserves the same memory and storage as a worker. `TestLinuxBoundary` uses the existing Go isolation probe to test the namespace launcher and sandbox restrictions. There is no Rust binary, Wasm invocation or daemon workflow in this mode.

## KVM worker and daemon

Use an x86-64 Linux host with unprivileged KVM access. Supply the trusted SHA-256 printed for `target/debug/bunker-worker` by the separate native musl build. Preserve that standalone static copy and the matching `target/paper-index.component.wasm` and `target/runtime-probe.component.wasm` outputs. The experiment requires the native worker pin independently of the bytes being loaded. Review any public fixture digest change before updating its pin.

```sh
python3 -B tests/linux/paper/paper.py kvm amd64 --worker-sha256 "$WORKER_SHA256"
```

The runner compiles fresh static Go binaries with `CGO_ENABLED=0`, `GOPROXY=off`, `-mod=readonly` and the ordinary integration build tag. It uses no test overlay here. It accepts only the expected worker digest and rejects a dynamic ELF, interpreter or mismatched architecture. It checks both component pins and the public corpus answers. Guest PID 1 checks the unpacked file digests against the archive manifest to catch incomplete extraction. Those local checks cannot authenticate a malicious builder.

The public paper index has a single required component digest across platforms. The test-only memory probe built on Linux amd64 used a different order for two groups of internal functions than the Apple silicon build. The KVM packer requires the Linux probe digest. A new compiler or an additional ordering requires another review. Never select a digest from the file being tested.

The guest runs `TestNativeLinuxWorker` and `TestPaperWorkflow` using the regular supervisor, daemon and CLI. They cover search and document responses, execution limits, clean memory, cancellation, stale generations, restart and refusal of a wrong worker pin. Require the exact passing test names in sequence. A skip, missing test, error, leftover worker cgroup or deadline fails the run.

## Isolation and limits

The disposable VM uses 1536 MiB of RAM, a 512 MiB tmpfs for profiles and staging, and no NIC, shared host directories, writable disks, interactive console or shell. The initramfs is bounded at 256 MiB. Guest PID 1 mounts procfs, sysfs and cgroup v2, delegates only the test subtree and starts the tests under UID and GID 1000 in its control subgroup. The monitor sees the guest's power class, available memory and free space. These signals say nothing about host battery or memory pressure. The parent bounds serial output at 64 KiB and guest wall time at 150 seconds.
