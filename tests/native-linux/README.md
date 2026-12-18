# Native Linux build and isolation checks

Run only on an authorized, private Ubuntu amd64 build machine. The account must be unprivileged, with a working SSH key and a previously verified host key. The build expects existing signed Ubuntu package indexes, system C tools, make, curl, binutils, Python, user systemd and 12 GiB free. It never uses sudo. The machine is trusted to read **all transferred source** and run build scripts. Keep production credentials and private profiles off the builder.

## Review locally

Run from the Bunker 2.0 directory. The first three commands make no network requests.

```sh
python3 -B tests/native-linux/test_host.py
python3 -B tests/native-linux/host.py check
python3 -B tests/native-linux/host.py manifest > .build/native-inputs.sha256
```

Create `.build` first on a clean checkout. Review every file named in the manifest and the two shell scripts. The source allowlist excludes desktop dependencies, private profiles, local logs, research, Git and build outputs. The automatic checks reject linked files, hidden paths, oversized inputs, binary NULs and private-key markers. They cannot recognize every credential. An altered snapshot refuses to transfer until reviewed again.

## Host run

After explicit authorization, run `python3 -B tests/native-linux/host.py run USER@HOST` with the approved account. It checks the pinned SSH host key, disables forwarding and streams a bounded archive into a fresh 0700 run directory under `~/bunker-linux`. It checks the manifest digest and each file hash there. A separate cache holds toolchains, dependency archives, temporary files and Go build objects. Nothing is installed system-wide. Existing builds stay separate and consume disk until the operator removes them. The host needs outbound access to the configured Ubuntu mirrors, Rust distribution archives, crates.io and the Go module proxy and checksum services during dependency acquisition. Build and test commands use the populated dependency caches.

| Evidence | Scope |
|---|---|
| `BUNKER_NATIVE_BUILT` | Native CLI and daemon, GNU Rust tests, reference guest checks, static musl worker with no interpreter or dynamic segment, and recorded artifact hashes |
| `BUNKER_NATIVE_BASELINE_PASS` | Linux Go vet and race suite with integration tags and disposable local state. Tests requiring a delegated service have a separate gate |
| `BUNKER_NATIVE_INTEGRATION_PASS` | Both named tests actually passed in a transient unprivileged systemd service. This includes the live supervised worker and CLI workflow with restart and cancellation |

The transient service requests delegated CPU, memory and process controllers using [systemd resource control](https://manpages.ubuntu.com/manpages/resolute/man5/systemd.resource-control.5.html). The worker launcher also requires working unprivileged user mappings, namespaces, pidfds, cgroup placement and syscall restrictions. A refused operation is a platform failure. Keep [Ubuntu AppArmor](https://documentation.ubuntu.com/security/security-features/privilege-restriction/apparmor/) and all kernel policies intact. A successful disposable VM cannot clear a failed native host gate.

## Optional separate KVM result

Use the `--kvm` flag only with explicit permission for the extra files, kernel download and VM launch. Review `python3 -B tests/native-linux/host.py manifest --kvm > .build/kvm-inputs.sha256` separately. The expanded manifest adds the wrapper, pinned kernel utility, QEMU helpers and dedicated guest initializer and runner. A native-only manifest cannot authorize this mode.

`python3 -B tests/native-linux/host.py run USER@HOST --kvm` executes the native workflow first. Only after its baseline succeeds does the wrapper fetch the SHA-256-pinned Debian amd64 kernel and boot the guest with two vCPUs and 1,536 MiB of RAM. The guest has no NIC, shared directories or persistent disk. Guest setup runs as guest PID 1 and drops privileges before exercising the real worker and CLI. `BUNKER_KVM_INTEGRATION_PASS` is separate from the direct host result. The command still fails if the native isolation test failed, even when both guest tests pass.
