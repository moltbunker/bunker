# Disposable Linux verification

Run the following commands from the project root with Python 3, Go, cached Go dependencies and the desired QEMU system emulators on the host. A writable Go build cache is required. Set `GOCACHE` if the default directory is unavailable. The harness does not install software or need administrator rights.

## Kernel preparation

Only the first command accesses the network. Omit it when the two verified kernels are already in `.build/linux/`. Either command can select one architecture with `arm64` or `amd64`.

```sh
python3 -I -B tests/linux/kernel.py arm64 amd64
python3 -B tests/linux/run.py both
```

The downloader accepts only the Linux images from Debian Trixie installer build `20250803+deb13u8`. The pins come from Debian's HTTPS [arm64 checksums](https://deb.debian.org/debian/dists/trixie/main/installer-arm64/20250803+deb13u8/images/SHA256SUMS) and [amd64 checksums](https://deb.debian.org/debian/dists/trixie/main/installer-amd64/20250803+deb13u8/images/SHA256SUMS), using `netboot/debian-installer/<arch>/linux`. This trusts the Debian HTTPS origin at pin selection time. The harness does not validate archive GPG signatures. The downloader validates SHA-256 before caching each kernel. The offline runner checks it again immediately before boot. An unavailable release or mismatched digest requires separate review of a replacement release and its published hashes.

## What runs

The runner builds a fresh static Linux daemon, CLI, test binaries and a one-shot Go init using `GOWORK=off`, `GOPROXY=off`, `CGO_ENABLED=0` and `-mod=readonly`. The `newc` initramfs is limited to 112 MiB and contains only the named binaries, a SHA-256 manifest, a marker, the hash-pinned synthetic paper-index fixture, empty mount points and guest device metadata.

The VM has one emulated CPU, 320 MiB of RAM, a 64 MiB disposable tmpfs for profiles and a serial console. The kernel unpacks the image into ramfs to avoid truncation at the default root tmpfs quota. Guest init checks all unpacked executables against the manifest before starting the daemon or CLI. These checks detect incomplete extraction. They provide no independent authentication of a locally built binary. There is no network adapter, host share, writable virtual disk, login shell, user configuration or interactive monitor.

The guest launches `bunkerd run` as UID and GID 1000 with a fresh profile and no owner credential. The checks cover mode 0600 on the database, WAL, SHM, peer identity files, control credentials and private Unix socket, duplicate writer refusal, crash recovery after SIGKILL, clean restart after SIGTERM, SIGINT shutdown, a stable public peer identity and refusal after the peer directory goes missing.

The guest runs `bunker status` and `bunker watch --once` as that same unprivileged user. A stale generation must return a complete snapshot matching the current status. After `bunker drain`, the status must report a higher cursor and a draining node. The harness requires an independent acknowledgement from `bunker stop`, a clean daemon exit, socket removal and a clean restart with a new generation.

The guest then runs the ordinary Go suites for profile, storage, peer identity, workload keys, owner trust and the daemon. The host requires every success marker in order and a clean QEMU exit. A deadline and serial output limit bound each boot. Temporary binaries and images are removed on exit.

These checks exercise Linux under QEMU TCG. Physical hardware, real disk power loss, systemd, live networking, Rust signer integration and the race detector require separate evidence.
