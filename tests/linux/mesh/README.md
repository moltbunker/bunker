# Darwin to Linux transport verification

Run this one-shot test on a Mac with Python 3, Go, the cached module graph, QEMU and the [pinned Debian kernels](../README.md). Select `arm64`, `amd64` or `both`. Use a writable Go build cache. The test needs permission to open ephemeral loopback sockets.

```sh
python3 -I -B tests/linux/mesh/mesh.py both
```

The runner launches an isolated Linux guest with TCG emulation and a private serial console. It provides no network adapter, host mount, disk, monitor or interactive shell. Linux PID 1 only configures its own console, loopback and disposable temporary directory before dropping the peer to UID 1000. Both peers run the [Go transport](../../../node/internal/p2p/) from separate temporary profiles. The runner deletes generated files on exit.

The peers exchange fresh public pins over the runner's inherited pipes. The fixture accepts no destination addresses or ports over that channel. It carries bounded datagrams and TCP stream fragments between each endpoint's own loopback sockets. QUIC and TCP authentication are end-to-end. The first challenge must succeed over QUIC. The Mac then disconnects, discards UDP traffic and requires a second challenge over authenticated TCP with yamux. The runner checks for a dropped QUIC-sized datagram, two successes at each end, clean guest shutdown and a successful emulator exit.

The serial fixture limits each payload to 2,048 bytes, reads at most 256 frames or 256 KiB per direction, and sets a 55-second wall deadline for each boot. It uses the parent harness's pinned kernel and initramfs checks without fetching anything. This exercises interoperability between the real transport stacks through simulated packet delivery. It supplies no evidence about physical Linux hardware, NAT traversal, Internet routing or discovery.
