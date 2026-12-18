"""Boot an offline QEMU TCG guest with only explicitly named local test inputs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import selectors
import stat
import subprocess
import tempfile
import time

from kernel import CACHE, ROOT, kernel

TESTS = {
    "profile": "./internal/profile",
    "storage": "./internal/storage",
    "peer": "./internal/identity/peer",
    "workload": "./internal/identity/workload",
    "identity": "./internal/identity",
    "bunkerd": "./cmd/bunkerd",
}
MACHINES = {
    "arm64": ("qemu-system-aarch64", "virt", "ttyAMA0"),
    "amd64": ("qemu-system-x86_64", "pc", "ttyS0"),
}
IMAGE_LIMIT = 112 << 20
EXAMPLE_HASH = "96a1b2e92b05d9b6753e8ddcb873d75063e2e27c96da1fa52a94655d1f5b2a7d"


def build(arch, tmp):
    env = dict(os.environ, GOOS="linux", GOARCH=arch, CGO_ENABLED="0", GOFLAGS="",
               GOWORK="off", GOPROXY="off", GOTOOLCHAIN="local")
    outputs = []

    def compile_go(name, flags, source):
        path = tmp / name
        subprocess.run(["go", *flags, "-mod=readonly", "-trimpath", "-buildvcs=false",
                        "-ldflags=-s -w", "-o", str(path), source],
                       check=True, timeout=180, env=env, cwd=ROOT / "node")
        outputs.append(path)
        if sum(item.stat().st_size for item in outputs) > IMAGE_LIMIT:
            raise SystemExit("Guest binaries exceed the initramfs budget")

    compile_go("init", ["build", "-tags=bunker_vm_smoke"], "../tests/linux/init.go")
    compile_go("bunkerd", ["build"], "./cmd/bunkerd")
    compile_go("bunker", ["build"], "./cmd/bunker")
    for name, package in TESTS.items():
        compile_go(name + ".test", ["test", "-c"], package)
    return outputs


def initramfs(path, binaries):
    # Write a deterministic "newc" archive. Character devices exist only as
    # guest metadata. No mknod, host tree traversal or elevated privileges.
    with path.open("xb") as archive:
        inode = 0

        def entry(name, mode, data=b"", device=(0, 0)):
            nonlocal inode
            inode += 1
            label = name.encode("ascii") + b"\0"
            links = 2 if stat.S_ISDIR(mode) else 1
            fields = (inode, mode, 0, 0, links, 0, len(data), 0, 0, *device, len(label), 0)
            archive.write(b"070701" + "".join(f"{n:08x}" for n in fields).encode("ascii"))
            for payload in (label, data):
                archive.write(payload)
                archive.write(b"\0" * (-archive.tell() % 4))

        for directory in ("dev", "proc", "tmp"):
            entry(directory, stat.S_IFDIR | 0o755)
        entry("dev/console", stat.S_IFCHR | 0o600, device=(5, 1))
        entry("dev/null", stat.S_IFCHR | 0o666, device=(1, 3))
        entry("bunker-test-only", stat.S_IFREG | 0o444, b"bunker-vm-smoke-v1")
        # The owner trust unit test refers to this public synthetic example.
        # Refuse to include an edited or private manifest by accident.
        example = ROOT / "paper-index.yaml"
        if example.is_symlink() or not example.is_file() or example.stat().st_size > 8192:
            raise SystemExit("Unexpected example manifest")
        data = example.read_bytes()
        if hashlib.sha256(data).hexdigest() != EXAMPLE_HASH:
            raise SystemExit("Review the example manifest before including it in the guest")
        entry("paper-index.yaml", stat.S_IFREG | 0o444, data)
        digests = {}
        for binary in binaries:
            data = binary.read_bytes()
            digests[binary.name] = hashlib.sha256(data).hexdigest()
            entry(binary.name, stat.S_IFREG | 0o555, data)
        entry("bunker-test-digests", stat.S_IFREG | 0o444, json.dumps(digests).encode("ascii"))
        entry("TRAILER!!!", 0)
        if archive.tell() > IMAGE_LIMIT:
            raise SystemExit("Initramfs too large")


def console(command, tmp):
    deadline = time.monotonic() + 150
    log = bytearray()
    # Suppress inherited QEMU configuration, networking, input and host files.
    with subprocess.Popen(command, cwd=tmp, env={"PATH": os.environ["PATH"], "HOME": str(tmp)},
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as vm:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(vm.stdout, selectors.EVENT_READ)
                while True:
                    if not selector.select(max(0, deadline - time.monotonic())):
                        raise SystemExit("QEMU exceeded its wall-clock budget")
                    part = os.read(vm.stdout.fileno(), 4096)
                    if not part:
                        break
                    log.extend(part)
                    if len(log) > 65536:
                        raise SystemExit("QEMU exceeded its output budget")
            status = vm.wait(timeout=max(0, deadline - time.monotonic()))
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait(timeout=5)
    lines = log.decode("utf-8", "replace").splitlines()
    markers = [line for line in lines if line.startswith("BUNKER_VM_")]
    if status or not markers:
        raise SystemExit(f"QEMU failed before a complete run (status {status})")
    return markers


def run(arch):
    image = kernel(arch)
    qemu, machine, console_device = MACHINES[arch]
    with tempfile.TemporaryDirectory(dir=CACHE, prefix="smoke-") as work:
        tmp = Path(work)
        print(f"Building linux/{arch} guest binaries", flush=True)
        archive = tmp / "smoke.cpio"
        initramfs(archive, build(arch, tmp))
        kernel(arch)  # Recheck the pinned bytes immediately before launch.
        args = [
            qemu, "-no-user-config", "-nodefaults", "-no-reboot", "-accel", "tcg,thread=single",
            "-machine", machine, "-cpu", "max", "-smp", "1", "-m", "320M",
            "-nic", "none", "-display", "none", "-monitor", "none", "-serial", "stdio",
            "-kernel", str(image), "-initrd", str(archive), "-append",
            f"console={console_device},115200 rootfstype=ramfs rdinit=/init quiet panic=1 oops=panic -- bunker-vm-smoke",
        ]
        print(f"Starting linux/{arch} TCG, {archive.stat().st_size} bytes of initramfs", flush=True)
        start = time.monotonic()
        observed = console(args, tmp)
        expected = [f"BUNKER_VM_START {arch}", "BUNKER_VM_CLI_OK", "BUNKER_VM_LIFECYCLE_OK",
                    *(f"BUNKER_VM_TEST_OK {name}" for name in TESTS),
                    f"BUNKER_VM_PASS {arch}"]
        if observed != expected:
            raise SystemExit(f"Guest did not complete all checks: {observed[-1][:100]}")
        print(f"PASS linux/{arch} in {time.monotonic() - start:.1f}s (TCG). "
              f"Authenticated CLI, lifecycle and {', '.join(TESTS)} suites.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", nargs="?", choices=[*MACHINES, "both"], default="both")
    selected = parser.parse_args().arch
    for target in MACHINES if selected == "both" else (selected,):
        run(target)
