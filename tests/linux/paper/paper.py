"""Boot one offline Linux guest. Never fall back from the KVM worker tests to TCG."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from kernel import CACHE, ROOT, kernel
from run import MACHINES, console

RESERVE = 1536 << 20
IMAGE_LIMIT = 256 << 20
STATIC_WORKER = "target/debug/bunker-worker"
PUBLIC = {
    "target/paper-index.component.wasm": "9f7651f28bb3e00ba5853c558673c6e534d615560690e1c47d557c60fb9523eb",
    # Full KVM runs always package the native Linux amd64 build of the probe.
    "target/runtime-probe.component.wasm": "b6ef5770dcf3f6f5406354ec33353e842db510e494383a9626964c9baa45a1d1",
    "tests/fixtures/papers.json": "d10d9c9888a48e4bc98824b2421bbf1692f817c6387dea65c0bf1b1d756b96ab",
}


def space(extra):
    if shutil.disk_usage(CACHE).free < RESERVE + extra:
        raise SystemExit("Insufficient workspace space for the guest and 1.5 GiB reserve")


def checked_input(path, limit, executable=True):
    if path.resolve(strict=True) != path:
        raise SystemExit("Refusing a linked guest input")
    with open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as src:
        info = os.fstat(src.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or info.st_mode & 0o7022 or (executable and not info.st_mode & 0o100)
                or not 0 < info.st_size <= limit):
            raise SystemExit("Refusing unsafe guest input")
        data = src.read(limit + 1)
        if len(data) != info.st_size:
            raise SystemExit("Guest input changed while being read")
        return data


def static_worker(data, expected):
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit("Static worker does not match the recorded native build")
    if (len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01"
            or struct.unpack_from("<HHI", data, 16) != (2, 62, 1)):
        raise SystemExit("Expected an x86-64 ELF executable")
    offset, = struct.unpack_from("<Q", data, 32)
    stride, count = struct.unpack_from("<HH", data, 54)
    if stride != 56 or offset < 64 or not 0 < count <= 128 or offset + stride * count > len(data):
        raise SystemExit("Invalid worker program header table")
    code = False
    for i in range(count):
        kind, flags, start, _, _, size, _, _ = struct.unpack_from("<IIQQQQQQ", data, offset + i * stride)
        if kind in (2, 3) or start + size > len(data):
            raise SystemExit("Dynamic or truncated worker")
        if kind == 1 and flags & 1 and size:
            code = True
    if not code:
        raise SystemExit("Worker has no executable segment")


def build(arch, tmp, full):
    env = dict(os.environ, GOOS="linux", GOARCH=arch, CGO_ENABLED="0", GOFLAGS="",
               GOENV="off", GOWORK="off", GOPROXY="off", GOVCS="*:off", GOTOOLCHAIN="local",
               GOMAXPROCS="3", GOTMPDIR=str(tmp))
    binaries = {}

    def compile_go(name, flags, source):
        space(768 << 20)
        path = tmp / Path(name).name
        subprocess.run(["go", *flags, "-mod=readonly", "-trimpath", "-buildvcs=false",
                        "-ldflags=-s -w", "-o", str(path), source],
                       check=True, timeout=300, env=env, cwd=ROOT / "node")
        binaries[name] = path

    compile_go("init", ["build", "-tags=bunker_vm_paper_init"], str(HERE / "init.go"))
    if full:
        for name in ("bunker", "bunkerd"):
            compile_go(f".build/bin/{name}", ["build"], f"./cmd/{name}")
        compile_go("runtime.test", ["test", "-c", "-tags=integration"], "./internal/runtime")
        compile_go("bunkerd.test", ["test", "-c", "-tags=integration"], "./cmd/bunkerd")
    else:
        # Add a test to the runtime package for access to the actual scheduler
        # constants. Never replace a source file, even inside the overlay.
        virtual = ROOT / "node/internal/runtime/paper_vm_prereq_linux_test.go"
        if virtual.exists() or virtual.is_symlink():
            raise SystemExit("Refusing to shadow an existing runtime test")
        overlay = tmp / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(virtual): str(HERE / "prereq_test.go")}}))
        compile_go("probe", ["build", "-tags=bunker_vm_probe"], "../tests/linux/isolation/probe.go")
        compile_go("runtime.test", ["test", "-c", "-tags=bunker_vm_paper_prereq",
                                    f"-overlay={overlay}"], "./internal/runtime")
    return binaries


def pack(archive, binaries, worker_digest):
    # newc archive, with explicit guest paths only. No file tree traversal,
    # privileged host operations, guest shell or outbound network dependency.
    space(IMAGE_LIMIT)
    with archive.open("xb") as out:
        inode = 0

        def entry(name, mode, data=b"", device=(0, 0)):
            nonlocal inode
            inode += 1
            label = name.encode("ascii") + b"\0"
            links = 2 if stat.S_ISDIR(mode) else 1
            if out.tell() + len(data) + len(label) + 120 > IMAGE_LIMIT:
                raise SystemExit("Paper initramfs exceeds its limit")
            fields = (inode, mode, 0, 0, links, 0, len(data), 0, 0, *device, len(label), 0)
            out.write(b"070701" + "".join(f"{n:08x}" for n in fields).encode("ascii"))
            for block in (label, data):
                out.write(block)
                out.write(b"\0" * (-out.tell() % 4))

        for name in ("dev", "proc", "sys", "tmp", "node", "node/internal", "node/internal/runtime"):
            entry(name, stat.S_IFDIR | 0o755)
        entry("dev/console", stat.S_IFCHR | 0o600, device=(5, 1))
        entry("dev/null", stat.S_IFCHR | 0o666, device=(1, 3))
        entry("bunker-test-only", stat.S_IFREG | 0o444, b"bunker-vm-smoke-v1")
        digests = {}
        if worker_digest:
            for name in (".build", ".build/bin", "node/cmd", "node/cmd/bunkerd", "target",
                         "target/debug", "tests", "tests/fixtures"):
                entry(name, stat.S_IFDIR | 0o755)
            for name, pin in PUBLIC.items():
                data = checked_input(ROOT / name, 2 << 20, executable=False)
                if hashlib.sha256(data).hexdigest() != pin:
                    raise SystemExit(f"Unexpected public fixture digest for {name}")
                entry(name, stat.S_IFREG | 0o444, data)
                digests[name] = pin
            data = checked_input(ROOT / STATIC_WORKER, 128 << 20)
            static_worker(data, worker_digest)
            entry(STATIC_WORKER, stat.S_IFREG | 0o555, data)
            digests[STATIC_WORKER] = worker_digest
        for name, source in binaries.items():
            data = checked_input(source, 64 << 20)
            entry(name, stat.S_IFREG | 0o555, data)
            digests[name] = hashlib.sha256(data).hexdigest()
        entry("digests.json", stat.S_IFREG | 0o444, json.dumps(digests).encode("ascii"))
        entry("TRAILER!!!", 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prerequisites", "kvm"))
    parser.add_argument("arch", choices=tuple(MACHINES))
    parser.add_argument("--worker-sha256")
    args = parser.parse_args()
    full = args.mode == "kvm"
    if os.geteuid() == 0:
        parser.error("Use an unprivileged host account")
    if full:
        if not re.fullmatch(r"[a-f0-9]{64}", args.worker_sha256 or ""):
            parser.error("KVM requires the recorded native --worker-sha256")
        if (args.arch != "amd64" or platform.system() != "Linux" or platform.machine() != "x86_64"
                or not os.access("/dev/kvm", os.R_OK | os.W_OK)
                or not stat.S_ISCHR(os.stat("/dev/kvm").st_mode)):
            parser.error("KVM mode requires a Linux amd64 host with unprivileged /dev/kvm access")
    elif args.worker_sha256 is not None:
        parser.error("The TCG prerequisites mode cannot accept a worker")
    qemu, machine, device = MACHINES[args.arch]
    if shutil.which(qemu) is None:
        parser.error(f"Missing local {qemu}")
    kernel(args.arch)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=CACHE, prefix="paper-") as work:
        tmp = Path(work)
        archive = tmp / "paper.cpio"
        print(f"Building linux/{args.arch} guest inputs for {args.mode}", flush=True)
        pack(archive, build(args.arch, tmp, full), args.worker_sha256)
        space(0)
        command = [
            qemu, "-no-user-config", "-nodefaults", "-no-reboot",
            "-accel", "kvm" if full else "tcg,thread=single", "-machine", machine,
            "-cpu", "host" if full else "max", "-smp", "2" if full else "1", "-m", "1536M",
            "-nic", "none", "-display", "none", "-monitor", "none", "-serial", "stdio",
            "-kernel", str(kernel(args.arch)), "-initrd", str(archive), "-append",
            f"console={device},115200 rootfstype=ramfs rdinit=/init quiet panic=1 oops=panic -- paper-{args.mode}",
        ]
        tests = (("TestNativeLinuxWorker", "TestPaperWorkflow") if full
                 else ("TestPaperGuestCapacity", "TestLinuxBoundary"))
        expected = [f"BUNKER_VM_START {args.arch} paper-{args.mode}", "BUNKER_VM_PAPER_SETUP",
                    *(f"BUNKER_VM_PAPER_TEST {name}" for name in tests),
                    f"BUNKER_VM_PASS {args.arch} paper-{args.mode}"]
        print(f"Starting offline guest with {archive.stat().st_size} bytes of initramfs", flush=True)
        start = time.monotonic()
        observed = console(command, tmp)
        if observed != expected:
            raise SystemExit(f"Guest did not complete all checks: {observed[-1][:120]}")
        label = "KVM guest" if full else "TCG prerequisites only, no Rust worker"
        print(f"PASS linux/{args.arch} ({label}) {', '.join(tests)} in {time.monotonic()-start:.1f}s")


if __name__ == "__main__":
    main()
