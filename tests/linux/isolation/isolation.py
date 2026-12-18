"""Verify Linux worker isolation in disposable, offline QEMU guests."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from kernel import CACHE, ROOT, kernel
from run import MACHINES, console, initramfs

WORK = CACHE / "isolation"


def build(arch, tmp):
    env = dict(os.environ, GOOS="linux", GOARCH=arch, CGO_ENABLED="0", GOFLAGS="",
               GOWORK="off", GOPROXY="off", GOTOOLCHAIN="local")
    outputs = []
    for name, args, source in (
        ("init", ["build", "-tags=bunker_vm_isolation"], "../tests/linux/isolation/init.go"),
        ("probe", ["build", "-tags=bunker_vm_probe"], "../tests/linux/isolation/probe.go"),
        ("runtime.test", ["test", "-c"], "./internal/runtime"),
    ):
        dest = tmp / name
        subprocess.run(["go", *args, "-mod=readonly", "-trimpath", "-buildvcs=false",
                        "-ldflags=-s -w", "-o", str(dest), source],
                       check=True, timeout=180, env=env, cwd=ROOT / "node")
        outputs.append(dest)
    if sum(f.stat().st_size for f in outputs) > 32 << 20:
        raise SystemExit("Unexpected isolation test binary size")
    return outputs


def boot(arch):
    kernel(arch)
    if WORK.is_symlink():
        raise SystemExit("Unsafe isolation directory")
    WORK.mkdir(mode=0o700, exist_ok=True)
    info = WORK.stat()
    if not WORK.is_dir() or info.st_uid != os.geteuid() or info.st_mode & 0o7777 != 0o700:
        raise SystemExit("Unexpected isolation directory owner or permissions")
    qemu, machine, device = MACHINES[arch]
    with tempfile.TemporaryDirectory(dir=WORK, prefix="probe-") as work:
        tmp = Path(work)
        archive = tmp / "isolation.cpio"
        initramfs(archive, build(arch, tmp))
        args = [
            qemu, "-no-user-config", "-nodefaults", "-no-reboot", "-accel", "tcg,thread=single",
            "-machine", machine, "-cpu", "max", "-smp", "1", "-m", "320M",
            "-nic", "none", "-display", "none", "-monitor", "none", "-serial", "stdio",
            "-kernel", str(kernel(arch)), "-initrd", str(archive), "-append",
            f"console={device},115200 rootfstype=ramfs rdinit=/init quiet panic=1 oops=panic -- bunker-vm-isolation",
        ]
        print(f"Booting linux/{arch} (TCG, private RAM filesystem, no NIC)", flush=True)
        start = time.monotonic()
        observed = console(args, tmp)
        expected = [f"BUNKER_VM_START {arch}", "BUNKER_VM_UNQUALIFIED_OK", "BUNKER_VM_ISOLATION_OK",
                    "BUNKER_VM_DENIAL_OK", f"BUNKER_VM_PASS {arch}"]
        if observed != expected:
            raise SystemExit(f"Incomplete isolation run on {arch}: {observed[-1][:120]}")
        print(f"PASS linux/{arch} ({time.monotonic()-start:.1f}s) isolation and mandatory denial", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", nargs="?", choices=[*MACHINES, "both"], default="both")
    selected = parser.parse_args().arch
    for target in MACHINES if selected == "both" else (selected,):
        boot(target)
