"""Verify cgroup delegation in offline Linux guests, optionally with a local worker."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fetch import ROOT, WORK, require_space, workspace
from build import check_elf
from kernel import kernel
from run import MACHINES, console, initramfs


def boot(arch, worker):
    kernel(arch)
    workspace()
    require_space(192 << 20)
    with tempfile.TemporaryDirectory(dir=WORK, prefix="cgroup-") as work:
        tmp = Path(work)
        env = dict(os.environ, GOOS="linux", GOARCH=arch, CGO_ENABLED="0", GOFLAGS="",
                   GOWORK="off", GOPROXY="off", GOTOOLCHAIN="local")
        init = tmp / "init"
        subprocess.run(["go", "build", "-tags=bunker_vm_worker", "-mod=readonly", "-trimpath",
                        "-buildvcs=false", "-ldflags=-s -w", "-o", str(init),
                        "../tests/linux/worker/guest.go"],
                       check=True, timeout=180, env=env, cwd=ROOT / "node")
        binaries = [init]
        if worker:
            path = WORK / arch / "bunker-worker"
            if path.parent.is_symlink():
                raise SystemExit("Unsafe worker directory")
            check_elf(path, arch)
            binaries.append(path)
        archive = tmp / "worker.cpio"
        initramfs(archive, binaries)
        qemu, machine, device = MACHINES[arch]
        args = [
            qemu, "-no-user-config", "-nodefaults", "-no-reboot", "-accel", "tcg,thread=single",
            "-machine", machine, "-cpu", "max", "-smp", "1", "-m", "320M",
            "-nic", "none", "-display", "none", "-monitor", "none", "-serial", "stdio",
            "-kernel", str(kernel(arch)), "-initrd", str(archive), "-append",
            f"console={device},115200 rootfstype=ramfs rdinit=/init quiet panic=1 oops=panic -- bunker-vm-worker",
        ]
        label = "cgroup v2 delegation" + (" and worker --version" if worker else " only")
        print(f"Booting linux/{arch} (TCG, {label})", flush=True)
        start = time.monotonic()
        observed = console(args, tmp)
        expected = [f"BUNKER_VM_START {arch}", "BUNKER_VM_CGROUP_OK"]
        if worker:
            expected.append("BUNKER_VM_WORKER_VERSION_OK")
        expected.append(f"BUNKER_VM_PASS {arch}")
        if observed != expected:
            raise SystemExit(f"Incomplete guest run on {arch}: {observed[-1][:120]}")
        print(f"PASS linux/{arch} ({time.monotonic()-start:.1f}s) {label}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", nargs="?", choices=[*MACHINES, "both"], default="both")
    parser.add_argument("--worker", action="store_true", help="Require actual staged Rust binary and version")
    args = parser.parse_args()
    for target in MACHINES if args.arch == "both" else (args.arch,):
        boot(target, args.worker)
