"""Run provider networking and lease tests over isolated Linux loopback."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mesh import MESH, ROOT, MACHINES, build, initramfs, kernel
from run import console

GROUPS = (("discovery", "p2p", "provider", "scheduler"), ("leases", "storage"))


def exercise(arch, suites):
    kernel(arch)
    if MESH.is_symlink():
        raise SystemExit("Unsafe mesh directory")
    MESH.mkdir(mode=0o700, exist_ok=True)
    info = MESH.stat()
    if not MESH.is_dir() or info.st_uid != os.geteuid() or info.st_mode & 0o7777 != 0o700:
        raise SystemExit("Mesh temporary directory must be private")
    with tempfile.TemporaryDirectory(dir=MESH, prefix="probes-") as dirname:
        tmp = Path(dirname)
        inputs = [
            build(tmp, "init", "../tests/linux/mesh/init.go", "linux", arch),
            build(tmp, "mesh", "../tests/linux/mesh/probes/main.go", "linux", arch),
        ]
        env = dict(os.environ, GOOS="linux", GOARCH=arch, CGO_ENABLED="0", GOFLAGS="",
                   GOWORK="off", GOPROXY="off", GOTOOLCHAIN="local")
        for name in suites:
            package = "provider/leases" if name == "leases" else name
            out = tmp / (name + ".test")
            subprocess.run(["go", "test", "-c", "-mod=readonly", "-trimpath", "-buildvcs=false",
                            "-ldflags=-s -w", "-o", str(out), "./internal/" + package],
                           cwd=ROOT / "node", env=env, timeout=180, check=True)
            inputs.append(out)
        if sum(path.stat().st_size for path in inputs) > 60 << 20:
            raise SystemExit("Guest binaries exceed budget")
        archive = tmp / "probes.cpio"
        initramfs(archive, inputs)
        qemu, machine, device = MACHINES[arch]
        command = [
            qemu, "-no-user-config", "-nodefaults", "-no-reboot", "-accel", "tcg,thread=single",
            "-machine", machine, "-cpu", "max", "-smp", "1", "-m", "320M", "-nic", "none",
            "-display", "none", "-monitor", "none", "-serial", "stdio", "-kernel", str(kernel(arch)),
            "-initrd", str(archive), "-append",
            f"console={device},115200 rdinit=/init quiet loglevel=0 panic=1 oops=panic -- bunker-vm-mesh",
        ]
        print(f"Booting linux/{arch} (TCG, private loopback, no NIC, {archive.stat().st_size/2**20:.1f} MiB)", flush=True)
        start = time.monotonic()
        observed = console(command, tmp)
        if observed != ["BUNKER_VM_PASS " + name for name in suites]:
            raise SystemExit(f"Guest did not complete all checks: {observed[-1][:100]}")
        print(f"PASS linux/{arch} {', '.join(suites)} in {time.monotonic() - start:.1f}s", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", nargs="?", choices=[*MACHINES, "both"], default="both")
    selected = parser.parse_args().arch
    for target in MACHINES if selected == "both" else (selected,):
        for group in GROUPS:
            exercise(target, group)
