"""Prove the two OS implementations interoperate across private serial pipes."""

import argparse
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from kernel import CACHE, ROOT, kernel
from run import MACHINES, initramfs

MESH = CACHE / "mesh"
BINARY = "./internal/p2p/testdata/mesh"


def build(work, name, source, system, arch):
    env = dict(os.environ, GOOS=system, GOARCH=arch, CGO_ENABLED="0", GOFLAGS="",
               GOWORK="off", GOPROXY="off", GOTOOLCHAIN="local")
    out = work / name
    subprocess.run(["go", "build", "-tags=bunker_mesh", "-mod=readonly", "-trimpath",
                    "-buildvcs=false", "-ldflags=-s -w", "-o", str(out), source],
                   cwd=ROOT / "node", env=env, timeout=180, check=True)
    if out.stat().st_size > 32 << 20:
        raise SystemExit("Unexpected mesh binary size")
    return out


def boot(arch, work, host):
    guest = build(work, "mesh", BINARY, "linux", arch)
    init = build(work, "init", "../tests/linux/mesh/init.go", "linux", arch)
    archive = work / "mesh.cpio"
    initramfs(archive, [init, guest])
    generated = sum(path.stat().st_size for path in (host, guest, init, archive))
    if generated > 128 << 20:
        raise SystemExit("Generated mesh files exceeded the 128 MiB budget")
    qemu, machine, console = MACHINES[arch]
    args = [
        qemu, "-no-user-config", "-nodefaults", "-no-reboot", "-accel", "tcg,thread=single",
        "-machine", machine, "-cpu", "max", "-smp", "1", "-m", "320M", "-nic", "none",
        "-display", "none", "-monitor", "none", "-serial", "stdio", "-kernel", str(kernel(arch)),
        "-initrd", str(archive), "-append",
        f"console={console},115200 rdinit=/init quiet loglevel=0 panic=1 oops=panic -- bunker-vm-mesh",
    ]
    print(f"Booting linux/{arch} (TCG, private serial channel, no NIC, "
          f"{generated / 2**20:.1f} MiB generated)", flush=True)
    env = {"PATH": os.environ["PATH"], "HOME": str(work), "TMPDIR": str(work), "GOMAXPROCS": "2"}
    start = time.monotonic()
    # Both directions are inherited anonymous pipes. Neither endpoint accepts
    # a path, IP address, port, public key or protocol from its command line.
    with subprocess.Popen(args, cwd=work, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as vm:
        try:
            with subprocess.Popen([host, "--private-mesh"], cwd=work, env=env,
                                  stdin=vm.stdout, stdout=vm.stdin) as mac:
                vm.stdout.close()
                vm.stdin.close()
                try:
                    code = mac.wait(timeout=55)
                    if code or vm.wait(timeout=5):
                        raise SystemExit(f"Mesh check failed on linux/{arch}")
                finally:
                    if mac.poll() is None:
                        mac.kill()
                        mac.wait(timeout=5)
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait(timeout=5)
    print(f"PASS Darwin ↔ Linux/{arch}, QUIC and TCP fallback in {time.monotonic()-start:.1f}s", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", nargs="?", choices=[*MACHINES, "both"], default="both")
    selected = parser.parse_args().arch
    if platform.system() != "Darwin":
        raise SystemExit("Run this Darwin-to-Linux fixture on a Mac")
    cpu = {"arm64": "arm64", "x86_64": "amd64"}[platform.machine()]
    targets = list(MACHINES) if selected == "both" else [selected]
    for arch in targets:
        kernel(arch)
    if MESH.is_symlink():
        raise SystemExit("Unsafe mesh directory")
    MESH.mkdir(mode=0o700, exist_ok=True)
    info = MESH.stat()
    if not MESH.is_dir() or info.st_uid != os.geteuid() or info.st_mode & 0o7777 != 0o700:
        raise SystemExit("Mesh temporary directory must be private")
    with tempfile.TemporaryDirectory(dir=MESH, prefix="host-") as tmp:
        host = build(Path(tmp), "host", BINARY, "darwin", cpu)
        for arch in targets:
            with tempfile.TemporaryDirectory(dir=MESH, prefix="guest-") as guest:
                boot(arch, Path(guest), host)


if __name__ == "__main__":
    main()
