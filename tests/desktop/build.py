"""Build the macOS-only lifecycle fixture with a pin for the local debug worker."""

import hashlib
import os
from pathlib import Path
import platform
import subprocess

ROOT = Path(__file__).resolve().parents[2]
WORKER = ROOT / "target/debug/bunker-worker"
OUT = ROOT / ".build/bin/bunkerd-fixture"


def build():
    if platform.system() != "Darwin":
        raise SystemExit("The desktop lifecycle fixture requires macOS and cgo")
    if WORKER.is_symlink() or not WORKER.is_file() or WORKER.stat().st_size > 128 << 20:
        raise SystemExit("Expected a locally compiled debug worker")
    if WORKER.stat().st_uid != os.geteuid() or WORKER.stat().st_mode & 0o022:
        raise SystemExit("Unexpected worker ownership or permissions")
    if any(p.is_symlink() for p in (ROOT / ".build", OUT.parent, OUT)):
        raise SystemExit("Unsafe build output")
    OUT.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    pin = hashlib.sha256(WORKER.read_bytes()).hexdigest()
    env = dict(os.environ, GOWORK="off", GOPROXY="off", CGO_ENABLED="1",
               GOFLAGS="", GOTOOLCHAIN="local")
    subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                    "-tags=bunker_fixture", "-ldflags=-X bunker.local/node/internal/runtime.fixtureWorkerDigest=" + pin,
                    "-o", str(OUT), "./cmd/bunkerd"],
                   check=True, timeout=180, env=env, cwd=ROOT / "node")


if __name__ == "__main__":
    build()
