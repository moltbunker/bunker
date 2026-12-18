"""Verify the three lifecycle triggers through the CLI without opening Electron."""

import json
from pathlib import Path
import selectors
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / ".build/bin"


def smoke(tmp):
    profile, control = tmp / "node", tmp / "control"
    control.mkdir(mode=0o700)
    args = [BIN / "bunkerd-fixture", "run", "--profile", profile, "--desktop-lifecycle",
            "--fixture-control", control]

    def cli(action):
        data = subprocess.check_output([BIN / "bunker", action, "--profile", profile],
                                       cwd=ROOT, env={}, timeout=5)
        return json.loads(data)

    with subprocess.Popen(args, cwd=ROOT, env={}, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as daemon:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(daemon.stdout, selectors.EVENT_READ)
                if not selector.select(12) or json.loads(daemon.stdout.readline(1024)).get("msg") != "ready":
                    raise SystemExit("Fixture startup failed")
            for n in (1, 2, 3):
                if cli("status")["activeJobs"] != 0:
                    raise SystemExit("Unexpected active job before trigger")
                start = time.monotonic()
                (control / f"start-{n}").touch(mode=0o600, exist_ok=False)
                seen = False
                while time.monotonic() - start < 11:
                    if (control / f"done-{n}").exists():
                        break
                    if not seen and cli("status")["activeJobs"] == 1:
                        seen = True
                    time.sleep(0.05)
                else:
                    raise SystemExit("Missing completion marker")
                if not seen or time.monotonic() - start < 2 or cli("status")["activeJobs"] != 0:
                    raise SystemExit("Missing admission, hold or release")
                print(f"PASS job {n}, reserved, executed and released", flush=True)
            cli("stop")
            if daemon.wait(timeout=8) != 0:
                raise SystemExit("Fixture shutdown failed")
        finally:
            if daemon.poll() is None:
                daemon.kill()
                daemon.wait(timeout=5)
    if list(control.glob("paper-*")):
        raise SystemExit("Fixture left temporary worker files")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-desk-") as work:
        smoke(Path(work))
