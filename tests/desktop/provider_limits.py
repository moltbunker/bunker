"""Verify persistent and one-boot limits through Electron and the CLI."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from package_smoke import ROOT, check_local_build, require


def exercise(bundle, work):
    resources = bundle / "Contents/Resources"
    cli = resources / "bin/bunker"
    electron = ROOT / "apps/desktop/.vite/electron-test/Electron.app/Contents/MacOS/Electron"
    data = work / "electron"
    profile = data / "local-node"
    profile_id = hashlib.sha256(os.fsencode(profile)).hexdigest()
    env = {"HOME": str(work), "TMPDIR": str(work)}

    def command(name):
        run = subprocess.run([cli, name, "--profile", profile], cwd=work, env=env,
                             capture_output=True, timeout=6)
        return json.loads(run.stdout) if run.returncode == 0 else None

    for generation, mode in [("1", "--first"), ("2", "--second"), ("3", "--paper")]:
        paper = mode == "--paper"
        try:
            run = subprocess.run(
                [electron, f"--user-data-dir={data}", "--disable-background-networking",
                 "--disable-component-update", Path(__file__).with_suffix(".cjs"), mode],
                env={**env, "BUNKER_TEST_ARCHIVE": str(resources / "app.asar")},
                cwd=work, timeout=48, capture_output=True, text=True,
            )
            for line in run.stderr.splitlines():
                if line.startswith("LIMIT_CHECK "):
                    print(line[:125])
            reports = [json.loads(line.split(" ", 1)[1]) for line in run.stdout.splitlines()
                       if line.startswith("BUNKER_LIMITS_OK ")]
            require(run.returncode == 0 and len(reports) == 1, "Desktop limits check failed")
            view = reports[0]
            current = command("provider-status")
            require(current and current["profile"] == view["profile"] == profile_id and
                    current["generation"] == view["generation"] == generation, "Wrong provider session")
            for key, amount in {"max_jobs": 1 if paper else 4, "memory_bytes": 512 << 20 if paper else 2 << 30,
                                "storage_bytes": 128 << 20 if paper else 512 << 20,
                                "traffic_bytes_per_second": 0 if paper else 1 << 20, "held_jobs": 0, "held_memory_bytes": 0,
                                "held_storage_bytes": 0, "held_traffic_bytes_per_second": 0}.items():
                name, *tail = key.split("_")
                require(int(current[key]) == view[name + "".join(w.title() for w in tail)] == amount,
                        "Provider limits or reservations disagree")
            require(stat.S_IMODE((profile / "node.toml").stat().st_mode) == 0o600, "Limits not private")
            print("PASS boot", generation, "desktop and CLI agree on", current["max_jobs"], "slots")
            if paper:
                subprocess.run(["node", Path(__file__).with_name("package_window.mjs"), bundle, profile,
                                profile_id, generation, "--managed", "--paper"], check=True, timeout=40)
                reply = subprocess.run([cli, "invoke", "search", "search", "--profile", profile,
                                        "--id", "after-limits", "--generation", generation],
                                       env=env, cwd=work, capture_output=True, timeout=10, check=True)
                require(json.loads(reply.stdout)["reply"] == "p002\np003", "CLI search disagreed")
                print("PASS local paper under reduced limits and after packaged window exit")
        finally:
            if command("status"):
                require(command("drain") and command("stop"), "Fixture stop failed")
                for _ in range(80):
                    if not (profile / "control.sock").exists():
                        break
                    time.sleep(0.1)
            require(not (profile / "control.sock").exists(), "Fixture control endpoint still running")
    shots = Path(tempfile.mkdtemp(dir=ROOT / ".build/mac-app", prefix="screen-"))
    for name in ("wide.png", "compact.png"):
        shutil.copyfile(work / name, shots / name)
    print("Provider views", shots)


if __name__ == "__main__":
    require(len(sys.argv) == 2 and os.getuid() != 0, "Provide one local bundle as a normal user")
    app = Path(sys.argv[1]).resolve(strict=True)
    check_local_build(app)
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as directory:
        exercise(app, Path(directory))
