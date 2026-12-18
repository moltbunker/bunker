"""Drive the small window under the menu bar icon in the packaged desktop code."""

import json
import os
from pathlib import Path
import shutil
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
    env = {"HOME": str(work), "TMPDIR": str(work)}

    def command(name):
        run = subprocess.run([cli, name, "--profile", profile], cwd=work, env=env,
                             capture_output=True, timeout=6)
        return json.loads(run.stdout) if run.returncode == 0 else None

    try:
        run = subprocess.run(
            [electron, f"--user-data-dir={data}", "--disable-background-networking",
             "--disable-component-update", Path(__file__).with_suffix(".cjs")],
            env={**env, "BUNKER_TEST_ARCHIVE": str(resources / "app.asar")},
            cwd=work, timeout=150, capture_output=True, text=True,
        )
        pids = []
        for line in run.stdout.splitlines():
            if line.startswith("MENU pids "):
                pids = json.loads(line.split(" ", 2)[2])
            elif line.startswith("MENU "):
                print(line[5:400], flush=True)
        for line in run.stderr.splitlines():
            if line.startswith("MENU_CHECK "):
                print("FAIL", line[11:400], flush=True)
        finished = "MENU_OK" in run.stdout or "MENU_FAILED" in run.stdout
        require(run.returncode == 0 and finished, "Menu bar check stopped early")
        # 7 · Quit with the small window open leaves no process of this app behind.
        time.sleep(1)
        alive = []
        for pid in pids:
            try:
                os.kill(pid, 0)
                alive.append(pid)
            except ProcessLookupError:
                pass
        left = subprocess.run(["/usr/bin/pgrep", "-f", str(work)], capture_output=True, text=True)
        require(not alive and left.returncode == 1,
                f"Processes outlived quit: {alive} {left.stdout.split()}")
        require(command("status") is None and not (profile / "control.sock").exists(),
                "The throwaway node is still running")
        print(f"PASS 7 quit with the small window open; none of {len(pids)} app processes "
              "and no process naming the test folder remain", flush=True)
        shots = Path(tempfile.mkdtemp(dir=ROOT / ".build/mac-app", prefix="menubar-"))
        shutil.copyfile(work / "menubar.png", shots / "menubar.png")
        print("Menu bar window", shots / "menubar.png", flush=True)
        require("MENU_OK" in run.stdout, "Menu bar check found failures")
    finally:
        if command("status"):
            require(command("drain") and command("stop"), "Fixture stop failed")
            for _ in range(80):
                if not (profile / "control.sock").exists():
                    break
                time.sleep(0.1)
        require(not (profile / "control.sock").exists(), "Fixture control endpoint still running")


if __name__ == "__main__":
    require(len(sys.argv) == 2 and os.getuid() != 0, "Provide one local bundle as a normal user")
    app = Path(sys.argv[1]).resolve(strict=True)
    check_local_build(app)
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as directory:
        exercise(app, Path(directory))
