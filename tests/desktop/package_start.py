"""Test the local menu with simulated consent, then reopen the real packaged window."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from package_smoke import ROOT, check_local_build, require


def exercise(app, work):
    desktop = ROOT / "apps/desktop"
    resources = app / "Contents/Resources"
    cli = resources / "bin/bunker"
    electron = desktop / ".vite/electron-test/Electron.app/Contents/MacOS/Electron"
    data = work / "electron"
    profile = data / "local-node"
    profile_id = hashlib.sha256(os.fsencode(profile)).hexdigest()
    env = {"HOME": str(work), "TMPDIR": str(work)}
    flags = [flag for flag in sys.argv[2:] if flag == "--paper"]

    def command(name):
        run = subprocess.run([cli, name, "--profile", profile], cwd=work, env=env,
                             capture_output=True, timeout=6)
        return json.loads(run.stdout) if run.returncode == 0 else None

    try:
        boot = subprocess.run(
            [electron, f"--user-data-dir={data}", "--disable-background-networking",
             "--disable-component-update", Path(__file__).with_suffix(".cjs"), *sys.argv[2:]],
            env={**env, "BUNKER_TEST_ARCHIVE": str(resources / "app.asar")},
            cwd=work, timeout=52 if "--provider" in sys.argv else 32, capture_output=True, text=True,
        )
        if boot.returncode:
            for line in boot.stderr.splitlines():
                if line.startswith("BOOT_CHECK "):
                    print(line[:120])
        require(boot.returncode == 0 and f"BUNKER_BOOT_OK {profile_id}" in boot.stdout,
                "Local setup or native menu failed")
        if "--provider" in sys.argv:
            require("BUNKER_PROVIDER_OK" in boot.stdout, "Provider check missing")
            print("PASS provider check with a live local node, consent, lock and duplicate refusal")
        state = command("status")
        require(state and state["profile"] == profile_id and state["state"] == "STATE_READY"
                and state["generation"] == "1", "Node failed after desktop quit")
        shots = Path(tempfile.mkdtemp(dir=ROOT / ".build/mac-app", prefix="screen-"))
        shutil.copyfile(work / "first-run.png", shots / "first-run.png")
        print("First run", shots / "first-run.png", flush=True)
        subprocess.run(["node", Path(__file__).with_name("package_window.mjs"), app, profile,
                        profile_id, "1", "--managed", *flags], check=True, timeout=40)
        if flags:
            reply = subprocess.run([cli, "invoke", "search", "search", "--profile", profile,
                                    "--id", "after-ui-exit", "--generation", "1"],
                                   env=env, cwd=work, capture_output=True, timeout=10, check=True)
            require(json.loads(reply.stdout)["reply"] == "p002\np003", "CLI search disagreed")
            require(not (profile / "node.toml").exists() and not (profile / "paper").exists(),
                    "Unexpected persisted paper settings or installation")
            print("PASS desktop search and document, then packaged CLI search after UI exit")
        current = command("status")
        require(current and current["profile"] == profile_id and current["generation"] == "1",
                "Second launch changed the node")
    finally:
        if profile.exists():
            for _ in range(30):
                state = command("status")
                if state:
                    break
                time.sleep(0.1)
            require(state and state["profile"] == profile_id, "Unable to confirm fixture shutdown")
            require(command("drain") and command("stop"), "Fixture failed to stop")
            for _ in range(80):
                if not (profile / "control.sock").exists():
                    break
                time.sleep(0.1)
            require(not (profile / "control.sock").exists(), "Control endpoint remained active")
    print("PASS native cancel, screen lock, double click, first start, quit, reopen and stop")


if __name__ == "__main__":
    require(len(sys.argv) >= 2 and sys.argv[2:] in ([], ["--paper"], ["--provider"], ["--paper", "--provider"])
            and os.getuid() != 0, "Provide one local app path as a normal user")
    app = Path(sys.argv[1]).resolve(strict=True)
    check_local_build(app)
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as directory:
        exercise(app, Path(directory))
