"""Check one node's agents both ways between the command line and the packaged Mac app.

Both packaged clients use the same test daemon. Its native prompt drives
only secure fields for the disposable vault created by this fixture.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from package_smoke import ROOT, check_local_build, require
from wasm_setup import agents, cli, fixture_vault, prepare_input, start_node, stop_node

sys.path.insert(0, str(ROOT / "tests/builder"))
from mac_replicas import COMPONENT

def pids(profile):
    run = subprocess.run(["/usr/bin/pgrep", "-f", str(profile / "agents") + "/"],
                         capture_output=True, text=True)
    return sorted(int(p) for p in run.stdout.split())


def compiled(profile):
    """Each clone keeps the program it compiled once in its own profile."""
    forms = {}
    for folder in sorted((profile / "agents").glob("*/*/compiled")):
        files = list(folder.glob("*.compiled"))
        require(len(files) == 1, "A clone kept other than one compiled program")
        info = files[0].stat()
        forms[str(folder.parent.relative_to(profile))] = (files[0].name, info.st_ino, info.st_mtime_ns)
    return forms


def deploy_from_cli(work, payload, build, profile):
    vault = fixture_vault(work)
    run = subprocess.run([payload / "bunker", "agents", "deploy", build, "--name", "cli-shift",
                          "--input", "xyz", "--minutes", "30", "--vault", vault, "--profile", profile],
                         cwd="/", env={}, capture_output=True, text=True, timeout=120)
    print("CLI deploy:", run.stderr.strip().splitlines()[-1:], flush=True)
    require(run.returncode == 0, "Command line deployment failed")


def exercise(work, bundle, build):
    payload = bundle / "Contents/Resources/bin"
    require(hashlib.sha256((build / "agent.wasm").read_bytes()).hexdigest() == COMPONENT,
            "Supply the reviewed shift build")
    # A private copy, so that the app accepts the folder on its own terms.
    local = work / build.name
    local.mkdir(mode=0o700)
    for name in ("agent.wasm", "receipt.json"):
        shutil.copyfile(build / name, local / name)
        (local / name).chmod(0o400)
    build = local
    prepare_input(work, payload)
    node, profile = start_node(work, payload)
    try:
        deploy_from_cli(work, payload, build, profile)
        require([a["state"] for a in agents(payload, profile)] == ["serving"], "No serving agent")
        first = compiled(profile)
        require(len(first) == 3, "A serving clone has no compiled program")
        host = ROOT / "apps/desktop/.vite/electron-test/Electron.app/Contents/MacOS/Electron"
        run = subprocess.run(
            [host, f"--user-data-dir={work / 'electron'}", "--disable-background-networking",
             "--disable-component-update", Path(__file__).with_name("wasm_fleet.cjs"), "--both-ways"],
            cwd=work, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=400,
            env={"HOME": str(work), "TMPDIR": str(work), "BUNKER_TEST_BUILD": str(build),
                 "BUNKER_TEST_ARCHIVE": str(bundle / "Contents/Resources/app.asar")})
        before = None
        for line in run.stdout.splitlines():
            if line.startswith("CHECK "):
                print(line[:300], flush=True)
                if line.startswith("CHECK 4 clones before quit "):
                    before = json.loads(line.split(" ", 5)[5])
        for line in run.stderr.splitlines():
            if line.startswith("FLEET_CHECK "):
                print(line[:200], flush=True)
        require(run.returncode == 0 and "FLEET_OK" in run.stdout, "Desktop flow failed")
        # 4. Quitting the app changes nothing.
        after = pids(profile)
        replies = {}
        for name in ("cli-shift", build.name.lower()):
            answer = cli(payload, "agents", "ask", name, "xyz", "--json", "--profile", profile)
            replies[name] = base64.b64decode(answer["reply_base64"]).decode()
        listed = {a["name"]: a["state"] for a in agents(payload, profile)}
        print("CHECK 4 after quit", {"samePids": after == before, "clones": len(after),
                                      "agents": listed, "replies": replies}, flush=True)
        require(len(after) == 6 and after == before and set(listed.values()) == {"serving"}
                and set(replies.values()) == {"abc"}, "Quitting the app changed the agents")
        # 6. The app's Stop, Start and clone restart compiled nothing again.
        later = compiled(profile)
        reused = all(later.get(clone) == form for clone, form in first.items())
        print("CHECK 6 compiled once", {"clones": len(later), "reusedAfterRestart": reused}, flush=True)
        require(len(later) == 6 and reused, "A restarted clone compiled its program again")
        print("PASS both ways between the command line and the app", flush=True)
    finally:
        stop_node(payload, profile, node)
        shots = Path(tempfile.mkdtemp(dir=ROOT / ".build/mac-app", prefix="both-ways-"))
        for image in work.glob("*.png"):
            shutil.copyfile(image, shots / image.name)
        print("Screens", shots, flush=True)


if __name__ == "__main__":
    require(len(sys.argv) == 3, "Supply the packaged app and the reviewed shift build")
    os.umask(0o077)
    app = Path(sys.argv[1]).absolute()
    check_local_build(app)
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as tmp:
        exercise(Path(tmp), app, Path(sys.argv[2]).absolute())
