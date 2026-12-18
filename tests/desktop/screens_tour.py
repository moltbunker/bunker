"""Open every screen and sheet of the packaged Mac app and check each one.

A test command line deploys one agent into the folder the app manages, so the
agent's pages have a real agent. The tour then opens every screen and sheet
in the packaged app and takes one picture of each, 1280 by 800, into a new
folder under .build/mac-app/tour-*. A second run of the app on an empty
folder checks the first-run screens. The pinned Electron test host brings a
build through the reservation to the screen to sign, as far as the window goes
without a person, and reads the menu bar rows. See screens_tour.mjs for what
is checked on each screen. Nothing here answers a native question.

    python3 -B tests/desktop/screens_tour.py "$APP" [TEST_CLI] [--build DIR]

Without TEST_CLI a CLI is built as cli_json.py does. Without --build the
reviewed shift build is looked for under .build/mac-wasm. Exits 1 when any
screen has a defect.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from cli_json import Bunker, alive, test_tools
from package_smoke import ROOT, check_local_build, require

sys.path.insert(0, str(ROOT / "tests/builder"))
from mac_replicas import COMPONENT

HOST = ROOT / "apps/desktop/.vite/electron-test/Electron.app/Contents/MacOS/Electron"
TOUR = Path(__file__).with_suffix(".mjs")


def shift_build(given):
    if given:
        return given
    for receipt in sorted((ROOT / ".build/mac-wasm").glob("*/child/receipt.json")):
        wasm = receipt.with_name("agent.wasm")
        if wasm.is_file() and hashlib.sha256(wasm.read_bytes()).hexdigest() == COMPONENT:
            return receipt.parent
    return None


def parts(output):
    found = []
    for line in output.splitlines():
        if line.startswith("TOUR_PART "):
            found.append(json.loads(line.split(" ", 1)[1]))
    return found


def run(args, timeout, shots, name, env=None, cwd=None):
    done = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env, cwd=cwd)
    for line in done.stderr.splitlines():
        if line.startswith(("TOUR ", "TOUR_HOST ")) or "Error" in line[:40]:
            print(" ", line[:200], flush=True)
    found = parts(done.stdout)
    # Kept as it arrives, so a later part that stops loses nothing.
    keep = shots / f"part-{name}.json"
    keep.write_text(json.dumps(found, indent=1))
    keep.chmod(0o600)
    return done, found


def show(results, failures):
    for r in results:
        name = r["id"]
        state = "opened" if r.get("opened") else ("checked" if r["id"] in ("start", "menu", "menubar") else "NOT OPENED")
        print(f"\n[{name}] {state}  {r.get('file', '')}  {r.get('heading', '')}", flush=True)
        for d in r.get("defects", []):
            print(f"  DEFECT {d}", flush=True)
        for d in r.get("disabled", []):
            # Not titled "Not switched on yet": either another reason, or none.
            print(f"  disabled, other reason: {d}" if "(title " in d else f"  disabled, no reason: {d}", flush=True)
        for n in r.get("notes", []):
            print(f"  note {n}", flush=True)
        for p in r.get("pressed", []):
            print(f"  ok {p}", flush=True)
        if r.get("defects"):
            failures.append(name)


def exercise(app, work, shots, given, build):
    payload = app / "Contents/Resources/bin"
    exe, vault = test_tools(work, payload, given)
    (work / "agents").mkdir(mode=0o700)
    (work / "electron").mkdir(mode=0o700)
    b = Bunker(exe, work / "electron/local-node", work / "agents")
    everything, failures = [], []
    try:
        b.json("new", "tour", "--lang", "c")
        deployed, took = b.json("deploy", "./tour", "--minutes", "30", "--vault", vault, timeout=600)
        require(alive(deployed, "tour"), "deploy didn't report an alive agent")
        print(f"CHECK deployed tour from the command line in {took:.0f}s", flush=True)

        done, found = run(["node", TOUR, "--main", app, b.node, deployed["id"], "tour", shots], 900, shots, "main")
        everything += found
        if done.returncode or not found:
            failures.append("main part")
            print("The main part stopped:", done.stderr.strip()[-600:], flush=True)

        if build and HOST.exists():
            local = work / "Shift"
            local.mkdir(mode=0o700)
            for name in ("agent.wasm", "receipt.json"):
                shutil.copyfile(build / name, local / name)
                (local / name).chmod(0o400)
            env = {"HOME": str(work), "TMPDIR": str(work), "BUNKER_TEST_BUILD": str(local),
                   "BUNKER_TEST_ARCHIVE": str(app / "Contents/Resources/app.asar"), "BUNKER_TOUR_SHOTS": str(shots)}
            done, found = run([HOST, f"--user-data-dir={work / 'electron'}", "--disable-background-networking",
                               "--disable-component-update", TOUR, "--host"], 240, shots, "host", env=env, cwd=work)
            everything += found
            if done.returncode or not found:
                failures.append("host part")
                print("The host part stopped:", done.stderr.strip()[-600:], flush=True)
        else:
            print("SKIP reserve, sign and menu rows: no shift build or no Electron test host", flush=True)
    finally:
        b.stop()

    empty = tempfile.mkdtemp(dir="/private/tmp", prefix="bunker-package-")
    try:
        done, found = run(["node", TOUR, "--first", app, empty, shots], 300, shots, "first")
        everything += found
        if done.returncode or not found:
            failures.append("first-run part")
            print("The first-run part stopped:", done.stderr.strip()[-600:], flush=True)
    finally:
        # The app may still be closing its own files for a moment.
        for _ in range(20):
            shutil.rmtree(empty, ignore_errors=True)
            if not os.path.exists(empty):
                break
            time.sleep(.5)

    for part in everything:
        print(f"\n===== {part['part']} =====", flush=True)
        show(part["results"], failures)
    (shots / "tour.json").write_text(json.dumps(everything, indent=1))
    (shots / "tour.json").chmod(0o600)
    print("\nPictures", shots, flush=True)
    require(not failures, "Defects on: " + ", ".join(dict.fromkeys(failures)))
    print("PASS every screen opened with no defect", flush=True)


if __name__ == "__main__":
    args = sys.argv[1:]
    build = None
    if "--build" in args:
        at = args.index("--build")
        build = Path(args[at + 1]).absolute()
        del args[at:at + 2]
    require(len(args) in (1, 2), "Supply the packaged app and, if you have one, the test CLI")
    os.umask(0o077)
    app = Path(args[0]).absolute()
    check_local_build(app)
    given = Path(args[1]).absolute() if len(args) == 2 else None
    build = shift_build(build)
    shots = Path(tempfile.mkdtemp(dir=ROOT / ".build/mac-app", prefix="tour-"))
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as tmp:
        exercise(app, Path(tmp), shots, given, build)
