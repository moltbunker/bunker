"""Check the Mac app's renderer, menus and offscreen native owner panels.

A test command line deploys one agent into the folder the app manages, so the
agent's pages have a real agent. The tour saves each renderer capture in a new
folder under .build/mac-app/tour-*. A second run of the app on an empty
folder checks the first-run screens. The pinned Electron test host brings a
build through the reservation to the screen to sign, as far as the window goes
without a person, and reads the menu bar rows. See screens_tour.mjs for what
is checked on each screen. The native panel test uses a separate AppKit driver
and disposable vault. The optional fleet run opens test-only signer windows.

    python3 -B tests/desktop/screens_tour.py "$APP" [TEST_CLI] [--build DIR] [--with-fleet | --host-only]

Without TEST_CLI a CLI is built as cli_json.py does. Without --build the
reviewed shift build is looked for under .build/mac-wasm. If absent, the
partial tour builds a C starter. With --with-fleet, require the reviewed
build, the Electron test host and all 44 screens. With --host-only, deploy a
test agent and run just the Electron test host checks.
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
from owner_panel import exercise as owner_panels
from package_smoke import ROOT, check_local_build, require
from wasm_fleet import exercise as signed_fleet

sys.path.insert(0, str(ROOT / "tests/builder"))
from mac_replicas import COMPONENT

HOST = ROOT / "apps/desktop/.vite/electron-test/Electron.app/Contents/MacOS/Electron"
TOUR = Path(__file__).with_suffix(".mjs")
SHIFT = {"agent.wasm": COMPONENT, "receipt.json": "667604b0d9eec4086d68de28115a08f9e90513cf250586075bf5774d8d7ac86c"}


def reviewed_shift(folder):
    return all((folder / name).is_file() and hashlib.sha256((folder / name).read_bytes()).hexdigest() == pin
               for name, pin in SHIFT.items())


def shift_build(given):
    if given:
        require(reviewed_shift(given), "Supply the reviewed shift build and receipt")
        return given
    for receipt in sorted((ROOT / ".build/mac-wasm").glob("*/child/receipt.json")):
        if reviewed_shift(receipt.parent):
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
        if r.get("offscreen"):
            state = "rendered offscreen"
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


def owner_screen(app, shots):
    previews = shots / "owner"
    previews.mkdir(mode=0o700)
    owner_panels(app, [previews])
    output = "16-key.png"
    shutil.copyfile(previews / "approve-wasm.png", shots / output)
    return {"part": "native", "results": [{
        "id": "key", "offscreen": True, "file": output, "heading": "Unlock your owner key",
        "notes": ["Offscreen AppKit test using the signer sources and packaged authority.",
                  "Full fingerprints and vault path in owner/approve-wasm-review.png."],
    }]}


def alive_screen(app, shots, build):
    output = "17-born.png"
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as tmp:
        signed_fleet(Path(tmp), app, build)
        shutil.copyfile(Path(tmp) / "born.png", shots / output)
    return {"part": "fleet", "results": [{
        "id": "born", "opened": True, "file": output,
        "notes": ["Signed deployment in the Electron test host with a disposable owner."],
    }]}


def exercise(app, work, shots, given, build, with_fleet, host_only=False):
    host_available = build is not None and HOST.is_file()
    if with_fleet or host_only:
        require(host_available, "Supply the reviewed shift build and Electron test host")
    everything, failures = [] if host_only else [owner_screen(app, shots)], []
    payload = app / "Contents/Resources/bin"
    exe, vault = test_tools(work, payload, given)
    (work / "agents").mkdir(mode=0o700)
    (work / "electron").mkdir(mode=0o700)
    b = Bunker(exe, work / "electron/local-node", work / "agents")
    try:
        if build:
            # The screen tour needs a serving agent. Keep VM compilation
            # in the dedicated source-build check when a reviewed build exists.
            local = work / "Shift"
            local.mkdir(mode=0o700)
            for name in SHIFT:
                shutil.copyfile(build / name, local / name)
                (local / name).chmod(0o400)
            require(reviewed_shift(local), "Shift changed while staging")
            source = [local, "--name", "tour", "--input", "xyz"]
        else:
            b.json("new", "tour", "--lang", "c")
            source = ["./tour"]
        deployed, took = b.json("deploy", *source, "--minutes", "30", "--vault", vault, timeout=600)
        require(alive(deployed, "tour"), "deploy didn't report an alive agent")
        print(f"CHECK deployed tour from the command line in {took:.0f}s", flush=True)

        if not host_only:
            done, found = run(["node", TOUR, "--main", app, b.node, deployed["id"], "tour", shots], 900, shots, "main")
            everything += found
            if done.returncode or not found:
                failures.append("main part")
                print("The main part stopped:", done.stderr.strip()[-600:], flush=True)

        if host_available:
            require(deployed["component_sha256"] == COMPONENT and deployed["routes"] == ["shift"],
                    "The public message test requires the reviewed Shift agent")
            agent = {"id": deployed["id"], "owner": deployed["owner"], "release": deployed["release_sha256"],
                     "providers": [clone["provider"] for clone in deployed["clones"]]}
            env = {"HOME": str(work), "TMPDIR": str(work), "BUNKER_TEST_BUILD": str(local),
                   "BUNKER_TOUR_AGENT": json.dumps(agent),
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

    if host_only:
        return report(everything, shots, failures, ["splash", "reserve", "sign", "talk", "settings", "menubar"], True)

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

    if with_fleet:
        everything.append(alive_screen(app, shots, local))
    expected = next((p["expectedScreens"] for p in everything if "expectedScreens" in p), [])
    require(len(expected) == len(set(expected)) == 44, "Missing desktop screen list")
    report(everything, shots, failures, expected, with_fleet)


def report(everything, shots, failures, expected, require_all):
    covered = set()
    for part in everything:
        print(f"\n===== {part['part']} =====", flush=True)
        show(part["results"], failures)
        for result in part["results"]:
            if result.get("opened") or result.get("offscreen"):
                covered.add(result["id"])
            if result.get("file") and not (shots / result["file"]).is_file():
                failures.append(result["file"])
    (shots / "tour.json").write_text(json.dumps(everything, indent=1))
    (shots / "tour.json").chmod(0o600)
    print("\nPictures", shots, flush=True)
    missing = [name for name in expected if name not in covered]
    if missing:
        print("Not covered:", ", ".join(missing), flush=True)
        if require_all:
            failures.extend(missing)
    require(not failures, "Defects on: " + ", ".join(dict.fromkeys(failures)))
    print(f"PASS {len(expected) - len(missing)}/{len(expected)} screens checked", flush=True)


if __name__ == "__main__":
    args = sys.argv[1:]
    with_fleet = "--with-fleet" in args
    if with_fleet:
        args.remove("--with-fleet")
    host_only = "--host-only" in args
    if host_only:
        require(not with_fleet, "Choose --host-only or --with-fleet")
        args.remove("--host-only")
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
        exercise(app, Path(tmp), shots, given, build, with_fleet, host_only)
