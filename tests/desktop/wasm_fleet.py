"""Exercise one signed WASM agent in the packaged Mac desktop and its local node."""
import base64
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from package_smoke import ROOT, check_local_build, require
from wasm_setup import agents, cli, prepare_input, start_node, stop_node

sys.path.insert(0, str(ROOT / "tests/builder"))
from mac_replicas import COMPONENT


def window(work, bundle, build, *args):
    host = ROOT / "apps/desktop/.vite/electron-test/Electron.app/Contents/MacOS/Electron"
    return subprocess.Popen(
        [host, f"--user-data-dir={work / 'electron'}", "--disable-background-networking",
         "--disable-component-update", Path(__file__).with_suffix(".cjs"), *args],
        cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={"HOME": str(work), "TMPDIR": str(work), "BUNKER_TEST_BUILD": str(build),
             "BUNKER_TEST_ARCHIVE": str(bundle / "Contents/Resources/app.asar")}, text=True,
    )


def finish(p, timeout=50):
    out, err = p.communicate(timeout=timeout)
    for line in err.splitlines():
        if line.startswith("FLEET_CHECK "):
            print(line[:80], flush=True)
    require(p.returncode == 0 and "FLEET_OK" in out, "Desktop flow failed")


def exercise(work, bundle, build):
    payload = bundle / "Contents/Resources/bin"
    require(hashlib.sha256((build / "agent.wasm").read_bytes()).hexdigest() == COMPONENT,
            "Supply the reviewed shift build")
    prepare_input(work, payload)
    node, profile = start_node(work, payload)

    def wait_for(phase):
        end = time.monotonic() + 38
        states = []
        while time.monotonic() < end:
            [current] = agents(payload, profile)
            slots = [(c["state"], c["replacement"]) for c in current["clones"]]
            if states != slots:
                states = slots
                print(" ".join(state + ("*" if alt else "") for state, alt in states), flush=True)
            if states == [(phase, phase == "serving"), (phase, False), (phase, False)]:
                return current
            if any(state == "failed" for state, _ in states):
                break
            time.sleep(.35)
        raise RuntimeError(f"Timed out waiting for {phase}")

    p = None
    try:
        # The owner signs the release and the activation in the desktop, then stops it.
        p = window(work, bundle, build, "--setup")
        finish(p, 175)
        [agent] = agents(payload, profile)
        clones = agent["clones"]
        keys = [clone.get(role) for clone in clones for role in ("provider", "spare")]
        activation = agent.get("activation_sha256")
        require(agent["state"] == "stopped" and activation and agent["component_sha256"] == COMPONENT
                and len(clones) == 3 and all(keys) and len(set(keys)) == 6, "Enrollment mismatch")
        print("Signed release and activation with three distinct spare assignments", flush=True)
        p = window(work, bundle, build)
        finish(p)
        print("Desktop started the agent without a new signature, restarted clone 2 and quit. "
              "Owner offline", flush=True)
        [agent] = agents(payload, profile)
        require(agent["state"] == "serving" and agent.get("activation_sha256") == activation and
                agent["clones"][1]["restarts"] == 1, "Unexpected agent after Electron exit")
        base = profile / "agents" / agent["id"][:16]
        require(not (base / "spare-1/wasm-components").exists(), "Spare already staged")
        start = time.monotonic()
        # Terminate only the first clone through its private lifecycle socket.
        # No restart or replacement command is sent.
        cli(payload, "stop", "--profile", base / "primary-1")
        repaired = wait_for("serving")
        elapsed = time.monotonic() - start
        require(repaired.get("activation_sha256") == activation and
                (base / "spare-1/wasm-components").is_dir(), "Spare was not populated")
        # Requests rotate between clones. Ask until clone 1 answers.
        for _ in range(6):
            answer = cli(payload, "agents", "ask", agent["id"], "bunker", "--json", "--profile", profile)
            if answer["slot"] == 1:
                break
        require(answer["slot"] == 1 and answer["provider"] == clones[0]["spare"] and
                base64.b64decode(answer["reply_base64"]) == b"exqnhu", "Incorrect response from replacement")
        print(f"Spare 1 serving after {elapsed:.2f}s. Request returned exqnhu", flush=True)
        p = window(work, bundle, build, "--stop")
        finish(p)
        require(agents(payload, profile)[0]["state"] == "stopped", "Agent did not stop")
        print("PASS reopened Electron, verified replacement and stopped all clones", flush=True)
    finally:
        if p and p.poll() is None:
            p.terminate()
            p.wait(timeout=10)
        stop_node(payload, profile, node)
        shots = Path(tempfile.mkdtemp(dir=ROOT / ".build/mac-app", prefix="fleet-"))
        for image in work.glob("*.png"):
            shutil.copyfile(image, shots / image.name)
        print("Screens", shots, flush=True)


if __name__ == "__main__":
    require(len(sys.argv) == 3, "Supply the packaged app and reviewed child build directory")
    os.umask(0o077)
    app = Path(sys.argv[1]).absolute()
    check_local_build(app)
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as tmp:
        exercise(Path(tmp), app, Path(sys.argv[2]).absolute())
