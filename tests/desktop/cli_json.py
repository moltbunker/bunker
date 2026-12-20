"""Make, deploy, check and retire an agent with the everyday command line, reading only JSON.

A script or a coding agent must be able to drive `bunker` without reading
text meant for people. Every step runs with --json against a throwaway node
folder and a throwaway owner vault, and its standard output must be exactly
one JSON value.

The CLI and test daemon are built with the package's build flags and
the digest of a test-only prompt for this one throwaway owner.

    python3 -B tests/desktop/cli_json.py "$APP" [TEST_CLI]

An optional TEST_CLI must have matching pins for the fixture daemon and prompt.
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

from package_smoke import ROOT, check_local_build, require
from package_mac import KIT_DIR, KIT_FILES, REVIEW_KIT, digest, kit_pins
from wasm_setup import prepare_input, fixture_vault

GOENV = dict(GOWORK="off", GOFLAGS="-mod=readonly", GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local",
             GOMODCACHE=os.environ.get("GOMODCACHE", str(ROOT / ".build/gomod")),
             GOCACHE=os.environ.get("GOCACHE", str(ROOT / ".build/go-cache")))


def test_flags(payload):
    """The packaged CLI link flags, pointing at the test daemon and prompt."""
    pins = ".".join(digest(payload / KIT_DIR / name) for name, _, _ in KIT_FILES)
    require(hashlib.sha256(pins.encode("ascii")).hexdigest() == REVIEW_KIT, "Unexpected build kit")
    return (kit_pins(pins) +
            f"-X main.macHarnessDaemon={digest(payload / 'bunkerd')} "
            f"-X main.macHarnessOwner={digest(payload / 'bunker-owner')}")


def test_tools(work, payload, given=None, flags=""):
    """A private copy of the packaged programs with the test CLI and signer.

    flags are further link flags for a CLI built here.
    Returns the test CLI and a new throwaway vault."""
    tools = prepare_input(work, payload)
    if given:
        shutil.copyfile(given, tools / "bunker")
    else:
        subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-tags", "builder_vm",
                        "-ldflags", test_flags(tools) + flags, "-o", str(tools / "bunker"), "./cmd/bunker"],
                       cwd=ROOT / "node", env={**os.environ, **GOENV}, check=True, timeout=900)
    (tools / "bunker").chmod(0o700)
    return tools / "bunker", fixture_vault(work)


class Bunker:
    """Runs the test CLI against one throwaway node folder."""

    def __init__(self, exe, node, cwd):
        self.exe, self.node, self.cwd = exe, node, cwd

    def run(self, *args, timeout=60):
        start = time.monotonic()
        run = subprocess.run([self.exe, *args, "--node", self.node], cwd=self.cwd, env={},
                             stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
        return run, time.monotonic() - start

    def json(self, *args, timeout=60):
        """One step for a script: exit 0 and exactly one JSON value on standard output."""
        run, took = self.run(*args, "--json", timeout=timeout)
        if run.returncode:
            raise SystemExit(f"bunker {args[0]} failed: " + run.stderr.decode("utf8", "replace")[-300:])
        # json.loads refuses a second value or stray text after the first.
        return json.loads(run.stdout.decode("utf8")), took

    def refused(self, *args):
        """A failing step: exit 1, nothing on standard output, one JSON error on standard error."""
        run, _ = self.run(*args, "--json")
        require(run.returncode == 1 and run.stdout == b"", f"bunker {args[0]} didn't refuse cleanly")
        error = json.loads(run.stderr.decode("utf8"))
        require(list(error) == ["error"] and isinstance(error["error"], str) and error["error"],
                "A refusal had no JSON error")
        return error["error"]

    def processes(self):
        run = subprocess.run(["/usr/bin/pgrep", "-f", str(self.node)], capture_output=True, text=True)
        return run.stdout.split()

    def stop(self):
        if self.processes():
            self.run("daemon", "stop", timeout=30)
        deadline = time.monotonic() + 60
        while self.processes():
            require(time.monotonic() < deadline, "A clone outlived the node")
            time.sleep(.25)


def alive(view, name):
    return (view["name"] == name and view["alive"] is True and view["state"] == "serving"
            and view["clones_alive"] == 3 and view["clones_total"] == 3
            and [c["state"] for c in view["clones"]] == ["serving"] * 3)


def exercise(work, payload, given):
    exe, vault = test_tools(work, payload, given)
    (work / "agents").mkdir(mode=0o700)
    b = Bunker(exe, work / "node", work / "agents")
    name = "json-check"
    try:
        made, _ = b.json("new", name, "--lang", "c")
        folder = Path(made["folder"])
        require(folder == work / "agents" / name and made["language"] == "c"
                and sorted(made["files"]) == ["agent.c", "bunker.json"]
                and all((folder / f).is_file() for f in made["files"]), "new made something else")
        print("CHECK new", made, flush=True)

        deployed, took = b.json("deploy", f"./{name}", "--minutes", "10", "--vault", vault, timeout=600)
        require(alive(deployed, name), "deploy didn't report an alive agent with 3 of 3 clones")
        print(f"CHECK deploy {deployed['state']} {deployed['clones_alive']} of {deployed['clones_total']} "
              f"in {took:.0f}s", flush=True)

        listed, _ = b.json("ls")
        require(isinstance(listed, list) and len(listed) == 1 and alive(listed[0], name)
                and listed[0]["id"] == deployed["id"], "ls didn't list the agent as alive")
        shown, _ = b.json("show", name)
        require(alive(shown, name) and shown["id"] == deployed["id"], "show didn't show the agent as alive")
        answer, _ = b.json("ask", name, "hello bunker")
        require(answer.get("reply") == "HELLO BUNKER", "ask got another answer")
        state, _ = b.json("status")
        require(state == {"daemon": "on", "agents": 1, "agents_alive": 1, "clones_alive": 3,
                          "clones_total": 3, "needs_you": []}, "status said something else")
        print("CHECK ls show ask status", {"reply": answer["reply"], "status": state}, flush=True)

        # Refusals: nothing on standard output and a JSON error on standard error.
        refusals = {"show nosuch": b.refused("show", "nosuch"),
                    "retire without --yes": b.refused("retire", name),
                    "ask nosuch": b.refused("ask", "nosuch", "hello")}
        still, _ = b.json("ls")
        require(len(still) == 1 and alive(still[0], name), "A refusal changed the agent")
        print("CHECK refusals", refusals, flush=True)

        retired, _ = b.json("retire", name, "--yes")
        require(retired == {"id": deployed["id"], "name": name, "retired": True}, "retire said something else")
        empty, _ = b.json("ls")
        require(empty == [], "The agent is still listed after retire")
        print("CHECK retire", retired, "then ls", empty, flush=True)

        stopping, _ = b.json("daemon", "stop")
        require(stopping == {"daemon": "stopping"}, "daemon stop said something else")
        b.stop()
        off, _ = b.json("status")
        require(off["daemon"] == "off", "status didn't say the node is off")
        print("CHECK daemon stop", stopping, "then status", off, flush=True)
        print("PASS a script made, deployed, checked and retired an agent with JSON only", flush=True)
    finally:
        b.stop()


if __name__ == "__main__":
    require(len(sys.argv) in (2, 3), "Supply the packaged app and, if you have one, the test CLI")
    os.umask(0o077)
    app = Path(sys.argv[1]).absolute()
    check_local_build(app)
    given = Path(sys.argv[2]).absolute() if len(sys.argv) == 3 else None
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as tmp:
        exercise(Path(tmp), app / "Contents/Resources/bin", given)
