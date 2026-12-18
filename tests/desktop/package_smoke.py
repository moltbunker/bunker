"""Exercise a verified local Apple silicon app, optionally inspecting its window."""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "apps/desktop"))
from package_mac import KIT_DIR, kit_inventory

COMPONENT = "paper-index.component.wasm"
WORKER = "bunker-worker"


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def check_local_build(bundle):
    # Detect accidental swaps in this trusted local build tree. A sidecar
    # beside an arbitrary downloaded app would not prove its origin.
    if bundle == ROOT / "local/Bunker.app":
        stage = bundle.parent
        record = stage / "build.json"
        require(not record.is_symlink() and record.stat().st_size <= 8192
                and any(source.resolve() == source and source.read_bytes() == record.read_bytes()
                        for source in (ROOT / ".build/mac-app").glob("run-????????/build.json")),
                "Expected a local install matching a retained build")
    else:
        stage = bundle.parents[2]
        require(stage.parent == ROOT / ".build/mac-app"
                and re.fullmatch(r"run-[a-zA-Z0-9_-]+", stage.name)
                and bundle == stage / "out/Bunker-darwin-arm64/Bunker.app",
                "Expected a local package_mac.py output")
    manifest = json.loads((stage / "build.json").read_bytes())
    resources = bundle / "Contents/Resources"
    payload = resources / "bin"
    names = {WORKER, COMPONENT, "bunker", "bunkerd", "bunker-validator"}
    if "bunker-owner" in manifest["bin"]:
        names.update({"bunker-owner", "bunker-authority"})
    # Older local builds predate the owner prompt or the offline compiler.
    # Never accept a partial kit or allow a manifest to select a different kit.
    entries = {p.name for p in payload.iterdir()}
    kit = {}
    if KIT_DIR in entries:
        require("bunker-owner" in names, "Compiler kit without owner authority")
        for name, pin in kit_inventory(payload / KIT_DIR).items():
            kit[f"{KIT_DIR}/{name}"] = pin
        entries.remove(KIT_DIR)
    require(manifest["schema"] == 1 and manifest["platform"] == "darwin-arm64"
            and entries == names and set(manifest["bin"]) == names | set(kit)
            and all(manifest["bin"][path] == pin for path, pin in kit.items()),
            "Unexpected bundle contents")
    for relative, key in (("app.asar", "asar_sha256"),
                          ("app.asar.unpacked/.vite/native/control-peer.node", "addon_sha256")):
        path = resources / relative
        require(path.resolve() == path and path.stat().st_size <= 64 << 20
                and hashlib.sha256(path.read_bytes()).hexdigest() == manifest[key],
                "Packaged Electron file changed")
    for name in names:
        path = payload / name
        info = path.lstat()
        require(path.resolve() == path and stat.S_ISREG(info.st_mode)
                and info.st_uid == os.getuid() and not info.st_mode & 0o7022
                and 0 < info.st_size <= 128 << 20
                and hashlib.sha256(path.read_bytes()).hexdigest() == manifest["bin"][name],
                f"Local package mismatch for {name}")
    subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", bundle],
                   check=True, timeout=30)


def install(binary, profile):
    profile.mkdir(mode=0o700)
    with (profile / "node.toml").open("x") as config:
        os.fchmod(config.fileno(), 0o600)
        config.write("version=1\n[limits]\nmax_jobs=1\nmemory_bytes=536870912\n"
                     "storage_bytes=134217728\ntraffic_bytes_per_second=0\nshutdown_ms=5000\n")
    paper = profile / "paper"
    paper.mkdir(mode=0o700)
    pins = {}
    for name, mode, limit in ((COMPONENT, 0o400, 2 << 20), (WORKER, 0o500, 128 << 20)):
        source, target = binary / name, paper / name
        info = source.lstat()
        require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o7022
                and info.st_uid == os.getuid() and 0 < info.st_size <= limit,
                f"Unsafe package input {name}")
        shutil.copyfile(source, target)
        target.chmod(mode)
        pins[name] = hashlib.sha256(target.read_bytes()).hexdigest()
    expected = (ROOT / "sdk/rust/paper-index/component.sha256").read_text().strip()
    require(pins[COMPONENT] == expected, "Unexpected reference component")
    return pins


def startup(output):
    deadline = time.monotonic() + 15
    data = b""
    while data.count(b"\n") < 3:
        require(select.select([output], [], [], max(0, deadline - time.monotonic()))[0],
                "Daemon readiness timed out")
        chunk = os.read(output.fileno(), 4096)
        require(chunk and len(data) + len(chunk) <= 8192, "Daemon startup failed")
        data += chunk
    contact, ready, capacity = map(json.loads, data.splitlines()[:3])
    require(contact["msg"] == "contact" and not contact["addresses"]
            and re.fullmatch("[a-f0-9]{64}", contact["public_key"]), "Unexpected public contact")
    require(ready["msg"] == "ready" and ready["recovered"] is False, "Unexpected recovery")
    require(capacity["msg"] == "provider_capacity" and capacity["reason"] == "ready",
            "Live provider capacity unavailable")
    return contact["public_key"], ready["generation"]


def smoke(bundle, work, inspect):
    binary = bundle / "Contents/Resources/bin"
    profile = work / "node"
    pins = install(binary, profile)
    options = dict(cwd=work, env={"HOME": str(work), "TMPDIR": str(work)},
                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    launch = [binary / "bunkerd", "run", "--profile", profile, "--show-contact",
              "--paper-worker-sha256", pins[WORKER]]

    def cli(*args):
        run = subprocess.run([binary / "bunker", *args, "--profile", profile],
                             timeout=10, **options)
        require(run.returncode == 0, f"Packaged CLI failed during {args[0]}")
        return json.loads(run.stdout)

    def check_status(state):
        status = cli("status", "--activity")
        require(status["state"] == state and status["generation"] == generation
                and status["activeJobs"] == status["reservedSlots"] == status["connectedPeers"] == 0,
                "Unexpected local activity or generation")
        return status["profile"]

    for first in (True, False):
        with subprocess.Popen(launch, **options) as daemon:
            try:
                key, generation = startup(daemon.stdout)
                if first:
                    duplicate = subprocess.run(launch, timeout=5, **options)
                    require(duplicate.returncode == 1 and not duplicate.stdout
                            and json.loads(duplicate.stderr)["reason"] == "profile_locked",
                            "Duplicate launch did not refuse the locked profile")
                identity = key, check_status("STATE_READY")
                if first:
                    previous, boot = identity, int(generation)
                else:
                    require(identity == previous and int(generation) > boot,
                            "Profile, peer identity or boot generation failed restart checks")
                    if inspect:
                        subprocess.run(["node", Path(__file__).with_name("package_window.mjs"),
                                        bundle, profile, identity[1], generation],
                                       check=True, timeout=40)
                        require(check_status("STATE_READY") == identity[1],
                                "Quitting Electron affected the daemon")
                    reply = cli("invoke", "search", "search", "--id", "package-search",
                                "--generation", generation)
                    require(reply == {"request_id": "package-search", "generation": generation,
                                      "component_sha256": pins[COMPONENT], "reply": "p002\np003"},
                            "Unexpected packaged search reply")
                cli("drain")
                require(check_status("STATE_DRAINING") == identity[1], "Profile changed on drain")
                cli("stop")
                require(daemon.wait(timeout=8) == 0, "Unclean shutdown")
            finally:
                if daemon.poll() is None:
                    daemon.kill()
                    daemon.wait(timeout=5)
    print("PASS packaged daemon and CLI, duplicate refusal, drain, stop, restart and p002/p003 search")


if __name__ == "__main__":
    require(platform.system() == "Darwin" and platform.machine() == "arm64" and os.getuid() != 0,
            "Requires an unprivileged Apple silicon Mac")
    require(len(sys.argv) >= 2 and sys.argv[2:] in ([], ["--inspect"])
            and Path(sys.argv[1]).suffix == ".app",
            "Usage: package_smoke.py /path/to/Bunker.app [--inspect]")
    bundle = Path(sys.argv[1]).resolve(strict=True)
    check_local_build(bundle)
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as directory:
        smoke(bundle, Path(directory), "--inspect" in sys.argv)
