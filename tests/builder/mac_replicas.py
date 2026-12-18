"""Deploy the reviewed shift agent with disposable owner, builder, providers and reader."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import selectors
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
KIT = ROOT / ".build/mac-wasm"
CLI, DAEMON = KIT / "bunker", KIT / "bunkerd"
SIGNER = ROOT / "target/debug/bunker-authority"
COMPONENT = "ace89deef7f6f11a9a18e25197596b5da3856f64f35cdf7ba007aa0897307aff"
RECEIPT = "667604b0d9eec4086d68de28115a08f9e90513cf250586075bf5774d8d7ac86c"


def command(exe, *args, phrase=None, deny=False):
    run = subprocess.run([exe, *args], input=phrase or b"", env={}, timeout=70, capture_output=True)
    if deny:
        if run.returncode != 1 or run.stdout:
            raise RuntimeError("expected refusal")
        return
    if run.returncode:
        # Never echo signer's arguments, pipe contents or raw stderr.
        reason = "authority refused" if exe == SIGNER else run.stderr.decode("utf8", "replace")[:150]
        raise RuntimeError(f"{exe.name} {args[0]} failed: {reason}")
    return run.stdout.strip() if exe == SIGNER else json.loads(run.stdout)


def endpoint(udp):
    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return "/ip4/127.0.0.1/" + (f"udp/{port}/quic-v1" if udp else f"tcp/{port}")


class Node:
    def __init__(self, path):
        self.path = path
        self.key = None
        self.process = None
        self.seen = set()

    def start(self, *args):
        p = subprocess.Popen([DAEMON, "run", "--profile", self.path, "--show-contact", *args],
                             env={}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, bufsize=0)
        self.process = p
        self.seen = set()
        self.until("ready", "daemon startup deadline")

    def until(self, msg, late):
        p = self.process
        deadline = time.monotonic() + 35
        with selectors.DefaultSelector() as selector:
            selector.register(p.stdout, selectors.EVENT_READ)
            while msg not in self.seen or not self.key:
                if time.monotonic() >= deadline or not selector.select(max(0, deadline - time.monotonic())):
                    raise RuntimeError(late)
                raw = p.stdout.readline()
                if not raw:
                    raise RuntimeError(f"{self.path.name} failed: {p.stderr.read(250)!r}")
                row = json.loads(raw)
                self.seen.add(row["msg"])
                if row["msg"] == "contact":
                    if self.key and self.key != row["public_key"]:
                        raise RuntimeError("provider identity changed")
                    self.key = row["public_key"]

    def seated(self):
        self.until("meeting_place_held", "the node holds no place at a meeting point")

    def limits(self):
        settings = command(DAEMON, "provider-limits", "--profile", self.path)
        command(DAEMON, "provider-limits", "--profile", self.path, "--preset", "standard",
                "--expect", settings["revision"])

    def stop(self):
        p, self.process = self.process, None
        if p is None or p.poll() is not None:
            return
        p.terminate()
        try:
            if p.wait(timeout=10) != 0:
                raise RuntimeError("unclean daemon exit")
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            raise


@contextmanager
def control_node(*flags):
    # Own the process so the CLI never needs to bootstrap a persistent node.
    # The authoring profile is neither a provider nor the invited reader.
    with tempfile.TemporaryDirectory(dir=ROOT / ".build", prefix="wc-") as directory:
        node = Node(Path(directory))
        try:
            node.start(*flags)
            yield node.path
        finally:
            node.stop()


def deploy(work, app, nodes, udp=(False, True, False), endpoints=None, wide=(), seconds=300):
    """wide holds the reach and meeting-point flags that providers and the
    reader share once the providers are on more than one computer."""
    a, b, c, reader = nodes
    for node in nodes:
        node.start()
        node.stop()
        if node != reader:
            node.limits()
    reader_db = reader.path / "node.sqlite"
    stopped = hashlib.sha256(reader_db.read_bytes()).digest()
    providers = [a, b, c]
    endpoints = list(endpoints or [])
    while len(endpoints) < 3:
        addr = endpoint(udp[len(endpoints)])
        if addr not in endpoints:
            endpoints.append(addr)
    phrase = bytearray((secrets.token_hex(32) + "\n").encode())
    vault = work / "owner.vault"
    owner = command(SIGNER, "init", vault, phrase=phrase).decode()
    members = []
    for node, addr in zip(providers, endpoints):
        members.extend(["--provider", node.key + "@" + addr])
    draft = ["wasm", "release", app, "--public", "--owner", owner, "--agent",
             hashlib.sha256(b"local-shift-agent").hexdigest(), "--sha256", COMPONENT,
             "--receipt-sha256", RECEIPT, "--seconds", str(seconds), "--input", "xyz", *members]
    # A running node without the builder must refuse, even with a valid local kit.
    with control_node() as profile:
        command(CLI, *draft, "--node", profile, deny=True)
    # The CLI can reach only the requested control socket. Only the daemon
    # can read the component or receipt, contact peers or launch helpers.
    with control_node("--agents") as profile:
        rules = """(version 1)
          (allow default)
          (deny process-fork process-exec*)
          (allow process-exec* (literal (param "CLI")))
          (deny network*)
          (allow network-outbound (remote unix-socket (literal (param "SOCKET"))))
          (deny file-read* file-write* (subpath (param "BUILD")))"""
        plan = command(Path("/usr/bin/sandbox-exec"), "-D", f"CLI={CLI}", "-D",
                       f"SOCKET={profile / 'control.sock'}", "-D", f"BUILD={app.resolve()}",
                       "-p", rules, CLI, *draft, "--node", profile)
    release = plan["release_sha256"]
    approval = work / "release.hex"
    approval.write_bytes(command(SIGNER, "approve-wasm", vault, owner, release, COMPONENT,
                                 plan["release_hex"], phrase=phrase))
    print("Owner signed release for three public slots", flush=True)

    def serve(node):
        addr = endpoints[providers.index(node)]
        flags = ["--network", "wasm", "--listen", addr, "--wasm-owner", owner,
                 "--wasm-release", release, "--wasm-approval", approval, *wide]
        for invited in nodes:
            if invited != node:
                flags.extend(["--invite", invited.key])
        if node == a:
            flags.extend(["--wasm-seed", app / "agent.wasm"])
        node.start(*flags)
        if wide:
            node.seated()

    common = [approval, "--public", "--profile", reader.path, "--owner", owner, "--release", release, *wide]
    serve(a)
    serve(b)
    command(CLI, "wasm", "prepare", *common, deny=True)
    serve(c)
    review = command(CLI, "wasm", "prepare", *common)
    if review["ready"] != 3 or review["release_sha256"] != release:
        raise RuntimeError("unexpected evidence")
    token = work / "activation.hex"
    activation = review["activation_sha256"]
    token.write_bytes(command(SIGNER, "activate-wasm", vault, owner, release, activation,
                              review["evidence_hex"], phrase=phrase))
    phrase[:] = bytes(len(phrase))
    print(f"Cloned over {'QUIC/TCP' if any(udp) else 'TCP'}, validated readiness and retained bytes, signed activation", flush=True)

    def query(text, expected, slot, direct=False):
        args = ["--slot", str(slot)] if direct else []
        row = command(CLI, "wasm", "query", *common, "--activation", activation,
                      "--activation-approval", token, "--route", "shift", "--input", text, *args)
        if (row["reply"] != expected or row["provider"] != providers[slot - 1].key or
                row["slot"] != slot or row["activation_sha256"] != activation or row["release_sha256"] != release):
            raise RuntimeError("unexpected replica response")
        print(f"Slot {slot} replied {row['reply']}", flush=True)

    command(CLI, "wasm", "query", *common, "--activation", activation, "--activation-approval",
            approval, "--route", "shift", "--input", "xyz", deny=True)
    for slot in (1, 2, 3):
        query("xyz", "abc", slot, True)
    a.stop()
    query("bunker", "exqnhu", 2)
    b.stop()
    query("owner", "rzqhu", 3)
    c.stop()
    serve(b)
    query("again", "djdlq", 2)
    if hashlib.sha256(reader_db.read_bytes()).digest() != stopped:
        raise RuntimeError("reader sessions changed the stopped database")
    print("PASS including missing replica, substituted activation and isolated restart")


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Pass the reviewed child build directory from mac_agent.py")
    app = Path(os.path.abspath(sys.argv[1]))
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=ROOT / ".build", prefix="wr-") as name:
        work = Path(name)
        nodes = [Node(work / role) for role in ("a", "b", "c", "reader")]
        try:
            deploy(work, app, nodes)
        finally:
            failed = False
            for node in nodes:
                try:
                    node.stop()
                except Exception:
                    failed = True
            if failed:
                raise RuntimeError("failed to drain local replicas")


if __name__ == "__main__":
    main()
