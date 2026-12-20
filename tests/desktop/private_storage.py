"""Run the packaged Mac storage broker with three disposable TLS voters.

Use Python with TLS 1.3, Ed25519 and cryptography, plus wat2wasm on PATH.
Only loopback sockets and files in the newly created lab are used.
Pass --window with an available Electron test host for the Settings flow.
"""

import argparse
from contextlib import contextmanager, ExitStack
from hashlib import sha256
from http.client import HTTPSConnection, HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import multiprocessing
import os
from pathlib import Path
import pty
import re
import secrets
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from package_smoke import ROOT, check_local_build, require
from review_terminal import OWNER, PHRASE, WORDS, check, device, review, unlock

sys.path.insert(0, str(ROOT / "tests/docker"))
from storage_pki import fingerprint, issue

HOST = "127.0.0.1"
VOTERS = ("n1", "n2", "n3")


def private_file(path, data):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as file:
        file.write(data)
    return str(path)


def tls(folder, server=False):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(folder / "ca.pem")
    context.load_cert_chain(folder / "cert.pem", folder / "key.pem")
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def serve_connector(folder, client, expected, events):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            cert = x509.load_der_x509_certificate(self.connection.getpeercert(binary_form=True))
            public = cert.public_key().public_bytes(serialization.Encoding.DER,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo)
            valid = (sha256(public).hexdigest() == client and self.path == "/v1/use/search"
                     and self.headers.get("Content-Type") == "application/octet-stream"
                     and self.headers.get("Content-Length") == str(len(expected))
                     and self.rfile.read(len(expected)) == expected)
            events.send("received" if valid else "unexpected")
            self.send_response(204 if valid else 400)
            self.end_headers()

    class Endpoint(HTTPServer):
        def handle_error(self, *_):
            events.send("failed")

    with Endpoint((HOST, 0), Handler) as server:
        server.socket = tls(folder, server=True).wrap_socket(server.socket, server_side=True)
        events.send(server.server_port)
        server.serve_forever()


@contextmanager
def connector(work, token):
    # Keep the PTY broker's parent single threaded for every fork.
    ctx = multiprocessing.get_context("spawn")
    events, sender = ctx.Pipe(duplex=False)
    service = ctx.Process(target=serve_connector, args=(
        work / "connector", fingerprint(work / "client"), token, sender))
    service.start()
    sender.close()
    try:
        require(events.poll(10), "Connector startup timeout")
        yield f"{HOST}:{events.recv()}", events
    finally:
        service.terminate()
        service.join(5)
        if service.is_alive():
            service.kill()
            service.join(5)
        events.close()


def wait_for_group(processes, servers, context):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        require(all(p.poll() is None for p in processes), "A disposable voter stopped")
        states = {}
        for role, address in servers.items():
            conn = HTTPSConnection(address, context=context, timeout=1)
            try:
                conn.request("GET", "/v1/health")
                response = conn.getresponse()
                if response.status == 200:
                    health = json.loads(response.read(4096))
                    require(health["id"] == role, "Wrong voter identity")
                    states[role] = (health["leader"], health["applied"], health["keys"])
            except (OSError, HTTPException):
                pass
            finally:
                conn.close()
        if len(states) == 3 and len(set(states.values())) == 1 and states["n1"][0] in states:
            return
        time.sleep(0.15)
    raise RuntimeError("Storage voters did not converge")


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def worker_pause(payload, profile):
    deadline = time.monotonic() + 60
    while True:
        status = subprocess.run([payload / "bunker", "provider-status", "--profile", profile], cwd=profile,
                                env={}, capture_output=True, timeout=10, check=True)
        reason = json.loads(status.stdout)["reason"]
        if reason == "ready":
            return None
        if time.monotonic() > deadline:
            if reason not in {"telemetry", "battery", "sleep", "disabled", "disk", "memory", "capacity"}:
                reason = "unknown"
            return reason
        time.sleep(1)


@contextmanager
def storage(payload, work, agent, endpoint):
    with ExitStack() as ports:
        def reserve():
            listener = ports.enter_context(socket.socket())
            listener.bind((HOST, 0))
            return f"{HOST}:{listener.getsockname()[1]}"
        peers = {role: reserve() for role in VOTERS}
        servers = {role: reserve() for role in VOTERS}
        for role in (*VOTERS, "client", "restore"):
            settings = dict(owner=OWNER, tier="minimal")
            if role in VOTERS:
                settings.update(id=role, listen=servers[role], peers=peers)
            else:
                settings.update(servers=list(servers.values()), connectors=[
                    dict(agent=agent, node=fingerprint(work / host), binding="search", address=endpoint)
                    for host in ("connector", "n1")])
            private_file(work / role / "settings.json", json.dumps(settings).encode())
    with ExitStack() as group:
        processes = []
        for role in VOTERS:
            db = work / (role + "-store")
            db.mkdir(mode=0o700)
            args = [payload / "bunkerd", "storage-node", "--config", work / role, "--profile", db]
            if role == "n1":
                args.append("--bootstrap")
            proc = subprocess.Popen(args, cwd=work, env={}, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            group.callback(stop, proc)
            processes.append(proc)
        context = tls(work / "client")
        wait_for_group(processes, servers, context)
        yield
        wait_for_group(processes, servers, context)


def check_bridge(work, cases):
    # Compile once into the disposable lab. Only validated path-free
    # metadata travels over stdin, never the PTY or broker envelope.
    script = """
        import { readFileSync } from "node:fs";
        import { createRequire } from "node:module";
        import { join } from "node:path";
        import { buildMainEntry } from "./apps/desktop/build.mjs";
        const out = process.argv[1];
        await buildMainEntry("private", "src/private-bridge.ts", out);
        const { validPrivateRequest, validPrivateReport, privateReply } =
            createRequire(import.meta.url)(join(out, "private.cjs"));
        const cases = JSON.parse(readFileSync(0, "utf8"));
        const results = cases.map(([request, report]) =>
            validPrivateRequest(request) && validPrivateReport(request.action, report)
            && privateReply(request.action, {ok: true, report}).ok);
        process.stdout.write("\\n" + JSON.stringify(results) + "\\n");
    """
    result = subprocess.run(["node", "--input-type=module", "--eval", script, work / "bridge"],
                            cwd=ROOT, env={"PATH": os.environ["PATH"], "HOME": str(work)},
                            input=json.dumps(cases).encode(), capture_output=True, timeout=30)
    require(result.returncode == 0 and result.stdout, "Could not check the desktop storage bridge")
    accepted = json.loads(result.stdout.splitlines()[-1])
    require(len(accepted) == len(cases), "Incomplete desktop validation")
    for (request, _), ok in zip(cases, accepted):
        require(ok is True, f"Desktop bridge refused packaged {request['action']} metadata")
    print(f"Verified {len(accepted)} requests and packaged reports against the desktop bridge", flush=True)


def check_terminal(terminal, interaction):
    require(PHRASE not in terminal, "Passphrase reached terminal output")
    if interaction is check:
        # The signer deliberately displays recovery input on its alternate
        # screen. It must clear that screen before returning to the shell.
        before, opened, rest = terminal.partition(b"\x1b[?1049h")
        _, cleared, after = rest.partition(b"\x1b[2J\x1b[H\x1b[?1049l")
        require(opened and cleared and b"Return to Bunker" in after, "Kit screen was not cleared")
        terminal = before + after
    require(WORDS not in terminal, "Recovery words reached the ordinary terminal screen")


def run_launcher(payload, path, interaction):
    """Run only the generated one-shot command from our disposable host."""
    require(re.fullmatch(r"/private/tmp/bnk-review-[a-zA-Z0-9]+/Bunker[.]command", str(path))
            and path.resolve(strict=True) == path and path.is_file(), "Unexpected launcher")
    for location in (path.parent, path):
        info = location.stat()
        require(info.st_uid == os.geteuid() and info.st_mode & 0o7777 == 0o700, "Unexpected launcher ownership")
    require(path.stat().st_nlink == 1 and path.stat().st_size <= 4096, "Invalid command size")
    socket_path = path.parent / "review.sock"
    expected = f" '{payload / 'bunker'}' --desktop-review '{socket_path}'\n"
    require(socket_path.is_socket() and re.fullmatch(
        r"#!/bin/sh\numask 077\nexec /usr/bin/env -i BUNKER_REVIEW_TOKEN=[a-f0-9]{64}" + re.escape(expected),
        path.read_text()), "Unexpected packaged command")
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.chdir("/")
            os.execve(path, [path], {})
        finally:
            os._exit(1)
    reaped = False
    try:
        terminal = bytearray()

        def expect(marker):
            deadline = time.monotonic() + 12
            while marker not in terminal:
                require(len(terminal) < 4096 and select.select(
                    [fd], [], [], max(0, deadline - time.monotonic()))[0], "Window signer timed out")
                block = os.read(fd, 4096)
                require(block, "Window signer refused")
                terminal.extend(block)

        if interaction is not None:
            interaction(expect, lambda data: os.write(fd, data))
        # macOS can block closing a terminal until PTY output is drained.
        expect(b"Return to Bunker to see the result.")
        check_terminal(terminal, interaction)
        for _ in range(500):
            child, status = os.waitpid(pid, os.WNOHANG)
            if child:
                reaped = True
                require(status == 0, "Window command refused")
                return
            time.sleep(.025)
        raise RuntimeError("Window command timed out")
    finally:
        os.close(fd)
        if not reaped:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)


def check_window(payload, work, agent, value, token, address):
    host = ROOT / "apps/desktop/.vite/electron-test/Electron.app/Contents/MacOS/Electron"
    require(host.is_file(), "Missing local Electron test host")
    user_data = work / "electron"
    user_data.mkdir(mode=0o700)
    options = dict(resources=str(payload.parent), owner=OWNER, agent=agent, address=address,
                   device=fingerprint(work / "client"),
                   forbidden=[[len(secret), sha256(secret).hexdigest()] for secret in (PHRASE, WORDS, value, token)])
    approvals = [(b"discover", None), (b"list", unlock), (b"secret-list", unlock),
                 (b"kit-check", check), (b"wallet-address", unlock)]
    env = {"HOME": str(work), "TMPDIR": str(work), "BUNKER_PRIVATE_WINDOW": json.dumps(options)}
    args = [host, f"--user-data-dir={user_data}", "--disable-background-networking", "--disable-component-update",
            Path(__file__).with_name("private_window.cjs"), f"--profile={work / 'first/node'}"]
    proc = subprocess.Popen(args, env=env, cwd=work, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    try:
        opened = 0
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline and select.select([proc.stdout], [], [], 25)[0]:
            line = proc.stdout.readline(4096)
            if not line:
                break
            if re.fullmatch(rb"FAILED [a-z-]+\n", line):
                raise RuntimeError("Packaged window check failed at " + line[7:-1].decode())
            if line == b"WINDOW_OK\n":
                require(opened == len(approvals) and proc.wait(timeout=10) == 0, "Incomplete Settings flow")
                print("Verified packaged Settings discovery, storage, local secret metadata, kit and wallet", flush=True)
                return
            if line.startswith(b"LAUNCH "):
                action, _, launcher = line[7:-1].partition(b" ")
                require(opened < len(approvals) and approvals[opened][0] == action, "Unexpected terminal launch")
                run_launcher(payload, Path(launcher.decode()), approvals[opened][1])
                opened += 1
        raise RuntimeError("Settings flow stopped before confirmation")
    finally:
        stop(proc)
        proc.stdout.close()


def scenario(payload, work, agent, first, second, events, token, cases, window):
    value = secrets.token_hex(32).encode()
    artifact = value * 18000

    def request(action, identity=first, denied=False, **fields):
        data = dict(identity, action=action, owner=OWNER, **fields)
        if action != "discover":
            data.update(agent=agent)
        try:
            result = review(payload, data, None if action == "discover" else unlock)
        except RuntimeError as err:
            if denied and str(err) == "review not confirmed":
                return None
            raise RuntimeError(f"Storage review failed during {action}") from err
        require(not denied, f"Unexpected authorization for {action}")
        raw = json.dumps(result).encode()
        require(token not in raw and value not in raw and str(work).encode() not in raw, "Private data in metadata")
        cases.append(({key: item for key, item in data.items() if key not in identity and key != "file"}, result))
        if "revision" in fields:
            require(result.get("revision") == fields["revision"] + 1, f"Wrong revision after {action}")
        return result

    def guest(name):
        path = work / (name + ".wasm")
        return dict(file=str(path), digest=sha256(path.read_bytes()).hexdigest())

    require(not request("discover").get("agents"), "Unexpected existing store")
    initial = request("init", days=1)
    require(initial["revision"] == 1 and initial["warning"] == "expires within one day", "Missing warning")
    request("put", revision=1, name="counter", file=private_file(work / "source", value))
    request("put", revision=2, name="archive", file=private_file(work / "artifact", artifact), artifact=True)
    request("delete", revision=2, name="counter", denied=True)
    program = guest("append")
    request("run", revision=3, name="counter", denied=True, **dict(program, digest=secrets.token_hex(32)))
    require(request("list")["items"] == [
        dict(name="counter", bytes=len(value), artifact=False),
        dict(name="archive", bytes=len(artifact), artifact=True),
    ], "Unexpected storage catalog")
    print("Verified packaged storage, stale revision and digest refusal, and file metadata", flush=True)

    target = dict(name="credential", peer=fingerprint(work / "connector"), binding="search")
    request("secret-set", name="credential", file=private_file(work / "input", token))
    request("secret-use", denied=True, **target)
    # A configured pin belonging to a different participant must never
    # release a secret, even when both endpoint certificates share the CA.
    mismatch = dict(target, peer=fingerprint(work / "n1"))
    request("secret-grant", seconds=120, **mismatch)
    request("secret-use", denied=True, **mismatch)
    request("secret-grant", seconds=1, **target)
    time.sleep(1.2)
    request("secret-use", denied=True, **target)
    require(not request("secret-list")["secrets"][0]["active"], "Grant did not expire")
    request("secret-grant", seconds=120, **target)
    require(request("secret-list")["secrets"][0]["active"], "Grant not active")
    request("secret-use", **target)
    request("secret-revoke", name="credential")
    request("secret-use", denied=True, **target)
    require(not request("secret-list", second).get("secrets"), "Second device inherited a secret")
    require(events.poll(3) and events.recv() == "received", "Unexpected connector result")
    require(not events.poll(.25), "Unexpected additional connector request")
    print("Verified device-only secret, mTLS connector, pin refusal, expiry and revocation", flush=True)
    if window:
        # Compare the first vault's displayed address to the independently
        # restored second vault, without exposing either signer to the page.
        wallet = review(payload, dict(second, action="wallet-address"), unlock)
        require(set(wallet) == {"address"} and re.fullmatch("0x[0-9a-f]{40}", wallet["address"]),
                "Unexpected wallet metadata")
        cases.append(({"action": "wallet-address"}, wallet))
        check_window(payload, work, agent, value, token, wallet["address"])

    require(request("discover", second).get("agents") == [agent], "Restored owner did not find storage")
    request("renew", second, revision=3, days=30, denied=True)
    recovered = request("recover", second, revision=3)
    require(recovered["writer"] == fingerprint(work / "restore"), "Restored device did not become writer")
    request("delete", revision=4, name="counter", denied=True)
    exported = work / "export"
    request("export", second, file=str(exported))
    require(set(p.name for p in exported.iterdir()) == {"counter", "archive"} and
            (exported / "counter").read_bytes() == value and (exported / "archive").read_bytes() == artifact,
            "Restored data mismatch")
    request("handoff", second, revision=4, peer=fingerprint(work / "client"))
    renew = request("renew", revision=5, days=30)
    require(renew["expires"] > initial["expires"] and "warning" not in renew, "Storage did not renew")
    print("Verified second-device discovery, writer recovery, export, handoff and renewal", flush=True)

    # If the host pauses worker admission, finish verifying the independent
    # storage operations before failing the test. Never relax host limits.
    pause = worker_pause(payload, first["profile"])
    revision = renew["revision"]
    if not pause:
        revision = request("run", revision=revision, name="counter", **program)["revision"]
        request("secret-grant", seconds=120, **target)
        request("secret-run", **target, **guest("search"))
        require(events.poll(3) and events.recv() == "received" and not events.poll(.25), "Unexpected WASM use")
        value += b"x"
    request("get", second, name="counter", file=str(work / "result"))
    require((work / "result").read_bytes() == value, "Second device read the wrong data")
    if not pause:
        print("Verified local WASM update and WASM connector request", flush=True)
    request("secret-remove", name="credential")
    require(not request("secret-list").get("secrets"), "Secret still listed")
    request("delete", revision=revision, name="archive")
    request("erase", revision=revision + 1)
    request("list", second, denied=True)
    request("init", days=1, denied=True)
    print("Verified second-device download, secret removal, item deletion and retirement", flush=True)
    return pause


def exercise(payload, window=False):
    require(ssl.HAS_TLSv1_3, "Use a Python build with TLS 1.3")
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bks-") as tmp:
        work = Path(tmp)
        issue(work, {name: HOST for name in (*VOTERS, "client", "restore", "connector")})
        subprocess.run([sys.executable, "-B", ROOT / "tests/fixtures/private/build.py", work,
                        "--validator", payload / "bunker-validator"], check=True, timeout=60)
        agent = secrets.token_hex(32)
        token = secrets.token_hex(48).encode()
        cases = []
        with connector(work, token) as (endpoint, events), storage(payload, work, agent, endpoint):
            with device(payload, work / "first", work / "client") as first:
                with device(payload, work / "second", work / "restore") as second:
                    pause = scenario(payload, work, agent, first, second, events, token, cases, window)
        check_bridge(work, cases)
    print("All three voters converged. Removed the disposable Mac storage lab.")
    if pause:
        raise RuntimeError(f"WASM actions unverified. Local worker admission paused ({pause})")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("--window", action="store_true", help="exercise packaged Settings in the Electron test host")
    args = parser.parse_args()
    bundle = args.app.resolve(strict=True)
    check_local_build(bundle)
    exercise(bundle / "Contents/Resources/bin", args.window)
