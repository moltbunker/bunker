"""Verify the bundled foreground signer with synthetic vaults on a disposable Mac daemon."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time

from package_smoke import check_local_build

# Published test vector used by runtime/crypto/authority/tests/storage.rs.
OWNER = "edb481daecbf889259fc80b23079ecb5d1f0db78dccf2ca573c21cbf49c18bde"
WORDS = b"legal winner thank year wave sausage worth useful legal winner thank yellow"
PHRASE = b"synthetic-only test phrase"


def review(payload, request, interaction):
    """Match the one-shot private socket protocol. Never print terminal output."""
    with tempfile.TemporaryDirectory(prefix="bnk-review-", dir="/private/tmp") as tmp, socket.socket(socket.AF_UNIX) as server:
        path = str(Path(tmp) / "review.sock")
        token = secrets.token_hex(32)
        server.bind(path)
        server.listen(1)
        server.settimeout(8)
        pid, fd = pty.fork()
        if pid == 0:
            try:
                os.chdir(tmp)
                os.execve(payload / "bunker", ["bunker", "--desktop-review", path], {"BUNKER_REVIEW_TOKEN": token})
            finally:
                os._exit(1)
        buf = bytearray()

        def expect(text):
            deadline = time.monotonic() + 30
            while True:
                match = re.search(re.escape(text) if isinstance(text, bytes) else text, buf)
                if match:
                    result = bytes(buf[:match.end()])
                    del buf[:match.end()]
                    return result
                if len(buf) > 32768 or not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
                    raise RuntimeError("owner prompt timeout")
                try:
                    data = os.read(fd, 4096)
                except OSError:
                    data = b""
                if not data:
                    raise RuntimeError("owner prompt refused")
                buf.extend(data)

        try:
            channel, _ = server.accept()
            with channel:
                channel.settimeout(60)
                if channel.recv(65, socket.MSG_WAITALL) != token.encode() + b"\n":
                    raise RuntimeError("review handshake")
                channel.sendall(json.dumps(request).encode() + b"\n")
                if interaction:
                    interaction(expect, lambda data: os.write(fd, data))
                with channel.makefile("rb") as stream:
                    raw = stream.read(256001)
                if not raw or len(raw)>256000:
                    raise RuntimeError("review not confirmed")
                return json.loads(raw)
        finally:
            os.close(fd)
            for _ in range(40):
                if os.waitpid(pid, os.WNOHANG)[0]:
                    break
                time.sleep(.025)
            else:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)


def restore(expect, send):
    expect(b"Word 1: ")
    send(WORDS + b"\n")
    for marker in (b"16 characters or more: ", b"Type it again: "):
        expect(marker)
        send(PHRASE + b"\n")


def unlock(expect, send):
    expect(b"Owner passphrase: ")
    send(PHRASE + b"\n")


def check(expect, send):
    unlock(expect, send)
    expect(b"Word 1: ")
    send(WORDS + b"\n")


def make(expect, send):
    unlock(expect, send)
    expect(b"Press Enter when they are written down.")
    send(b"\n")
    for _ in range(3):
        prompt = expect(re.compile(rb"Word ([0-9]+): "))
        index = int(re.search(rb"Word ([0-9]+): $", prompt).group(1))
        send(WORDS.split()[index - 1] + b"\n")


@contextmanager
def device(payload, work, config=None):
    if not work.is_absolute() or work.exists() or work.resolve() != work or not work.is_relative_to("/private/tmp"):
        raise RuntimeError("expected a fresh disposable owner directory")
    work.mkdir(mode=0o700)
    profile = work / "node"
    profile.mkdir(mode=0o700)
    folder = work / "keys"
    folder.mkdir(mode=0o700)
    command = [payload / "bunkerd", "run", "--profile", profile, "--desktop-lifecycle", "--desktop-review", "--agents"]
    if config is not None:
        # A fresh profile allows no jobs. Reserve one local worker in the
        # disposable storage fixture so the packaged sandbox is exercised.
        with (profile / "node.toml").open("xb") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(b"version = 1\n[limits]\nmax_jobs = 1\nmemory_bytes = 1073741824\nstorage_bytes = 536870912\n")
        command.extend(["--storage-config", config])
    daemon = subprocess.Popen(command, cwd=work, env={}, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if daemon.poll() is not None:
                raise RuntimeError("test daemon refused startup")
            status = subprocess.run([payload / "bunker", "status", "--profile", profile], cwd=work,
                                    env={}, capture_output=True, timeout=10)
            if not status.returncode:
                break
            time.sleep(.1)
        else:
            raise RuntimeError("test daemon did not become ready")
        data = json.loads(status.stdout)
        identity = dict(profile=str(profile), generation=str(data["generation"]),
                        profileID=data["profile"], vault=str(folder / "owner.vault"))
        if review(payload, dict(identity, action="kit-restore"), restore) != dict(owner=OWNER, kit="restore"):
            raise RuntimeError("unexpected restored identity")
        yield identity
    finally:
        if daemon.poll() is None:
            daemon.terminate()
            try:
                daemon.wait(timeout=15)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=5)


def broker(payload, identity, work):
    """Run the actual .command handoff with only the native window replaced."""
    with tempfile.TemporaryDirectory(dir=work) as out:
        command = ["node", Path(__file__).with_name("review_bridge.mjs"), payload / "bunker", out]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, bufsize=0) as proc:
            proc.stdin.write(json.dumps(dict(identity, action="kit-check")).encode())
            proc.stdin.close()
            try:
                while select.select([proc.stdout], [], [], 30)[0]:
                    message = proc.stdout.readline()
                    if not message or message.startswith(b"LAUNCH "):
                        break
                else:
                    raise RuntimeError("no launcher")
                if not re.fullmatch(rb"LAUNCH /private/tmp/bnk-review-[a-zA-Z0-9]+/Bunker\.command\n", message):
                    raise RuntimeError("unexpected launcher")
                path = message[7:-1].decode()
                pid, fd = pty.fork()
                if pid == 0:
                    try:
                        os.chdir(work)
                        os.execve(path, [path], {})
                    finally:
                        os._exit(1)
                try:
                    pending = bytearray()
                    for marker, answer in ((b"Owner passphrase: ", PHRASE), (b"Word 1: ", WORDS)):
                        while marker not in pending:
                            if len(pending) > 32768 or not select.select([fd], [], [], 20)[0]:
                                raise RuntimeError("signer refused")
                            block = os.read(fd, 4096)
                            if not block:
                                raise RuntimeError("signer closed")
                            pending.extend(block)
                        pending.clear()
                        os.write(fd, answer + b"\n")
                    if proc.wait(timeout=30) or proc.stdout.readline() != b"CHECK " + OWNER.encode() + b"\n":
                        raise RuntimeError("broker approval failed")
                finally:
                    os.close(fd)
                    for _ in range(80):
                        if os.waitpid(pid, os.WNOHANG)[0]:
                            break
                        time.sleep(.025)
                    else:
                        os.kill(pid, signal.SIGKILL)
                        os.waitpid(pid, 0)
            finally:
                if proc.poll() is None:
                    proc.terminate()


def payment(payload, identity, payer):
    """Sign synthetic local-chain decisions without submitting a transaction."""
    now = int(time.time())
    head = ":".join(["31337", payer, "0x" + "1"*64] + ["0x" + c*40 for c in "234"])
    order = "0x" + "5"*64 + ":0x" + "6"*64
    providers = ":".join("0x" + c*40 for c in "789")
    pair = f"Bunker-local-pair-v1:{head}:{order}:{now+180}"
    pay = f"Bunker-local-pay-v1:{head}:reserve:{order}:{providers}:100000000000000000000:2:7:3:{now+600}:{now+180}"

    def decide(expect, send, accept, spend):
        shown = expect(b"Type approve to sign: ")
        if payer.encode() not in shown or spend and b"Charge 600 BUNKER" not in shown:
            raise RuntimeError("incomplete approval terms")
        if not accept:
            send(b"decline\n")
            return
        send(b"approve\n")
        (check if spend else unlock)(expect, send)

    for decision, accept, size in ((pair, True, 130), (pay, False, 0), (pay, True, 260)):
        try:
            proof = review(payload, dict(identity, action="wallet-sign", decision=decision),
                           lambda expect, send: decide(expect, send, accept, decision == pay))
        except RuntimeError as err:
            if not accept and str(err) == "review not confirmed":
                continue
            raise
        if not accept or not re.fullmatch("[0-9a-f]{%d}" % size, proof["signature"]):
            raise RuntimeError("unexpected payment result")


def exercise(payload):
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bkr-") as tmp:
        with device(payload, Path(tmp)/"first") as identity:
            for action, interaction in (("make", make), ("check", check)):
                if review(payload, dict(identity, action="kit-" + action), interaction) != dict(owner=OWNER, kit=action):
                    raise RuntimeError("kit result")
            address = review(payload, dict(identity, action="wallet-address"), unlock)
            if not re.fullmatch("0x[0-9a-f]{40}", address["address"]):
                raise RuntimeError("unexpected wallet address")
            broker(payload, identity, Path(tmp))
            payment(payload, identity, address["address"])
            for invalid in [dict(identity, generation="0"), dict(identity, profileID="wrong")]:
                try:
                    review(payload, dict(invalid, action="kit-check"), None)
                except RuntimeError:
                    continue
                raise RuntimeError("stale daemon accepted")
        with device(payload, Path(tmp)/"second") as other:
            if review(payload, dict(other, action="wallet-address"), unlock) != address:
                raise RuntimeError("wallet did not recover")
    print("Verified desktop broker, kit restore, make, check, stale sessions, wallet recovery, pair, decline and local payment signatures")


if __name__ == "__main__":
    bundle = Path(sys.argv[1]).resolve(strict=True)
    check_local_build(bundle)
    exercise(bundle / "Contents/Resources/bin")
