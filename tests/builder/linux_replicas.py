"""Run the three-clone example with providers on Linux.

The owner, the CLI and the reader stay on this Mac. BUNKER_LINUX_VM is the
command that reaches the Linux computer (default: colima ssh --), and
BUNKER_LINUX_ARCH its processor (default: arm64). Each Linux provider runs in
its own user service with delegated control groups, from ~/bunker-vm, which
that computer must let create user namespaces.

    linux_replicas.py CHILD
        All three providers run on the Linux computer, which must forward its
        loopback TCP ports to this Mac. A Colima machine does.

    linux_replicas.py CHILD MAC_ADDRESS LINUX_ADDRESS
        Provider 1 runs on this Mac and providers 2 and 3 on the Linux
        computer, at those IPv4 addresses, with three meeting points beside
        them. Every provider and the reader take the same signed list of
        points and hold a place there or ask through them when a provider's
        own address does not answer.
"""
import hashlib
import json
import os
from pathlib import Path
import random
import secrets
import shlex
import subprocess
import sys
import tempfile
import time

import mac_replicas as mac

ROOT = mac.ROOT
VM = shlex.split(os.environ.get("BUNKER_LINUX_VM", "colima ssh --"))
ARCH = os.environ.get("BUNKER_LINUX_ARCH", "arm64")
WORKER = ROOT / ".build/linux/worker" / ARCH / "bunker-worker"
DAEMON = ROOT / ".build/linux/bin" / ARCH / "bunkerd-clones"
FIXTURE = ROOT / ".build/bin/meetingfixture"


def vm(script, check=True):
    run = subprocess.run([*VM, "bash", "-s"], capture_output=True, timeout=60,
                         input=("umask 077; export XDG_RUNTIME_DIR=/run/user/$(id -u)\n" + script).encode())
    if check and run.returncode:
        raise RuntimeError("Linux step failed: " + run.stderr.decode("utf8", "replace")[-200:])
    return run.stdout.decode().strip()


def put(local, remote, mode):
    vm(f"rm -f {remote}")
    with open(local, "rb") as f:
        subprocess.run([*VM, "tee", remote], stdin=f, stdout=subprocess.DEVNULL, check=True, timeout=300)
    vm(f"chmod {mode} {remote}")


def build():
    pin = hashlib.sha256(WORKER.read_bytes()).hexdigest()
    env = dict(os.environ, GOWORK="off", GOPROXY="off", GOTOOLCHAIN="local")
    go = ["go", "build", "-mod=readonly", "-trimpath"]
    subprocess.run([*go, "-o", FIXTURE, "./internal/discovery/meetingfixture"], cwd=ROOT / "node", env=env, check=True)
    env.update(GOOS="linux", GOARCH=ARCH, CGO_ENABLED="0")
    subprocess.run([*go, "-ldflags=-X main.linuxWasmWorker=" + pin, "-o", DAEMON, "./cmd/bunkerd"],
                   cwd=ROOT / "node", env=env, check=True)


class LinuxNode:
    sent = {}

    def __init__(self, base, run, name):
        self.path = f"{run}/{name}"
        self.unit = f"bunker-clone-{os.getpid()}-{name}"
        self.log = f"{run}/{name}.log"
        self.files = f"{run}/files"
        self.exe = f"{base}/bunkerd"
        self.key = None
        self.running = False

    def remote(self, arg):
        # A file the daemon reads is sent ahead, into a folder only it can use.
        local = str(arg)
        if not (os.path.isabs(local) and os.path.isfile(local)):
            return local
        if local not in self.sent:
            self.sent[local] = f"{self.files}/{len(self.sent)}-{os.path.basename(local)}"
            put(local, self.sent[local], "400")
        return self.sent[local]

    def rows(self):
        out = []
        for raw in vm(f"cat {self.log}").splitlines():
            try:
                out.append(json.loads(raw))
            except ValueError:
                pass
        return out

    def until(self, msg, late):
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            rows = self.rows()
            for row in rows:
                if row.get("msg") == "contact":
                    if self.key and self.key != row["public_key"]:
                        raise RuntimeError("provider identity changed")
                    self.key = row["public_key"]
                elif row.get("level") == "ERROR":
                    raise RuntimeError(f"{self.unit} failed: {row.get('reason')}")
            if self.key and any(row.get("msg") == msg for row in rows):
                return
            time.sleep(0.3)
        raise RuntimeError(f"{late}: " + vm(f"tail -c 300 {self.log}"))

    def start(self, *args):
        words = [self.exe, "run", "--profile", self.path, "--show-contact", *map(self.remote, args)]
        vm(f": > {self.log}; systemd-run --user --quiet --unit {self.unit} --property='Delegate=cpu memory pids' "
           f"--property=DelegateSubgroup=control --property=StandardOutput=append:{self.log} "
           f"--property=StandardError=append:{self.log} " + shlex.join(words))
        self.running = True
        self.until("ready", "daemon startup deadline")

    def seated(self):
        self.until("meeting_place_held", "the node holds no place at a meeting point")

    def limits(self):
        settings = json.loads(vm(f"{self.exe} provider-limits --profile {self.path}"))
        vm(f"{self.exe} provider-limits --profile {self.path} --preset standard --expect {settings['revision']}")

    def stop(self):
        if not self.running:
            return
        self.running = False
        state = vm(f"systemctl --user stop {self.unit}; systemctl --user is-failed {self.unit}; "
                   f"systemctl --user reset-failed {self.unit} 2>/dev/null; true")
        if state == "failed":
            raise RuntimeError("unclean daemon exit: " + vm(f"tail -c 300 {self.log}"))


def main():
    if len(sys.argv) not in (2, 4):
        raise SystemExit("Pass the reviewed child build directory from mac_agent.py, then for one provider on "
                         "this Mac and two on Linux: this Mac's IPv4 address and the Linux computer's")
    app = Path(os.path.abspath(sys.argv[1]))
    here, there = sys.argv[2:] or (None, None)
    os.umask(0o077)
    build()
    base = vm("echo $HOME") + "/bunker-vm"
    run = f"{base}/run-{secrets.token_hex(4)}"
    vm(f"mkdir -p {run}/files")
    put(DAEMON, f"{base}/bunkerd", "700")
    put(WORKER, f"{base}/bunker-worker", "500")
    report = json.loads(vm(f"{base}/bunkerd sandbox"))
    if not report["namespaces"]:
        raise SystemExit("The Linux computer does not let ~/bunker-vm/bunkerd isolate agents: " + json.dumps(report))
    with tempfile.TemporaryDirectory(dir=ROOT / ".build", prefix="wr-") as name:
        work = Path(name)
        linux = [LinuxNode(base, run, role) for role in ("a", "b", "c", "p1", "p2", "p3")]
        reader = mac.Node(work / "reader")
        nodes = linux[:3] + [reader]
        try:
            if not there:
                # The forwarded loopback ports carry TCP only.
                mac.deploy(work, app, nodes, udp=(False, False, False))
                print(f"The three clones ran on Linux {ARCH}")
                return
            nodes[0] = mac.Node(work / "a")
            ports = random.sample(range(30000, 40000), 5)
            # A list names at least three points. Here they share one
            # address with two providers, and a node opens only so many
            # connections to one address at a time, so each point listens
            # once.
            listed = []
            for point, number in zip(linux[3:], ports[2:]):
                at = f"/ip4/{there}/udp/{number}/quic-v1"
                point.start("--network", "wasm", "--reach", "network", "--meet", "--listen", at)
                listed.append(point.key + "=" + at)
            points = work / "points.list"
            issuer = subprocess.run([FIXTURE, "-out", points, "-network", "wasm", *listed],
                                    check=True, capture_output=True, timeout=10).stdout.decode().strip()
            port = int(mac.endpoint(False).rsplit("/", 1)[1])
            endpoints = [f"/ip4/{here}/tcp/{port}", f"/ip4/{there}/tcp/{ports[0]}", f"/ip4/{there}/udp/{ports[1]}/quic-v1"]
            # Every step on the other computer is a remote command, so the
            # release has to live longer than on one computer.
            mac.deploy(work, app, nodes, endpoints=endpoints, seconds=900,
                       wide=("--reach", "network", "--meeting-issuer", issuer, "--meeting-points", points))
            print(f"Clone 1 ran on this Mac, clones 2 and 3 on Linux {ARCH}")
        finally:
            failed = False
            for node in [*nodes, *linux]:
                try:
                    node.stop()
                except Exception:
                    failed = True
            vm(f"rm -rf {run}", check=False)
            if failed:
                raise RuntimeError("failed to drain replicas")


if __name__ == "__main__":
    main()
