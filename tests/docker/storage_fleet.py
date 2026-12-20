"""Exercise the Linux storage CLI against three disposable Docker voters."""

import argparse
from contextlib import ExitStack
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import secrets
import subprocess
from tempfile import TemporaryDirectory
import time

from fleet import archive, docker, docker_command
from storage_pki import fingerprint, issue


VOTERS = ("n1", "n2", "n3")
DEVICES = ("client", "restore")
MIB = 1 << 20
VALUE = "experiment-input.private"
ARTIFACT = "experiment-observations.private"
LABEL = "experimentConnector"
BINDING = "search"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def wait_for(message, probe, seconds=45):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = probe()
        if result:
            return result
        time.sleep(0.5)
    raise TimeoutError(message)


class Lab:
    health_device = "client"

    def __init__(self, bundle, image, cleanup):
        require(re.fullmatch("sha256:[0-9a-f]{64}", image), "provide a cached image ID")
        self.bundle = bundle
        self.network = "bnk-storage-" + secrets.token_hex(7)
        self.ids = {}
        self.hosts = {}
        self.agent = secrets.token_hex(32)
        self.markers = ["synthetic-" + secrets.token_hex(18) for _ in range(3)]
        docker("network", "create", "--internal", "--driver", "bridge", self.network)
        cleanup.callback(docker, "network", "rm", self.network)
        cleanup.callback(lambda: self.ids and docker("rm", "-f", *self.ids.values()))
        for role in (*VOTERS, *DEVICES, "connector"):
            self.launch(role, image, bundle)
        self.prepare_owner()
        with TemporaryDirectory() as temp:
            self.configure(Path(temp))

    def prepare_owner(self):
        self.test("client", "StorageKit")
        self.owner = self.inside("client", "cat", "/lab/owner")
        require(re.fullmatch("[0-9a-f]{64}", self.owner), "invalid owner fixture")
        self.transfer_restored_vault()

    def inside(self, role, *args, **kwargs):
        return docker("exec", self.ids[role], *args, **kwargs)

    def send(self, role, path, data):
        docker("exec", "-i", self.ids[role], "sh", "-ec",
               'umask 077; cat >"$1"', "sh", path, data=data)

    def launch(self, role, image, bundle):
        size = 960 if role in VOTERS else 560 if role in DEVICES else 128
        cid = docker("run", "-d", "--init", "--pull", "never", "--name", self.network + "-" + role,
                     "--network", self.network, "--user", "1000:1000", "--read-only",
                     "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                     "--tmpfs", f"/lab:exec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size={size}m",
                     "-e", "HOME=/lab", "-e", "TMPDIR=/lab", "-e", "BUNKER_TEST_STORAGE=1",
                     "-e", "GOMAXPROCS=2", "--memory", f"{size + 384}m", "--pids-limit", "160",
                     image, "sleep", "1800")
        self.ids[role] = cid
        ip = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cid)
        require(ipaddress.IPv4Address(ip).is_private, "expected private bridge")
        self.hosts[role] = ip
        files = [("cli.test", bundle / "cli.test", 0o500)]
        if role != "connector":
            files.append(("bunkerd", bundle / "bin/bunkerd", 0o500))
        if role in DEVICES:
            files.extend((f, bundle / "bin" / f, 0o500)
                         for f in ("bunker", "bunker-authority", "bunker-worker"))
        docker("exec", "-i", cid, "sh", "-ec",
               "umask 077; mkdir /lab/conf /lab/db; tar xf - -C /lab", data=archive(files))

    def transfer_restored_vault(self):
        # The kit test created and verified a second encrypted vault via the
        # recovery words. Pipe only that fixture to an otherwise fresh device.
        # Neither the vault nor the recovery words are saved on the host.
        src = docker_command("exec", self.ids["client"], "cat", "/lab/restore/owner.vault")
        dest = docker_command("exec", "-i", self.ids["restore"], "sh", "-ec",
                              "umask 077; mkdir /lab/restore; cat >/lab/restore/owner.vault; "
                              "test -s /lab/restore/owner.vault")
        with subprocess.Popen(src, stdout=subprocess.PIPE) as sender:
            try:
                subprocess.run(dest, stdin=sender.stdout, check=True, timeout=30)
                require(sender.wait(timeout=10) == 0, "fixture transfer failed")
            finally:
                if sender.poll() is None:
                    sender.kill()

    def configure(self, root):
        issue(root, self.hosts)
        self.pins = {role: fingerprint(root / role) for role in (*DEVICES, "connector")}
        self.mismatch = secrets.token_hex(32)
        peers = {role: self.hosts[role] + ":7411" for role in VOTERS}
        servers = {role: self.hosts[role] + ":7412" for role in VOTERS}
        target = self.hosts["connector"] + ":7413"
        for role in self.hosts:
            settings = {"owner": self.owner, "tier": "minimal"}
            if role in VOTERS:
                settings.update(id=role, peers=peers, listen=servers[role])
            elif role in DEVICES:
                settings.update(servers=list(servers.values()), connectors=[
                    {"agent": self.agent, "node": pin, "binding": BINDING, "address": target}
                    for pin in (self.pins["connector"], self.mismatch)])
            else:
                settings = {"listen": target, "client": self.pins["client"],
                            "sum": hashlib.sha256(self.markers[2].encode()).hexdigest()}
            files = [(f.name, f, 0o600) for f in sorted((root / role).glob("*.pem"))]
            path = root / role / "settings.json"
            path.write_text(json.dumps(settings))
            files.append(("settings.json", path, 0o600))
            self.install_config(role, files)

    def install_config(self, role, files):
        docker("exec", "-i", self.ids[role], "sh", "-ec", "umask 077; tar xf - -C /lab/conf",
               data=archive(files))

    def test(self, role, name, *env):
        out = self.inside(role, "env", *env, "/lab/cli.test", "-test.v", "-test.timeout=150s",
                          f"-test.run=^Test{name}$", check=False, timeout=160)
        # Keep terminal output, daemon logs and fixture contents out of the host log.
        require(f"--- PASS: Test{name} " in out and out.endswith("\nPASS"),
                f"{role} {name} failed")
        return out

    def start(self, role, bootstrap=False):
        if role in VOTERS:
            args = ["storage-node", "--config", "/lab/conf", "--profile", "/lab/db"]
            if bootstrap:
                require(role == "n1", "unexpected bootstrap member")
                args.append("--bootstrap")
        else:
            args = ["run", "--profile", "/lab/node", "--storage-config", "/lab/conf"]
        self.inside(role, "sh", "-ec", "umask 077; : >/lab/daemon.log")
        docker("exec", "-d", self.ids[role], "sh", "-ec",
               'umask 077; echo $$ >/lab/pid; exec /lab/bunkerd "$@" >/lab/daemon.log 2>&1',
               "sh", *args)
        if role in DEVICES:
            wait_for("owner daemon startup", lambda: self.inside(
                role, "sh", "-c", """grep -q '"msg":"ready"' /lab/daemon.log && echo ready""",
                check=False), 20)

    def stop(self, role, crash=False):
        sig = "KILL" if crash else "TERM"
        self.inside(role, "sh", "-ec",
                    f'pid=$(cat /lab/pid); test "$pid" -gt 1; kill -{sig} "$pid"; n=0; '
                    'while kill -0 "$pid" 2>/dev/null; do n=$((n+1)); '
                    'test "$n" -lt 300; sleep 0.1; done')

    def health(self, active, key_count):
        def probe():
            raw = self.test(self.health_device, "StorageHealth")
            line = next(s[7:] for s in raw.splitlines() if s.startswith("HEALTH "))
            rows = json.loads(line) or []
            if len(rows) != len(active) or {s["ID"] for s in rows} != set(active):
                return False
            leader = rows[0]["Leader"]
            if any(s["Keys"] != key_count or s["Applied"] != rows[0]["Applied"]
                   or s["Leader"] != leader for s in rows):
                return False
            if len(rows) == 1:
                return not leader
            return leader if leader in active else False
        return wait_for("voter convergence", probe, 100)

    def signed(self, role, group, verb, *args, deny=False):
        command = [group, verb, self.agent, *args, "--owner", self.owner]
        self.send(role, "/lab/command", json.dumps(command).encode())
        self.inside(role, "rm", "-f", "/lab/answer")
        try:
            self.test(role, "StorageCommand", f"BUNKER_STORAGE_DENY={int(deny)}",
                      f"BUNKER_STORAGE_RESTORED={int(role == 'restore')}")
        except RuntimeError as err:
            raise RuntimeError(f"{role} {group} {verb} failed (expected denial {deny})") from err
        raw = self.inside(role, "cat", "/lab/answer")
        require(all(m not in raw for m in self.markers), "plaintext in CLI response")
        answer = json.loads(raw)
        require((answer == {"denied": True}) == deny, "unexpected CLI outcome")
        return answer

    def data(self, verb, *args, role="client", revision=None, deny=False):
        if revision is not None:
            args += ("--revision", str(revision))
        result = self.signed(role, "data", verb, *args, deny=deny)
        if revision is not None and not deny:
            require(result.get("revision") == revision + 1, "wrong committed revision")
        return result

    def discover(self, role, expected):
        raw = self.inside(role, "/lab/bunker", "--json", "--node", "/lab/node",
                          "data", "discover", "--owner", self.owner)
        result = json.loads(raw)
        require(result.get("agents", []) == expected and result.get("device") == self.pins[role],
                "unexpected discovery result")

    def fixture(self, path, length, marker):
        self.inside("client", "sh", "-ec",
                    'umask 077; printf %s "$1" >"$2"; head -c "$3" /dev/urandom >>"$2"',
                    "sh", marker, path, str(length - len(marker)))
        return self.digest("client", path)

    def digest(self, role, path):
        digest = self.inside(role, "sh", "-ec",
                             'test "$(stat -c %a "$1")" = 600; sha256sum "$1"', "sh", path)
        require(re.fullmatch("[0-9a-f]{64}", digest[:64]), "missing private file digest")
        return digest[:64]

    def at_rest(self, role):
        markers = [*self.markers, VALUE, ARTIFACT, LABEL]
        out = self.test(role, "StorageAtRest", f"BUNKER_STORAGE_DEVICE={int(role in DEVICES)}",
                        "BUNKER_STORAGE_MARKERS=" + json.dumps(markers))
        if role in VOTERS:
            return re.search(r"^REPLICA ([a-f0-9]{64})$", out, re.MULTILINE).group(1)

    def connectors(self):
        docker("exec", "-d", self.ids["connector"], "sh", "-ec",
               "umask 077; exec /lab/cli.test -test.v -test.timeout=6m "
               "-test.run='^TestStorageConnector$' >/lab/connector.log 2>&1")
        wait_for("connector startup", lambda: self.inside(
            "connector", "sh", "-c", "test -s /lab/live && echo ready", check=False), 15)
        self.send("client", "/lab/token", self.markers[2].encode())

        def secret(verb, *args, deny=False):
            return self.signed("client", "secret", verb, LABEL, *args, deny=deny)

        def grant_active():
            result = self.signed("client", "secret", "list")
            rows = result.get("secrets", [])
            require(len(rows) == 1 and rows[0]["name"] == LABEL, "missing local secret")
            return rows[0]["active"]

        peer = ("--peer", self.pins["connector"], "--binding", BINDING)
        mismatch = ("--peer", self.mismatch, "--binding", BINDING)
        secret("set", "--file", "/lab/token")
        self.inside("client", "rm", "/lab/token")
        require(not grant_active(), "fresh secret has an active grant")
        secret("use", *peer, deny=True)
        secret("grant", *mismatch, "--for", "1m")
        secret("use", *mismatch, deny=True)
        secret("grant", *peer, "--for", "2s")
        time.sleep(2.2)
        require(not grant_active(), "expired grant still active")
        secret("use", *peer, deny=True)
        secret("grant", *peer, "--for", "5m")
        require(grant_active(), "live grant marked inactive")
        self.stop("client")
        self.at_rest("client")
        self.start("client")
        require(grant_active(), "lost local grant on restart")
        secret("use", *peer)
        secret("revoke")
        secret("use", *peer, deny=True)
        require(not grant_active(), "revoked grant still active")
        self.inside("connector", "touch", "/lab/finish")
        wait_for("connector received exactly one authorized request", lambda: self.inside(
            "connector", "sh", "-c", "grep -q '^PASS$' /lab/connector.log && echo ok",
            check=False), 10)
        print("Verified local secret restart, pin, expiry, one connector use and revocation", flush=True)

    def exercise(self):
        for role in VOTERS:
            self.start(role, bootstrap=role == "n1")
        self.health(VOTERS, 0)
        self.start("client")
        self.discover("client", [])
        head = self.data("init", "--days", "1")
        require(head.get("revision") == 1 and head.get("writer") == self.pins["client"]
                and head.get("warning"), "initial catalog identity or expiry warning")
        self.discover("client", [self.agent])
        value = self.fixture("/lab/value", MIB, self.markers[0])
        artifact = self.fixture("/lab/artifact", 100 * MIB, self.markers[1])
        self.data("put", VALUE, "--file", "/lab/value", revision=1)
        self.data("renew", "--days", "60", revision=1, deny=True)
        self.data("put", ARTIFACT, "--file", "/lab/artifact", revision=2, deny=True)
        self.data("get", VALUE, "--out", "/lab/results")
        require(self.digest("client", "/lab/results") == value, "value digest mismatch")
        self.data("get", VALUE, "--out", "/lab/results", deny=True)
        print("Verified owner kit, warning, four-part value, stale revision and size limits", flush=True)

        # Crash the elected leader and commit the maximum file using only
        # the two remaining voters. A blank member must join without seeding.
        leader = self.health(VOTERS, 5)
        self.stop(leader, crash=True)
        survivors = [role for role in VOTERS if role != leader]
        self.health(survivors, 5)
        print("Leader stopped, uploading a 100 MiB artifact on the majority", flush=True)
        result = self.data("put", ARTIFACT, "--file", "/lab/artifact", "--artifact", revision=2)
        require(result.get("bytes") == 101 * MIB and result.get("items") == [
            {"name": VALUE, "bytes": MIB, "artifact": False},
            {"name": ARTIFACT, "bytes": 100 * MIB, "artifact": True}], "wrong item metadata")
        self.health(survivors, 405)
        # Keep the crashed directory offline. Start with a new empty volume
        # path while retaining the same authenticated voter identity.
        self.inside(leader, "sh", "-ec", "umask 077; mv /lab/db /lab/retired; mkdir /lab/db")
        self.start(leader)
        self.health(VOTERS, 405)
        # Wipe an original holder after all three copies exist. The two
        # remaining members must restore every byte from the committed state.
        follower = survivors[0]
        self.stop(follower)
        self.health([v for v in VOTERS if v != follower], 405)
        self.inside(follower, "sh", "-ec", "umask 077; mv /lab/db /lab/retired; mkdir /lab/db")
        self.start(follower)
        self.health(VOTERS, 405)
        self.connectors()
        self.data("get", ARTIFACT, "--out", "/lab/roundtrip")
        require(self.digest("client", "/lab/roundtrip") == artifact, "artifact digest mismatch")
        print("Verified empty replica catch-up and 100 MiB round trip", flush=True)

        # Check stable files while offline, including any compacted snapshots.
        for role in VOTERS:
            self.stop(role)
        require(len({self.at_rest(role) for role in VOTERS}) == 1, "divergent replica contents")
        for role in VOTERS:
            self.start(role)
        leader = self.health(VOTERS, 405)
        others = [role for role in VOTERS if role != leader]
        for role in others:
            self.stop(role)
        self.health([leader], 405)
        self.data("list", deny=True)
        self.data("renew", "--days", "60", revision=3, deny=True)
        for role in others:
            self.start(role)
        self.health(VOTERS, 405)
        require(self.data("list")["revision"] == 3, "unexpected minority commit")
        print("Verified voter disk scans, durable restart and minority refusal", flush=True)

        self.start("restore")
        self.discover("restore", [self.agent])
        require(not self.signed("restore", "secret", "list").get("secrets"),
                "device-local secret appeared on a restored device")
        self.data("renew", "--days", "60", revision=3, role="restore", deny=True)
        result = self.data("recover", revision=3, role="restore")
        require(result.get("writer") == self.pins["restore"], "recovery writer mismatch")
        self.data("renew", "--days", "60", revision=4, deny=True)
        self.data("export", "--out", "/lab/export", role="restore")
        for name, expected in ((VALUE, value), (ARTIFACT, artifact)):
            require(self.digest("restore", "/lab/export/" + name) == expected,
                    "restored data digest mismatch")
        self.data("handoff", "--peer", self.pins["client"], revision=4, role="restore")
        self.data("delete", VALUE, revision=5, role="restore", deny=True)
        result = self.data("renew", "--days", "60", revision=5)
        require(result["expires"] > head["expires"] and "warning" not in result, "renewal failed")
        print("Verified fresh-device recovery, decrypted export, handoff and renewal", flush=True)
        self.signed("client", "secret", "remove", LABEL)
        require(not self.signed("client", "secret", "list").get("secrets"), "secret still listed")
        self.data("delete", VALUE, revision=6)
        self.data("get", VALUE, "--out", "/lab/missing", deny=True)
        self.data("erase", revision=7)
        self.data("list", deny=True)
        self.data("init", "--days", "1", deny=True)
        self.discover("client", [])
        self.health(VOTERS, 1)
        print("Verified secret removal, deletion, erase and one tombstone on each voter", flush=True)

    def retention(self):
        # Two extra catalogs share the same group. Advance only the test
        # voters' retention clocks. Owner, TLS and system time stay real.
        replacement = archive([("retention.test", self.bundle / "retention.test", 0o500)])
        for role in VOTERS:
            docker("exec", "-i", self.ids[role], "tar", "xf", "-", "-C", "/lab", data=replacement)

        def jump(days, keys):
            for role in VOTERS:
                self.stop(role)
            for role in VOTERS:
                if days == 0:
                    self.start(role)
                    continue
                docker("exec", "-d", self.ids[role], "sh", "-ec",
                       'umask 077; echo $$ >/lab/pid; export BUNKER_TEST_ELAPSED="$1"; '
                       "exec /lab/retention.test -test.run='^TestStorageRetentionVoter$' "
                       "-test.timeout=5m >/lab/daemon.log 2>&1", "sh", str(days))
            self.health(VOTERS, keys)

        renew, expire = secrets.token_hex(32), secrets.token_hex(32)
        digest = self.fixture("/lab/retained", 6144, self.markers[0])
        for self.agent in (renew, expire):
            self.data("init", "--days", "1")
            self.data("put", VALUE, "--file", "/lab/retained", revision=1)
        self.health(VOTERS, 5)
        jump(30, 5)
        self.data("put", VALUE, "--file", "/lab/retained", revision=2, deny=True)
        self.data("get", VALUE, "--out", "/lab/day29")
        require(self.digest("client", "/lab/day29") == digest, "grace period read mismatch")
        self.agent = renew
        self.data("renew", "--days", "60", revision=2)
        self.health(VOTERS, 5)
        jump(32, 4)
        self.agent = expire
        self.data("renew", "--days", "60", revision=2, deny=True)
        self.data("list", deny=True)
        self.discover("client", [renew])
        jump(0, 4)
        self.data("init", "--days", "1", deny=True)
        self.agent = renew
        self.data("get", VALUE, "--out", "/lab/day31")
        require(self.digest("client", "/lab/day31") == digest, "renewed value mismatch")
        print("Verified day-29 read and renewal, day-31 cleanup and persistent tombstone", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True, help="contains bin/ and cli.test")
    parser.add_argument("--image", required=True, help="cached local Linux image ID")
    parser.add_argument("--retention", action="store_true", help="run test-clock voters from retention.test")
    args = parser.parse_args()
    with ExitStack() as cleanup:
        lab = Lab(args.bundle, args.image, cleanup)
        lab.exercise()
        if args.retention:
            lab.retention()
    print("Storage fleet passed and disposable resources were removed", flush=True)


if __name__ == "__main__":
    main()
