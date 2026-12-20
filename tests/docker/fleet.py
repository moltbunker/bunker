"""Run a disposable four-provider fleet on the local Colima Docker engine."""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import io
import ipaddress
import json
from pathlib import Path
import re
import secrets
import subprocess
import tarfile
import time

# The reviewed shift-by-three build used by tests/builder/mac_replicas.py.
FIXTURE = {
    "build/agent.wasm": "ace89deef7f6f11a9a18e25197596b5da3856f64f35cdf7ba007aa0897307aff",
    "build/receipt.json": "667604b0d9eec4086d68de28115a08f9e90513cf250586075bf5774d8d7ac86c",
}


def run(cmd, data=None, check=True, timeout=60):
    return subprocess.run(cmd, input=data, stdout=subprocess.PIPE,
                          check=check, timeout=timeout).stdout.decode().strip()


def docker_command(*args):
    socket = Path.home() / ".colima/default/docker.sock"
    return ["docker", "--host", "unix://" + str(socket), *args]


def docker(*args, **kwargs):
    return run(docker_command(*args), **kwargs)


def vm(script, **kwargs):
    return run(["colima", "ssh", "--", "sh", "-s"],
               data=("set -eu\numask 077\nexport XDG_RUNTIME_DIR=/run/user/$(id -u)\n"
                     + script + "\n").encode(), **kwargs)


def archive(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, path, mode in files:
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"expected a regular file for {name}")
            info = tarfile.TarInfo(name)
            info.size, info.mode = path.stat().st_size, mode
            with path.open("rb") as src:
                if name in FIXTURE:
                    data = src.read((64 << 20) + 1)
                    if hashlib.sha256(data).hexdigest() != FIXTURE[name]:
                        raise ValueError(f"{name} differs from the reviewed shift build")
                    src = io.BytesIO(data)
                tar.addfile(info, src)
    return out.getvalue()


@contextmanager
def temporary_provider(args):
    """Stage only the reviewed Linux daemon in the VM's vacant test slot."""
    host = args.bin / "bunkerd"
    if args.mode != "delegated" or args.host_dir or not re.fullmatch("[0-9a-f]{64}", args.host_sha256):
        raise ValueError("use --mode delegated and a pinned daemon, without --host-dir")
    data = archive([("bunkerd.test", host, 0o500)])
    if hashlib.sha256(host.read_bytes()).hexdigest() != args.host_sha256:
        raise ValueError("unexpected test daemon digest")
    # This is the existing, narrowly scoped test profile. Never load a
    # profile, modify another test binary or replace a missing worker here.
    stage = vm('cd "$HOME/bunker-vm"\ntest ! -e bunkerd.test && test ! -L bunkerd.test || exit 1\n'
               'mktemp -d "$HOME/bunker-vm/.stage.XXXXXXXX"')
    if not re.fullmatch(r"/home/[a-zA-Z0-9._-]+/bunker-vm/[.]stage[.][a-zA-Z0-9]{8}", stage):
        raise RuntimeError("expected private scratch directory")
    published = False
    try:
        run(["colima", "ssh", "--", "tar", "xf", "-", "-C", stage], data=data, timeout=100)
        vm(f'cd "$HOME/bunker-vm"\necho "{args.host_sha256}  {stage}/bunkerd.test" | sha256sum -c -\n'
           f'ln -T {stage}/bunkerd.test bunkerd.test')
        published = True
        args.host_dir = "bunker-vm"
        yield
    finally:
        remove = (f'test {stage}/bunkerd.test -ef bunkerd.test\nunlink bunkerd.test\n'
                  if published else "")
        vm(f'cd "$HOME/bunker-vm"\n{remove}rm -f -- {stage}/bunkerd.test\nrmdir {stage}')


def fleet(args, payments=None):
    if args.stage_test_host:
        with temporary_provider(args):
            return run_fleet(args, payments, "bunkerd.test")
    return run_fleet(args, payments, "bunkerd")


def run_fleet(args, payments, daemon):
    name = "bnk-" + secrets.token_hex(7)
    owner = name + "-owner"
    delegated = args.mode == "delegated"
    website = getattr(args, "website", False)
    test = "TestDockerWebsite" if website else "TestDockerFleet"
    containers, active = [], set()
    points, commands = [], []
    lab = None

    def inside(*cmd, **kwargs):
        return docker("exec", owner, *cmd, **kwargs)

    def launch(label, client):
        cid = docker("run", "-d", "--pull", "never", "--name", label,
                     "--network", name, "--user", "1000:1000", "--read-only",
                     "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                     "--tmpfs", "/lab:exec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size=320m",
                     "-e", "HOME=/lab", "-e", "TMPDIR=/lab", "--memory", "512m",
                     "--pids-limit", "190", args.image, "sleep", "1000")
        containers.append(cid)
        files = [("bunkerd", args.bin / "bunkerd", 0o500),
                 ("bunker-worker", args.worker, 0o500)]
        if client:
            if website or getattr(args, "linux_checkout", False):
                files.append(("bunker-authority", args.bin / "bunker-authority", 0o500))
            files.extend((f, args.bin / f, 0o700) for f in ("bunker", "cli.test"))
            if not website:
                files.extend(("build/" + f, args.build / f, 0o400)
                             for f in ("receipt.json", "agent.wasm"))
        docker("exec", "-i", cid, "sh", "-ec",
               "umask 077; mkdir /lab/build; tar xf - -C /lab", data=archive(files))
        return cid

    def send(key, value):
        docker("exec", "-i", owner, "sh", "-ec",
               f"umask 077; cat >/lab/input; mv /lab/input /lab/{key}", data=value.encode())

    def wait(key, timeout=240):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if payments:
                payments.pump(inside)
            value = inside("sh", "-c", f"if test -s /lab/{key}; then cat /lab/{key}; "
                           "elif test -f /lab/done; then echo failed; fi")
            if value == "failed":
                raise RuntimeError(f"test ended before {key}")
            if value:
                return value
            time.sleep(0.6)
        raise TimeoutError(key)

    def start(i):
        if delegated:
            vm(f": > {lab}/{i}.log\n" + commands[i])
        else:
            docker("exec", containers[i+1], "sh", "-ec", "umask 077; : >/lab/start.log")
            docker("exec", "-d", containers[i+1], "sh", "-ec", commands[i])
        active.add(i)
        for _ in range(32):
            if delegated:
                log = vm(f"head -c 8192 {lab}/{i}.log")
            else:
                log = docker("exec", containers[i+1], "head", "-c", "8192", "/lab/start.log")
            key, ready = "", False
            for line in log.splitlines():
                if not line.startswith("{"):
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if row.get("msg") == "contact":
                    key = row.get("public_key", "")
                if row.get("msg") == "ready":
                    ready = True
            if ready and re.fullmatch("[0-9a-f]{64}", key):
                if i < len(points) and points[i].split()[0] != key:
                    raise RuntimeError("provider identity changed on restart")
                return key
            time.sleep(0.25)
        raise RuntimeError(f"provider {i} did not start")

    def stop(i):
        if delegated:
            vm(f"systemctl --user stop {name}-{i}.service")
        else:
            docker("exec", containers[i+1], "sh", "-ec",
                   'pid=$(cat /lab/pid); kill -TERM "$pid"; n=0; '
                   'while kill -0 "$pid" 2>/dev/null; do n=$((n+1)); '
                   'test "$n" -lt 200; sleep 0.1; done')
        active.discard(i)

    def release_lab():
        # A collected unit may already have disappeared. Only drop the
        # disposable profiles after every unit is known to have stopped.
        commands = []
        for i in sorted(active):
            unit = f"{name}-{i}.service"
            commands.append(f"systemctl --user stop {unit} 2>/dev/null || true")
        for i in sorted(active):
            unit = f"{name}-{i}.service"
            commands.append(f'state=$(systemctl --user show {unit} -p ActiveState --value)\n'
                            'case "$state" in inactive|failed) ;; *) exit 1 ;; esac')
        vm("\n".join(commands + [f"rm -r -- {lab}"]))

    if delegated:
        if not (re.fullmatch("[a-zA-Z0-9_-]+", args.host_dir)
                and re.fullmatch("[0-9a-f]{64}", args.host_sha256)):
            raise ValueError("specify the reviewed VM host directory and daemon SHA-256")
        worker = hashlib.sha256(args.worker.read_bytes()).hexdigest()
        vm(f'cd "$HOME/{args.host_dir}"\n'
           f'echo "{args.host_sha256}  {daemon}" | sha256sum -c -\n'
           f'echo "{worker}  bunker-worker" | sha256sum -c -')
    if not re.fullmatch("sha256:[0-9a-f]{64}", args.image):
        raise ValueError("use a cached image ID")
    docker("network", "create", "--internal", "--driver", "bridge", name)
    with ExitStack() as cleanup:
        cleanup.callback(docker, "network", "rm", name)
        cleanup.callback(lambda: containers and docker("rm", "-f", *containers))
        launch(owner, True)
        if payments:
            payments.start(owner, docker, cleanup, send)
        cleanup.callback(lambda: print(inside(
            "sh", "-c", "test ! -f /lab/result || tail -c 2500 /lab/result", check=False)))
        if delegated:
            lab = vm("mktemp -d /tmp/bnk.XXXXXXXX")
            if not re.fullmatch("/tmp/bnk[.][a-zA-Z0-9]{8}", lab):
                lab = None
                raise RuntimeError("expected disposable VM directory")
            cleanup.callback(release_lab)
        elif not website:
            result = inside("env", "BUNKER_NATIVE_LINUX=1", "BUNKER_TEST_UNDELEGATED=1",
                            "BUNKER_TEST_FLEET=restricted", "BUNKER_TEST_DAEMON=/lab/bunkerd",
                            "BUNKER_TEST_BUILD=/lab/build", "/lab/cli.test", "-test.v",
                            "-test.run=^Test(NativeLinuxAgents|SignedOfferCLI)$",
                            "-test.timeout=160s", timeout=180, check=False)
            print(result, flush=True)
            if not result.endswith("\nPASS") or result.count("--- PASS:") != 2:
                raise RuntimeError("expected sandbox and offer tests to pass")
        docker("exec", "-d", owner, "sh", "-c",
               f"umask 077; BUNKER_TEST_FLEET={args.mode} BUNKER_TEST_EVM={int(bool(payments))} "
               "/lab/cli.test -test.v "
               f"-test.timeout=12m -test.run='^{test}$' >/lab/result 2>&1; "
               "echo $? >/lab/done")
        contact = wait("contact", 30)
        if not re.fullmatch("[0-9a-f]{64}", contact):
            raise RuntimeError("invalid test identity")
        for i in range(4):
            if delegated:
                ip = docker("network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", name)
                prefix = (f"systemd-run --user --collect --quiet --unit={name}-{i} "
                          "-p 'Delegate=cpu memory pids' -p DelegateSubgroup=control "
                          f"-p RuntimeMaxSec=900s -p StandardOutput=truncate:{lab}/{i}.log "
                          f"-p StandardError=inherit \"$HOME/{args.host_dir}/{daemon}\" "
                          f"run --profile {lab}/n{i}")
                suffix = ""
            else:
                host = launch(f"{name}-{i}", False)
                ip = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", host)
                prefix = "umask 077; echo $$ >/lab/pid; exec /lab/bunkerd run --profile /lab/n"
                suffix = " >/lab/start.log 2>&1"
            if not ipaddress.IPv4Address(ip).is_private:
                raise RuntimeError("expected private bridge")
            addr = f"/ip4/{ip}/tcp/{42000+i*1000}"
            commands.append(f"{prefix} --agents --host-agents --network wasm --reach network "
                            f"--listen {addr} --invite {contact} --show-contact{suffix}")
            points.append(f"{start(i)} {addr}")
        print("Four invited hosts started on the internal bridge", flush=True)
        stop(3)
        send("points", "\n".join(points))
        wait("join")
        start(3)
        send("joined", "ok")
        print("Fourth host rejoined, testing enrollment", flush=True)
        if payments:
            payments.test(wait, send)
        elif delegated:
            index = wait("down")
            if index not in ("0", "1", "2", "3"):
                raise RuntimeError("invalid failover target")
            stop(int(index))
            print("Stopped one primary" if website else "Owner offline, stopped one primary", flush=True)
            send("offline", "ok")
            if wait("up") != index:
                raise RuntimeError("wrong recovery target")
            start(int(index))
            send("online", "ok")
            print("Spare took over, testing primary recovery", flush=True)
        if wait("done", 350) != "0":
            raise RuntimeError("fleet test failed")
        if "--- PASS: " + test not in inside("cat", "/lab/result"):
            raise RuntimeError("missing fleet test")
        if delegated:
            for i in range(4):
                vm(f'test -d {lab}/n{i}/places && test -z "$(ls -A {lab}/n{i}/places)"')
            print("All four providers released their placements", flush=True)


def parser(*, websites=False):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", required=True, choices=["restricted", "delegated"])
    parser.add_argument("--image", required=True)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--worker", required=True, type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--build", type=Path)
    if websites:
        source.add_argument("--website", action="store_true",
                            help="pack and deploy a disposable static website instead of the Shift fixture")
    parser.add_argument("--host-dir", default="")
    parser.add_argument("--stage-test-host", action="store_true",
                        help="use a vacant bunker-vm/bunkerd.test slot and its installed worker")
    parser.add_argument("--host-sha256", default="")
    return parser


if __name__ == "__main__":
    fleet(parser(websites=True).parse_args())
