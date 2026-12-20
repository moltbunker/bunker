"""Run a real private WASM guest in a delegated Colima user service with Docker voters."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from fleet import archive, docker, run, temporary_provider, vm
from storage_fleet import Lab, VOTERS, require, wait_for


class GuestLab(Lab):
    # A Docker client with a read-only health probe. The VM gets the separate
    # owner identity, its own kit and a delegated cgroup for the WASM sandbox.
    health_device = "restore"

    def __init__(self, bundle, image, cleanup, host_sha256):
        self.cleanup = cleanup
        self.daemon = None
        if host_sha256:
            fixture = argparse.Namespace(mode="delegated", bin=bundle / "bin", host_dir=None,
                                         host_sha256=host_sha256)
            cleanup.enter_context(temporary_provider(fixture))
            self.daemon = vm('cd "$HOME/bunker-vm" && pwd -P') + "/bunkerd.test"
            require(re.fullmatch(r"/home/[a-zA-Z0-9._-]+/bunker-vm/bunkerd[.]test", self.daemon),
                    "invalid temporary daemon location")
        super().__init__(bundle, image, cleanup)

    def launch(self, role, image, bundle):
        if role != "client":
            return super().launch(role, image, bundle)
        self.hosts[role] = docker("network", "inspect", "-f",
                                  "{{(index .IPAM.Config 0).Gateway}}", self.network)
        self.lab = vm('test "$(id -u)" -ne 0\nmktemp -d /tmp/bns.XXXXXXXX')
        require(re.fullmatch(r"/tmp/bns[.][a-zA-Z0-9]{8}", self.lab), "invalid VM lab")
        self.unit = self.network + "-guest.service"
        require(vm(f"systemctl --user show {self.unit} -p LoadState --value") == "not-found",
                "unit already present")
        self.cleanup.callback(self.release)
        with TemporaryDirectory() as work:
            folder = Path(work)
            fixture = Path(__file__).resolve().parents[1] / "fixtures/private/build.py"
            subprocess.run([sys.executable, "-B", str(fixture), work], check=True, timeout=60)
            (folder / "token").write_text(self.markers[2])
            files = [(f, bundle / "bin" / f, 0o500)
                     for f in ("bunker", "bunkerd", "bunker-authority", "bunker-worker")]
            files.append(("cli.test", bundle / "cli.test", 0o500))
            files.extend((f, folder / f, 0o600) for f in ("append.wasm", "search.wasm", "token"))
            self.stage(files, self.lab)

    def release(self):
        vm(f"""systemctl --user stop {self.unit} 2>/dev/null || true
state=$(systemctl --user show {self.unit} -p ActiveState --value)
case "$state" in inactive|failed) ;; *) exit 1 ;; esac
rm -r -- {self.lab}
""")

    def stage(self, files, dest):
        run(["colima", "ssh", "--", "tar", "xf", "-", "-C", dest],
            data=archive(files), timeout=120)

    def install_config(self, role, files):
        if role != "client":
            return super().install_config(role, files)
        vm(f"mkdir {self.lab}/conf")
        self.stage(files, self.lab + "/conf")

    def guest(self, name):
        lab = self.lab
        # The Go test never logs the PTY, a credential or a daemon reply.
        out = vm(f"""cd {lab}
export HOME={lab} TMPDIR={lab} BUNKER_TEST_LINUX_DEPLOY=delegated
export BUNKER_TEST_LINUX_LAB={lab} BUNKER_STORAGE_GUEST=1
./cli.test -test.run '^{name}$' -test.v -test.timeout=200s || true
""", timeout=220)
        if f"--- PASS: {name} " not in out or not out.endswith("PASS"):
            hints = re.findall(r"storage_guest_linux_test.go:(\d+):", out)
            raise RuntimeError(f"{name} failed at test lines {hints}")

    def prepare_owner(self):
        self.guest("TestStorageGuestKit")
        self.owner = vm(f"cat {self.lab}/owner")
        require(re.fullmatch("[0-9a-f]{64}", self.owner), "invalid owner fixture")

    def exercise(self):
        for role in VOTERS:
            self.start(role, bootstrap=role == "n1")
        self.health(VOTERS, 0)
        docker("exec", "-d", self.ids["connector"], "sh", "-ec",
               "umask 077; exec /lab/cli.test -test.v -test.timeout=6m "
               "-test.run='^TestStorageConnector$' >/lab/connector.log 2>&1")
        wait_for("connector startup", lambda: self.inside(
            "connector", "sh", "-c", "test -s /lab/live && echo ready", check=False), 15)
        lab = self.lab
        vm(f"""mkdir {lab}/node
cat >{lab}/node/node.toml <<'SETTINGS'
version = 1
[limits]
max_jobs = 1
memory_bytes = 1073741824
storage_bytes = 536870912
SETTINGS
systemd-run --user --collect --quiet --unit={self.unit} \
  -p 'Delegate=cpu memory pids' -p DelegateSubgroup=control -p UMask=0077 \
  -p RuntimeMaxSec=360s -p StandardOutput=truncate:{lab}/daemon.log -p StandardError=inherit \
  --working-directory={lab} --setenv=HOME={lab} --setenv=TMPDIR={lab} \
  {self.daemon or lab + '/bunkerd'} run --profile {lab}/node --storage-config {lab}/conf
""")
        wait_for("delegated owner daemon", lambda: vm(
            f"""grep -q '"msg":"ready"' {lab}/daemon.log && echo ready || true"""), 20)
        print("Delegated owner ready with three Docker voters", flush=True)
        self.guest("TestStorageGuest")
        self.inside("connector", "touch", "/lab/finish")
        wait_for("expected one tool request", lambda: self.inside(
            "connector", "sh", "-c", "grep -q '^PASS$' /lab/connector.log && echo ok",
            check=False), 10)
        self.health(VOTERS, 2)
        print("Verified guest state across two runs, quorum, digest, one tool action and revocation",
              flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--test-host-sha256", help="use the vacant VM test slot with this trusted daemon hash")
    args = parser.parse_args()
    with ExitStack() as cleanup:
        GuestLab(args.bundle, args.image, cleanup, args.test_host_sha256).exercise()
    print("Private guest passed and disposable resources were removed", flush=True)
