"""Verify an offline Linux installation in disposable Colima user services."""

import argparse
import configparser
import hashlib
from pathlib import Path
import re
import secrets
import shlex

from fleet import FIXTURE, archive, run, temporary_provider, vm


UNIT = Path(__file__).resolve().parents[2] / "tools/linux/bunker-host.service"


def trusted(path, expected):
    if path.is_symlink() or not path.is_file() or not re.fullmatch("[0-9a-f]{64}", expected):
        raise ValueError(f"expected a regular file and an independent SHA-256 for {path.name}")
    with path.open("rb") as f:
        digest = hashlib.sha256()
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
        if digest.hexdigest() != expected:
            raise ValueError(f"unexpected SHA-256 for {path.name}")


def transient(lab, port):
    # Check the shipped unit with systemd-analyze, then reuse its command in
    # a transient service. Never register or replace a file in a unit path.
    config = configparser.ConfigParser(interpolation=None)
    config.read_string(UNIT.read_text().replace("\\\n", " "))
    service = config["Service"]
    properties = ["UMask", "Delegate", "DelegateSubgroup", "KillMode", "TimeoutStopSec"]
    props = " ".join("-p " + shlex.quote(k + "=" + service[k]) for k in properties)
    command = service["ExecStart"].replace("%h", lab).replace("$$", "$")
    command = command.replace("${BUNKER_LISTEN}", f"/ip4/127.0.0.1/tcp/{port}")
    # The only invitation is to a disposable public key generated in the VM.
    argv = shlex.split(command)
    if argv[-1] != "--invite=${BUNKER_DEPLOYER_KEY}" or argv[0] != "/bin/sh":
        raise ValueError("review the updated service arguments before running the fixture")
    command = shlex.join(argv[:-1]) + ' "--invite=$BUNKER_DEPLOYER_KEY"'
    return props, command


def wait_for_exit(unit, log, seconds):
    # Colima may expose only the private user manager socket. A collected
    # unit disappears immediately, so check both its state and its own log.
    return f"""
for i in $(seq 1 {seconds * 2}); do
    state=$(systemctl --user show {unit} -p ActiveState --value)
    case "$state" in
        inactive|failed) break ;;
    esac
    sleep 0.5
done
case "$state" in
    inactive|failed) ;;
    *) echo 'Timed out waiting for the transient service to exit' >&2; exit 1 ;;
esac
test -s {log}
"""


def exercise(args, test_binary=None):
    installer = args.release / "bunker-install"
    bundle = args.release / "bundle.tar"
    trusted(installer, args.installer_sha256)
    trusted(bundle, args.sha256)
    files = [("installer", installer, 0o500), ("bundle.tar", bundle, 0o400),
             ("provider.template", UNIT, 0o400)]
    if args.owner_test:
        trusted(args.owner_test, args.owner_test_sha256)
        files.append(("cli.test", args.owner_test, 0o500))
        files.extend((name, args.build / Path(name).name, 0o400) for name in FIXTURE)
    payload = archive(files)
    name = "bns-" + secrets.token_hex(8)
    lab = vm("test \"$(id -u)\" -ne 0\nmktemp -d /tmp/bns.XXXXXXXX")
    if not re.fullmatch(r"/tmp/bns\.[A-Za-z0-9]{8}", lab):
        raise RuntimeError("expected a disposable user directory")
    host = name + "-host.service"
    owner = name + "-owner.service"
    units = []
    try:
        for unit in (host, owner):
            if vm(f"systemctl --user show {unit} -p LoadState --value") != "not-found":
                raise RuntimeError("unexpected existing unit")
            units.append(unit)
        vm(f"mkdir {lab}/build {lab}/.config {lab}/runtime")
        # Send only the individually selected files over stdin. No VM mounts.
        run(["colima", "ssh", "--", "tar", "xf", "-", "-C", lab], data=payload, timeout=120)
        props, command = transient(lab, 30000 + secrets.randbelow(20000))
        if test_binary:
            command = command.replace(lab + "/.local/bunker/current/bunkerd", test_binary)
        test_check = f"{args.owner_test_sha256}  cli.test" if args.owner_test else ""
        setup = f"""cd {lab}
export HOME={lab} TMPDIR={lab}
bin={lab}/.local/bunker/current
"""
        print(vm(setup + f"""
sha256sum -c - <<'CHECKSUMS'
{args.installer_sha256}  installer
{args.sha256}  bundle.tar
{test_check}
CHECKSUMS
./installer install --bundle bundle.tar --sha256 {args.sha256}
./installer status --sha256 {args.sha256}
{f'cmp "$bin/bunkerd" {test_binary} && cmp "$bin/bunker-worker" {test_binary.rsplit("/", 1)[0]}/bunker-worker || exit 1' if test_binary else ''}
ln -s .local/bunker/current/bunker bunker
sed 's|%h|{lab}|g' provider.template > {host}
# Give the offline verifier its own runtime directory and no session bus.
env -i HOME="$HOME" TMPDIR="$HOME" PATH=/usr/bin:/bin XDG_RUNTIME_DIR="$HOME/runtime" \
    SYSTEMD_UNIT_PATH="$HOME:/usr/lib/systemd/user:/lib/systemd/user" \
    systemd-analyze --user verify "$HOME/{host}"
echo 'User unit verified in the disposable home'
cat > launch.sh <<'START'
set -eu
key=$(openssl genpkey -algorithm Ed25519 | openssl pkey -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \\n')
test "${{#key}}" -eq 64
export BUNKER_DEPLOYER_KEY="$key"
exec {command}
START
cat > record-exit.sh <<'RECORD'
set -u
if "$@"; then result=0; else result=$?; fi
printf 'fixture-exit=%s\\n' "$result"
exit "$result"
RECORD
"""), flush=True)
        runner = (f"systemd-run --user --collect --quiet {props} -p StandardError=inherit "
                  f"--working-directory={lab} ")
        clean_env = f"/usr/bin/env -i HOME={lab} TMPDIR={lab} PATH=/usr/bin:/bin"
        recorder = f"{clean_env} /bin/sh {lab}/record-exit.sh"
        if args.expected_restriction:
            print(vm(setup + f"""
{runner} --unit={host} -p RuntimeMaxSec=20s -p StandardOutput=truncate:{lab}/host.log \
    {recorder} /bin/sh {lab}/launch.sh
{wait_for_exit(host, "host.log", 30)}
if ! grep -Eq '^fixture-exit=[1-9][0-9]*$' host.log; then
    echo 'Expected this fresh executable path to be denied user namespaces' >&2
    exit 1
fi
if ! grep -Fx '{{"namespaces":false,"apparmor":true,"delegated":true,"worker":true}}' host.log; then
    grep '^{{"namespaces":' host.log >&2 || true
    echo 'Expected only the AppArmor namespace probe to fail' >&2
    exit 1
fi
if grep -Eq '"msg":"(contact|ready)"' host.log || test -e "$HOME/.bunker-provider"; then
    echo 'The provider started despite a failed probe' >&2
    exit 1
fi
echo 'Fresh daemon path denied user namespaces. No provider profile or readiness event.'
""", timeout=80), flush=True)
            return
        print(vm(setup + f"""
{runner} --unit={host} -p RuntimeMaxSec=90s -p StandardOutput=truncate:{lab}/host.log \
    {clean_env} /bin/sh {lab}/launch.sh
for i in $(seq 1 80); do
    if test -f host.log && grep -q '"msg":"ready"' host.log; then break; fi
    systemctl --user is-active --quiet {host} || break
    sleep 0.25
done
if ! grep -q '"msg":"ready"' host.log; then
    grep '^{{"namespaces":' host.log >&2 || true
    echo 'Provider did not become ready. Check namespace policy for the new path and cgroup delegation.' >&2
    exit 1
fi
grep '^{{"namespaces":true,.*"delegated":true,"worker":true}}' host.log
grep -q '"msg":"contact"' host.log
./bunker --node "$HOME/.bunker-provider" --json daemon status | grep -Eq '"daemon":[[:space:]]*"on"'
./bunker --node "$HOME/.bunker-provider" --json doctor > diagnostics
for check in Sandbox Worker Limits; do
    grep -A1 -F '"name": "'"$check"'"' diagnostics | grep -q '"ok": true'
done
systemctl --user stop {host}
./bunker --node "$HOME/.bunker-provider" --json daemon status | grep -Eq '"daemon":[[:space:]]*"off"'
echo 'Loopback provider ready, diagnostics passed, service stopped'
""", timeout=90), flush=True)
        if args.owner_test:
            service = f"BUNKER_TEST_LINUX_SERVICE={test_binary}" if test_binary else ""
            print(vm(setup + f"""
{runner} --unit={owner} -p RuntimeMaxSec=300s -p StandardOutput=truncate:{lab}/test.log \
     {recorder} /usr/bin/env BUNKER_TEST_LINUX_DEPLOY=delegated BUNKER_TEST_LINUX_LAB={lab} {service} \
     {lab}/cli.test -test.v -test.timeout=4m -test.run '^TestDockerLinuxOwnerDeploy$'
{wait_for_exit(owner, "test.log", 300)}
if ! grep -Fxq 'fixture-exit=0' test.log; then
    grep -E 'linux_deploy_docker_linux_test.go:[0-9]+:|^--- FAIL:' test.log >&2 || true
    exit 1
fi
grep '^--- PASS: TestDockerLinuxOwnerDeploy ' test.log
""", timeout=330), flush=True)
    finally:
        # A collected transient unit may already have vanished. Refuse to
        # remove any files until every unit we started is known to be down.
        cleanup = []
        for unit in units:
            cleanup.append(f"systemctl --user stop {unit} 2>/dev/null || true")
            cleanup.append(f"state=$(systemctl --user show {unit} -p ActiveState --value)")
            cleanup.append('case "$state" in inactive|failed) ;; *) exit 1 ;; esac')
        vm("\n".join(cleanup + [f"rm -r -- {lab}"]), timeout=100)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", required=True, type=Path)
    parser.add_argument("--installer-sha256", required=True)
    parser.add_argument("--sha256", required=True, help="trusted bundle SHA-256")
    parser.add_argument("--expected-restriction", action="store_true",
                        help="require AppArmor namespace refusal before provider startup")
    parser.add_argument("--test-host-sha256",
                        help="stage the matching daemon in the VM's vacant delegated test slot")
    parser.add_argument("--owner-test", type=Path)
    parser.add_argument("--owner-test-sha256")
    parser.add_argument("--build", type=Path, help="reviewed shift fixture")
    args = parser.parse_args()
    extra = (args.owner_test, args.owner_test_sha256, args.build)
    if any(extra) and not all(extra):
        parser.error("supply --owner-test, --owner-test-sha256 and --build together")
    if args.expected_restriction and args.owner_test:
        parser.error("owner deployment requires an allowed daemon path")
    if args.test_host_sha256:
        if args.expected_restriction:
            parser.error("the delegated test slot requires an allowed daemon path")
        host = argparse.Namespace(mode="delegated", bin=args.release / "bin",
                                  host_dir="", host_sha256=args.test_host_sha256)
        with temporary_provider(host):
            path = vm('cd "$HOME/bunker-vm" && pwd -P') + "/bunkerd.test"
            if not re.fullmatch(r"/home/[a-zA-Z0-9._-]+/bunker-vm/bunkerd[.]test", path):
                raise RuntimeError("unexpected test directory")
            exercise(args, path)
    else:
        exercise(args)


if __name__ == "__main__":
    main()
