"""Exercise two local Linux bundles without mounts, network, or a root process."""

import argparse
import hashlib
from pathlib import Path
import re

from fleet import archive, docker, FIXTURE


def checksum(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="cached Alpine or Debian image ID")
    parser.add_argument("--package-only", action="store_true",
                        help="check the installer only, without CLI or daemon execution")
    parser.add_argument("--daemon-test", type=Path,
                        help="also run daemon placement, clone and paid expiry tests")
    for option in ("previous", "release", "cli-test", "build"):
        parser.add_argument("--" + option, required=option in ("previous", "release"), type=Path)
    args = parser.parse_args()
    if not re.fullmatch("sha256:[0-9a-f]{64}", args.image):
        parser.error("supply the cached image SHA-256")
    previous, current = args.previous / "bundle.tar", args.release / "bundle.tar"
    files = [("installer", args.release / "bunker-install", 0o500),
             ("previous.tar", previous, 0o400),
             ("current.tar", current, 0o400)]
    if args.daemon_test:
        if args.package_only:
            parser.error("--daemon-test requires the full Linux test")
        files.append(("daemon.test", args.daemon_test, 0o500))
    if not args.package_only:
        if not args.cli_test or not args.build:
            parser.error("supply --cli-test and --build for the full Linux test")
        files.append(("cli.test", args.cli_test, 0o500))
        files.extend((name, args.build / Path(name).name, 0o400) for name in FIXTURE)
    data = archive(files)
    # Never derive trust from the tar header. The expected digests come
    # separately from the two locally built artifacts selected by the test.
    script = r"""
umask 077
mkdir build
tar xf -
refuse() {
    if "$@" >/dev/null 2>&1; then
        echo "operation should have been rejected" >&2
        exit 1
    fi
}
current=/lab/.local/bunker/current
refuse ./installer install --bundle previous.tar --sha256 "$NEW"
test ! -L "$current"
./installer install --bundle previous.tar --sha256 "$OLD"
./installer status --sha256 "$OLD"
ln -s "$current/bunker" bunker
restart_profile() {
    if test "$PACKAGE_ONLY" = 0; then
        ./bunker daemon start --node /lab/update
        ./bunker daemon stop --node /lab/update
    fi
}
restart_profile
./installer install --bundle current.tar --sha256 "$NEW"
./installer install --bundle current.tar --sha256 "$NEW"
refuse ./installer install --bundle previous.tar --sha256 "$OLD"
./installer status --sha256 "$NEW"
if test "$PACKAGE_ONLY" = 0; then
    ./bunker daemon start --node /lab/update
    ./bunker doctor --node /lab/update --json --export /lab/report.json >doctor.json
    grep -q '"Limits"' doctor.json
    grep -q '"Limits"' report.json
    ./bunker daemon stop --node /lab/update
    refuse "$current/bunkerd" sandbox --require-host
    "$current/bunkerd" sandbox | grep -q '"delegated":false,"worker":true'
fi
./installer rollback --sha256 "$OLD"
./installer status --sha256 "$OLD"
restart_profile
./installer install --bundle current.tar --sha256 "$NEW"
if test "$PACKAGE_ONLY" = 0; then
    export BUNKER_TEST_CLI="$current/bunker" BUNKER_TEST_LINUX_DEPLOY=restricted
    ./cli.test -test.v -test.timeout=3m -test.run '^(TestDockerLinuxOwnerDeploy|TestDockerLinuxLifecycle|TestRetryAgentRead|TestHelpHasWorkingExamples|TestHelpIsPlainWithoutColour|TestOlderFormsKeepTheirNames|TestHosting.*|TestHostList.*|TestMonitor.*|TestLinux(NodeLease|PinnedTool|Checks.*|BuildReview|ResumeChecksOriginalAndProofs|OwnerNeedsTerminal|Project.*))$'
fi
if test -x ./daemon.test; then
    ./daemon.test -test.v -test.timeout=3m -test.run '^(TestClone.*|TestPaid.*|TestAgent(PrepareRepeatsAndPorts|EnrollSignatures|ReloadAfterCrashAndDamage|Expiry|HistoryOfOwnerChanges|OnNodes)|TestStopEndsDelivery|TestStopBeforeResume|TestSignatureAfterTheOfferEnded)$'
fi
chmod 0700 "$current/bunkerd"
printf x >>"$current/bunkerd"
chmod 0500 "$current/bunkerd"
refuse ./installer status
if test "$PACKAGE_ONLY" = 0; then
    refuse ./bunker daemon start --node /lab/bad
    test ! -e /lab/bad
else
    echo 'Installer only. CLI and daemon tests skipped.'
fi
echo 'Linux installation, upgrade, rollback and tamper checks passed'
"""
    result = docker("run", "--rm", "-i", "--pull", "never", "--network", "none",
                    "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                    "--tmpfs", "/lab:exec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size=768m",
                    "--user", "1000:1000", "--memory", "1g", "--pids-limit", "160", "-w", "/lab",
                    "-e", "HOME=/lab", "-e", "TMPDIR=/lab", "-e", "OLD=" + checksum(previous),
                    "-e", "NEW=" + checksum(current), "-e", f"PACKAGE_ONLY={int(args.package_only)}",
                    args.image, "sh", "-ec", script,
                    data=data, timeout=410 if args.daemon_test else 220, check=False)
    print(result, flush=True)
    if not result.endswith("Linux installation, upgrade, rollback and tamper checks passed"):
        raise RuntimeError("installation test did not complete")
    if args.package_only:
        return
    required = ["TestDockerLinuxOwnerDeploy", "TestDockerLinuxLifecycle", "TestMonitorWindow"]
    if args.daemon_test:
        required.extend(["TestCloneFetchesPiecesAsTransfers", "TestCloneProblemFromExit",
                         "TestAgentOnNodes", "TestPaidPlacementStopsOffline"])
    for name in required:
        if "--- PASS: " + name not in result:
            raise RuntimeError("integration test missing: " + name)


if __name__ == "__main__":
    main()
