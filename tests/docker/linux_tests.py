"""Run both Linux command unit suites with a closed set of public fixtures."""

import argparse
import hashlib
from pathlib import Path
import re
import tomllib

from fleet import FIXTURE, archive, docker


ROOT = Path(__file__).resolve().parents[2]
LOCK = "tests/fixtures/build/paper-index/Cargo.lock"
LOCK_HASH = "5f5d93beda776ef19f6fb2de00ea35e20a6a9decceed1f47e74b18617dc2e04b"
SOURCES = (
    "paper-index.yaml", "agent.wit", "rust-toolchain.toml",
    "sdk/c/examples/transform.c", "sdk/rust/local-agent/agent.rs",
    "sdk/typescript/local-agent/agent.ts", "sdk/javascript/local-agent/agent.js",
    "sdk/python/local-agent/agent.py", "sdk/go/local-agent/agent.go",
    "sdk/rust/Cargo.toml", "sdk/rust/src/lib.rs", "sdk/rust/tests/contract.rs",
    "sdk/rust/paper-index/Cargo.toml", "sdk/rust/paper-index/src/index.rs",
    "sdk/rust/paper-index/src/lib.rs", LOCK, "tests/fixtures/build/paper-index/Cargo.toml",
    "tests/fixtures/control-status.hex", "tests/fixtures/control-status.json",
    "tests/fixtures/plan.json", "tests/fixtures/wasm-release-v3.hex",
    "tests/fixtures/papers.json", "tests/fixtures/papers.tsv",
)


def payload(args):
    files = [("cli.test", args.cli_test, 0o500), ("daemon.test", args.daemon_test, 0o500)]
    for name in ("bunker", "bunkerd", "bunker-authority", "bunker-worker"):
        files.append(("bin/" + name, args.release / "bin" / name, 0o500))
    files.extend((name, args.build / Path(name).name, 0o400) for name in FIXTURE)
    files.extend((name, ROOT / name, 0o400) for name in SOURCES)
    # Include only the reviewed archives. Never mount or copy the Cargo home.
    lock = (ROOT / LOCK).read_bytes()
    if hashlib.sha256(lock).hexdigest() != LOCK_HASH:
        raise ValueError("review the changed paper fixture lock first")
    for package in tomllib.loads(lock.decode())["package"]:
        if "source" not in package:
            continue
        name = f'{package["name"]}-{package["version"]}.crate'
        path = args.crate_cache / name
        if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != package["checksum"]:
            raise ValueError("missing or changed locked archive " + name)
        files.append(("cache/" + name, path, 0o400))
    return archive(files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="cached native Linux image ID")
    for option in ("release", "cli-test", "daemon-test", "build", "crate-cache"):
        parser.add_argument("--" + option, required=True, type=Path)
    args = parser.parse_args()
    if not re.fullmatch("sha256:[0-9a-f]{64}", args.image):
        parser.error("supply the cached image SHA-256")
    script = r"""
umask 077
mkdir -p node/cmd/bunker node/cmd/bunkerd
tar xf -
export BUNKER_TEST_CLI=/lab/bin/bunker BUNKER_TEST_LINUX_DEPLOY=restricted
export BUNKER_TEST_CRATE_CACHE=/lab/cache
(cd node/cmd/bunker && /lab/cli.test -test.timeout=4m -test.v)
(cd node/cmd/bunkerd && /lab/daemon.test -test.timeout=4m -test.v)
echo 'Both command suites completed'
"""
    result = docker("run", "--rm", "-i", "--pull", "never", "--network", "none",
                    "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                    "--tmpfs", "/tmp:exec,nosuid,nodev,mode=1777,size=256m",
                    "--tmpfs", "/lab:exec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size=600m",
                    "--user", "1000:1000", "--memory", "1g", "--pids-limit", "192",
                    "-w", "/lab", "-e", "HOME=/lab", "-e", "TMPDIR=/lab",
                    args.image, "sh", "-ec", script, data=payload(args), timeout=510, check=False)
    lines = result.splitlines()
    for line in lines:
        if line.startswith(("--- FAIL: ", "--- SKIP: ", "panic: ")):
            print(line[:200])
    passed = sum(line.startswith("--- PASS: ") for line in lines)
    print(f"{passed} top-level tests passed")
    if not result.endswith("Both command suites completed") or lines.count("PASS") != 2:
        raise RuntimeError("Linux command tests did not complete successfully")
    for name in ("TestDockerLinuxLifecycle", "TestLinuxProjectCLI", "TestPaperControlSession",
                 "TestAgentOnNodes", "TestPaidPlacementStopsOffline"):
        if "--- PASS: " + name + " " not in result:
            raise RuntimeError("missing Linux test " + name)


if __name__ == "__main__":
    main()
