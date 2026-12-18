"""Focused local integration for the Mac harness. No actual model session is opened."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/desktop"))
from package_smoke import check_local_build, require
from wasm_setup import prepare_input, stop_node


def public_file(path, limit):
    info = path.lstat()
    require(path.resolve() == path and stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and info.st_nlink == 1 and not info.st_mode & 0o7133 and 0 < info.st_size <= limit,
            "Expected one local test artifact")
    return path.read_bytes()


def exercise(bundle, language, work, existing):
    check_local_build(bundle)
    payload = bundle / "Contents/Resources/bin"
    # Check that a tool cannot redirect the packaged launcher to a profile.
    # Valid calls use a disposable node in the integration fixture below.
    for actor in ("claude-code", "codex"):
        run = subprocess.run([payload / "bunker", "harness", "request", "--actor", actor],
                             input=b'{"version":1,"operation":"capabilities","profile":"invalid"}',
                             cwd=work, env={}, capture_output=True, check=True, timeout=12)
        require(json.loads(run.stdout).get("reason") == "invalid_request", "Expected profile refusal")
    suffix = {"rust": "rs", "typescript": "ts", "c": "c", "javascript": "js", "python": "py", "go": "go"}[language]
    source = f"agent.{suffix}"
    if existing is not None:
        build = work / "a1234567abcdef01/build"
        build.mkdir(parents=True, mode=0o700)
        for name, cap in ((source, 65536), ("agent.wasm", 2 << 20), ("receipt.json", 4096)):
            target = build / name
            target.write_bytes(public_file(existing / name, cap))
            target.chmod(0o400)
        data = (build / source).read_bytes()
    else:
        path = ROOT / "sdk" / language / "local-agent" / source
        if language == "c":
            path = ROOT / "sdk/c/examples/transform.c"
        data = public_file(path, 65536)
    (work / "source").write_bytes(data)
    native = prepare_input(work, payload)
    try:
        subprocess.run(["go", "test", "-mod=readonly", "-count=1", "-tags=builder_vm,harness_fixture",
                        "-run", "^TestMac(HarnessRecipes|CodingAgent)$", "-v", "./cmd/bunker"], cwd=ROOT / "node",
                       env={**os.environ, "GOPROXY": "off", "GOTOOLCHAIN": "local", "GOWORK": "off",
                            "BUNKER_FIXTURE_WORK": str(work), "BUNKER_FIXTURE_BIN": str(native),
                            "BUNKER_FIXTURE_RECIPE": language},
                       check=True, timeout=410)
    finally:
        # The test runs its agent on a disposable node and stops both. Make
        # sure that neither the node nor any clone outlives a failed run.
        stop_node(payload, work / "node")


if __name__ == "__main__":
    require(len(sys.argv) in (3, 4) and sys.argv[2] in ("c", "rust", "typescript", "javascript", "python", "go"),
            "Supply the local Mac app, language, and optionally a retained uppercase build directory")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as directory:
        exercise(Path(sys.argv[1]).absolute(), sys.argv[2], Path(directory),
                 Path(sys.argv[3]).absolute() if len(sys.argv) == 4 else None)
