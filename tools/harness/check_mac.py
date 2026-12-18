"""Focused local integration for the Mac harness. No actual model session is opened."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/desktop"))
from package_smoke import check_local_build, require
import package_mac
import headless_owner
from wasm_setup import stop_node


def public_file(path, limit):
    info = path.lstat()
    require(path.resolve() == path and stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and info.st_nlink == 1 and not info.st_mode & 0o7133 and 0 < info.st_size <= limit,
            "Expected one local test artifact")
    return path.read_bytes()


def prepare_harness(work, payload, actor, language, source):
    """Keep both substitutes out of the shipped code and pin this one fixture."""
    require(work.parent == Path("/private/tmp") and work.name.startswith("bunker-package-")
            and work.resolve(strict=True) == work, "Unsafe fixture")
    overlay = work / "consent.json"
    overlay.write_text(json.dumps({"Replace": {
        str(ROOT / "node/cmd/bunkerd/harness_consent_darwin.go"):
            str(ROOT / "tools/harness/testdata/consent.go"),
    }}))
    run = package_mac.run

    def compile_daemon(*args, **kwargs):
        require(args[:2] == ("go", "build") and args[-1] == "./cmd/bunkerd", "Unexpected test build")
        flags = (f" -X main.fixtureNode={work}/node -X main.fixtureActor={actor} "
                 f"-X main.fixtureLanguage={language} -X main.fixtureSource={hashlib.sha256(source).hexdigest()}")
        return run(*args[:2], f"-overlay={overlay}",
                   *(v + flags if str(v).startswith("-ldflags=") else v for v in args[2:]), **kwargs)

    vault = work / "node.harness" / actor / "owner/owner.vault"
    with patch.object(package_mac, "run", compile_daemon):
        native = headless_owner.prepare(work, payload, vault)
    binary = (native / "bunkerd").read_bytes()
    require(str(work / "node").encode() in binary and b"CFUserNotificationDisplayAlert" not in binary,
            "The daemon must use the windowless fixture")
    return native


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
    actor = "claude-code" if language in ("typescript", "python") else "codex"
    if existing is not None:
        build = work / "node.harness" / actor / "a1234567abcdef01/build"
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
    native = prepare_harness(work, payload, actor, language, data)
    try:
        subprocess.run(["go", "test", "-mod=readonly", "-count=1", "-tags=builder_vm,harness_fixture",
                        "-run", "^TestMac(HarnessRecipes|CodingAgent)$", "-v", "./cmd/bunker"], cwd=ROOT / "node",
                       env={**os.environ, "GOPROXY": "off", "GOTOOLCHAIN": "local", "GOWORK": "off",
                            "BUNKER_FIXTURE_WORK": str(work), "BUNKER_FIXTURE_BIN": str(native),
                            "BUNKER_FIXTURE_RECIPE": language},
                       check=True, timeout=410)
        expected = {"consent-deploy", "consent-stop"}
        if existing is None:
            expected.add("consent-build")
        require({path.name for path in work.glob("consent-*")} == expected, "Unexpected consent count")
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
