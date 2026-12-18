"""Require the daemon to decline unsupported imports without publishing a component."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from package_smoke import check_local_build, require
from wasm_setup import stop_node


CASES = {
    "javascript": b'import value from "sample";\nexport function handle(r, i, o) {return 0;}\n',
    "python": b'import math\ndef handle(route, data, reply):\n    return 0\n',
    "go": b'package main\nimport _ "fmt"\nfunc handle(r,i,o []byte) int { return 0 }\n',
}


def exercise(bundle):
    check_local_build(bundle)
    cli = bundle / "Contents/Resources/bin/bunker"
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as directory:
        profile = Path(directory) / "node"
        try:
            for language, source in CASES.items():
                dest = Path(directory) / language
                run = subprocess.run(
                    [cli, "--node", profile, "wasm", "build", "-", "--public", "--language", language, "--out", dest,
                     "--route", "upper", "--expect", "", "--sha256", hashlib.sha256(source).hexdigest()],
                    input=source, cwd=directory, env={}, capture_output=True, timeout=100)
                require(run.returncode != 0 and not run.stdout and run.stderr.strip() == b"wasm_create_compile"
                        and {entry.name for entry in dest.iterdir()} == {"request.json"},
                        f"{language} did not reject the unsupported import at the required stage")
                print("PASS", language, "unsupported import refused before publishing a component", flush=True)
        finally:
            stop_node(cli.parent, profile)


if __name__ == "__main__":
    require(len(sys.argv) == 2, "Supply the local Mac app")
    os.umask(0o077)
    exercise(Path(sys.argv[1]).absolute())
