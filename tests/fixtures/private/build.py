"""Package the two local storage test components offline in a disposable folder."""

import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
VALIDATOR = HERE.parents[2] / "target/debug/bunker-validator"


def package(source: Path, validator: Path) -> bytes:
    with tempfile.TemporaryDirectory() as work:
        core = Path(work) / "core.wasm"
        subprocess.run(["wat2wasm", source, "-o", core], check=True, timeout=15)
        data = core.read_bytes()
    # Only feed the public, fixed test programs to the local WIT packer.
    identity = os.urandom(32) + hashlib.sha256(data).digest()
    request = b"BAG1" + identity + len(data).to_bytes(4, "big") + data
    result = subprocess.run(
        [validator, "--stdio"], input=request, stdout=subprocess.PIPE,
        check=True, timeout=30,
    ).stdout
    component = result[104:]
    expected = b"BAK1" + identity + hashlib.sha256(component).digest()
    if not component or result[:104] != expected + len(component).to_bytes(4, "big"):
        raise ValueError("unexpected validator result")
    return component


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--validator", type=Path, default=VALIDATOR)
    args = parser.parse_args()
    args.directory.mkdir(mode=0o700, exist_ok=True)
    for name in ("append", "search"):
        component = package(HERE / f"{name}.wat", args.validator)
        with (args.directory / f"{name}.wasm").open("xb") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write(component)


if __name__ == "__main__":
    main()
