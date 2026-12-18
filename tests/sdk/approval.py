"""Mint a disposable approval of the checked-in public plan using anonymous pipes."""

import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time


def main():
    root = Path(__file__).resolve().parents[2]
    cbor = bytes.fromhex((root / "tests/fixtures/plan.cbor.hex").read_text())
    digest = hashlib.sha256(cbor).hexdigest()
    now = int(time.time())
    expires = str(now + 600)
    if len(sys.argv) != 1:
        # The desktop harness may only shorten the lifetime of the fixed
        # reviewed test plan. It cannot supply an arbitrary signing payload.
        if (len(sys.argv) != 5 or sys.argv[1:4] != ["--reviewed-plan", "research", digest]
                or not sys.argv[4].isdecimal() or not now < int(sys.argv[4]) <= now + 300):
            raise SystemExit("invalid test plan")
        expires = sys.argv[4]
    # Node's child process pipes can be socket pairs. The signer requires a
    # true anonymous pipe and must never receive a phrase in argv or env.
    phrase = secrets.token_hex(32).encode("ascii") + b"\n"
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as owner:
        vault = Path(owner) / "owner.vault"

        def sign(action, *args):
            output = subprocess.run(
                [root / "target/debug/bunker-authority", action, vault, *args],
                cwd=owner, env={}, input=phrase, timeout=20, check=True,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            ).stdout
            return output.decode("ascii").strip()

        public = sign("init")
        approval = sign("approve-plan", public, "research", digest, expires)

    # Only public material survives until daemon startup.
    print(json.dumps({"owner": public, "signed": approval, "expires": expires}))


if __name__ == "__main__":
    main()
