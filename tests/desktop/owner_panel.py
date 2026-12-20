"""Check the native signer offscreen with a disposable vault. No Electron."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from package_smoke import ROOT, check_local_build, require
from package_mac import digest, owner_command


def exercise(app, previews):
    check_local_build(app)
    payload = app / "Contents/Resources/bin"
    owner = (payload / "bunker-owner").read_bytes()
    require((ROOT / "docs/brand/moltbot.svg").read_bytes() in owner and
            b"PanelTestApp" not in owner and b"OwnerFixture" not in owner,
            "Unexpected signer artwork or test driver")
    require(all(label + b"\0" in owner for label in (
        b"Review this release", b"Review this activation", b"Continue",
        b"Unlock your owner key", b"Passphrase", b"Sign",
    )), "Rebuild the package with the native owner review and signing panels")
    require(digest(payload / "bunker-owner").encode() in (payload / "bunkerd").read_bytes(),
            "Daemon does not pin this signer")
    with tempfile.TemporaryDirectory(prefix="bunker-panel-", dir="/private/tmp") as tmp:
        work = Path(tmp)
        authority = work / "bunker-authority"
        shutil.copyfile(payload / authority.name, authority)
        authority.chmod(0o700)
        pin = digest(authority)
        require(pin.encode() in owner, "Wrong authority")
        test = work / "panel"
        subprocess.run(owner_command(test, pin, entry=ROOT / "tests/desktop/owner_panel.m"),
                       check=True, timeout=30)
        subprocess.run([test, *previews], cwd=work, check=True, timeout=20)
        result = subprocess.run([test, "--authority"], cwd=work, check=True,
                                capture_output=True, timeout=40)
        pins = result.stdout.splitlines()
        require(len(pins) == 2 and len(pins[0]) == 64 and pins[0] == pins[1],
                "Created and reopened vault identities differ")
        print("PASS signed artwork and daemon pin, disposable vault creation and unlock")


if __name__ == "__main__":
    require(len(sys.argv) in (2, 3), "Supply the local Mac app and optional preview directory")
    os.umask(0o077)
    exercise(Path(sys.argv[1]).absolute(), [Path(p).resolve(strict=True) for p in sys.argv[2:]])
