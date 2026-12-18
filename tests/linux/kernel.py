"""Fetch only the two pinned Debian netboot kernels. Never start a VM here."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / ".build" / "linux"
VERSION = "20250803+deb13u8"
LIMIT = 48 * 1024 * 1024
# SHA256SUMS, netboot/debian-installer/<arch>/linux in the same installer release.
SHA256 = {
    "arm64": "0c57da85c644612106cba32d3528151c73b752ad72eb0f20b898f677406e5e65",
    "amd64": "14159c607ad9762133db41e479dafecde1d6a5fe715a8d65d292a3262e4b6bed",
}


def check(path, arch):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > LIMIT:
        raise SystemExit(f"Missing or invalid {arch} kernel. Run tests/linux/kernel.py first.")
    if hashlib.sha256(path.read_bytes()).hexdigest() != SHA256[arch]:
        raise SystemExit(f"Refusing {arch} kernel with unexpected SHA-256")


def kernel(arch, fetch=False):
    if arch not in SHA256:
        raise SystemExit("Expected arm64 or amd64")
    if CACHE.parent.is_symlink() or CACHE.is_symlink():
        raise SystemExit("Unsafe build directory")
    path = CACHE / f"debian-{VERSION}-{arch}"
    if fetch and not path.exists():
        CACHE.mkdir(mode=0o700, parents=True, exist_ok=True)
        url = (
            f"https://deb.debian.org/debian/dists/trixie/main/installer-{arch}/"
            f"{VERSION}/images/netboot/debian-installer/{arch}/linux"
        )
        with tempfile.NamedTemporaryFile(dir=CACHE) as tmp:
            subprocess.run(
                ["/usr/bin/curl", "-q", "--proto", "=https", "--fail", "--silent",
                 "--show-error", "--max-time", "120", "--connect-timeout", "15",
                 "--max-filesize", str(LIMIT), url],
                check=True, stdout=tmp, timeout=130, env={},
            )
            check(Path(tmp.name), arch)
            os.link(tmp.name, path)
    check(path, arch)
    return path


if __name__ == "__main__":
    for architecture in sys.argv[1:] or SHA256:
        result = kernel(architecture, fetch=True)
        print(f"Verified Debian {architecture}, {result.stat().st_size} bytes, SHA-256 {SHA256[architecture]}")
