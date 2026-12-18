"""Cache only the approved Linux musl standard libraries and libc header source."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / ".build" / "linux" / "worker"
TARGETS = {"arm64": "aarch64-unknown-linux-musl", "amd64": "x86_64-unknown-linux-musl"}
RUST = "1.93.0"
MUSL = "musl-1.2.5.tar.gz"
FLOOR = 1536 << 20

# rust-std values come from the Rust 1.93.0 rustup channel manifest.
# Buildroot 2025.02 records the signed musl release hash in package/musl/musl.hash.
PINS = {
    MUSL: "a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4",
    "rust-std-1.93.0-aarch64-unknown-linux-musl.tar.xz":
        "bab885a87da586040064064bd1c314d707164d8dc0fefee39d59be7f15ce6f7d",
    "rust-std-1.93.0-x86_64-unknown-linux-musl.tar.xz":
        "874658d2ced1ed2b9bf66c148b78a2e10cad475d0a4db32e68a08900905b89b8",
}


def workspace():
    for path in (ROOT / ".build", ROOT / ".build" / "linux", WORK):
        if path.is_symlink():
            raise SystemExit("Unsafe build directory")
        path.mkdir(mode=0o700, exist_ok=True)
        info = path.stat()
        if not path.is_dir() or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise SystemExit("Unexpected build directory owner or permissions")
    if WORK.stat().st_mode & 0o7777 != 0o700:
        raise SystemExit("Expected owner-only worker directory")


def require_space(budget):
    if shutil.disk_usage(WORK).free < FLOOR + budget:
        raise SystemExit("Insufficient free space above the 1.5 GiB reserve")


def verify(path, name):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 48 << 20:
        raise SystemExit(f"Missing or invalid archive for {name}")
    if hashlib.sha256(path.read_bytes()).hexdigest() != PINS[name]:
        raise SystemExit(f"Incorrect SHA-256 for {name}")
    return path


def fetch(name):
    limit = 48 << 20
    require_space(limit)
    dest = WORK / name
    if not dest.exists():
        base = ("https://musl.libc.org/releases/" if name == MUSL else
                "https://static.rust-lang.org/dist/2026-01-22/")
        with tempfile.NamedTemporaryFile(dir=WORK) as tmp:
            subprocess.run(
                ["/usr/bin/curl", "-q", "--proto", "=https", "--fail", "--silent",
                 "--show-error", "--max-time", "120", "--connect-timeout", "15",
                 "--max-filesize", str(limit), base + name],
                stdout=tmp, timeout=130, check=True, env={},
            )
            verify(Path(tmp.name), name)
            os.link(tmp.name, dest)
    verify(dest, name)
    print(f"Verified {name}, {dest.stat().st_size} bytes", flush=True)


if __name__ == "__main__":
    workspace()
    for archive in PINS:
        fetch(archive)
