"""Prepare pinned Cargo, rustc and Wasm inputs for an offline ARM64 VM."""
import hashlib
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[3]
CACHE = ROOT / ".build/mac-wasm"
HOST = "aarch64-unknown-linux-musl"
TARGET = "wasm32-unknown-unknown"
DIST = "https://static.rust-lang.org/dist/2026-01-22/"

# Rust 1.93.0 multirust-channel-manifest.toml xz_hash entries. No
# network-supplied manifest is ever trusted as an update to these pins.
PINS = {
    f"rustc-1.93.0-{HOST}": (
        "5371915850179d910d3eca32cb8f9240c336a1fdc830286242daf4b26227295f", 120 << 20),
    f"cargo-1.93.0-{HOST}": (
        "da3d215cc53cb72e203c25db874e8140b71945d0be1d409045f9e2b32a6e2345", 24 << 20),
    f"rust-std-1.93.0-{TARGET}": (
        "3100cb920ddac646943243f0eddd331128836b9161dd5f7b0a6c76375d39cc5e", 36 << 20),
}
PROJECT = {
    "Cargo.lock": "4d4024b855eaf7a91c3bc674e3960960f34a860ee08d630fc37f0e2ebc651f57",
    "Cargo.toml": "14dcedee29699609e8161bfa44824bcf7ef0a5c52f3ba2f594e589b623329df3",
    "adapter.rs": "2c5c2cd5951537df92ab952633fa1dff35f50fc1a70b94da4c118a89068d4378",
}
# The locked, single-module project has no dependencies, build scripts
# or procedural macros. No host stdlib, native linker or shell is staged.
TOOLS = {
    f"rustc-1.93.0-{HOST}": {
        "rustc/bin/rustc": 72784,
        "rustc/lib/librustc_driver-3c50a34cf0b72048.so": 293073752,
        f"rustc/lib/rustlib/{HOST}/bin/rust-lld": 152098032,
    },
    f"cargo-1.93.0-{HOST}": {"cargo/bin/cargo": 47077424},
    f"rust-std-1.93.0-{TARGET}": {
        f"rust-std-{TARGET}/lib/rustlib/{TARGET}/lib/libcore-81454d7ea88f70f2.rlib": 42831690,
        f"rust-std-{TARGET}/lib/rustlib/{TARGET}/lib/libcompiler_builtins-ee21936341f77078.rlib": 5404286,
    },
}


def check_cache():
    for folder in (CACHE.parent, CACHE):
        info = folder.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022):
            raise ValueError("Unsafe Mac build cache")


def verified(path, name, pins=PINS):
    expected, limit = pins[name]
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or info.st_mode & 0o022 or not 0 < info.st_size <= limit):
        raise ValueError(f"Unsafe Rust archive for {name}")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"Unexpected Rust archive digest for {name}")
    return data


def fetch(pins=PINS):
    check_cache()
    for name, (_, limit) in pins.items():
        path = CACHE / (name + ".tar.xz")
        if not path.exists():
            with tempfile.NamedTemporaryFile(dir=CACHE) as tmp:
                subprocess.run(
                    ["/usr/bin/curl", "-q", "--proto", "=https", "--fail", "--silent",
                     "--show-error", "--max-time", "180", "--connect-timeout", "15",
                     "--max-filesize", str(limit), DIST + path.name],
                    stdout=tmp, timeout=190, check=True, env={},
                )
                verified(Path(tmp.name), name, pins)
                os.link(tmp.name, path)
        verified(path, name, pins)
        print("Verified", path.name, path.stat().st_size, flush=True)


def project_files(project):
    for name, pin in PROJECT.items():
        path = project / name
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or not 0 < info.st_size < 16384:
            raise ValueError(f"Unsafe Rust recipe file {name}")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != pin:
            raise ValueError(f"Review required for changed Rust recipe file {name}")
        yield name, 0o100444, data


def files():
    check_cache()
    yield from project_files(Path(__file__).with_name("rust"))
    for name, tools in TOOLS.items():
        data = verified(CACHE / (name + ".tar.xz"), name)
        pending = {name + "/" + key: size for key, size in tools.items()}
        with tarfile.open(fileobj=io.BytesIO(data), mode="r|xz", bufsize=1 << 20) as tar:
            for entry in tar:
                if entry.name not in pending:
                    continue
                if not entry.isfile() or entry.size != pending.pop(entry.name):
                    raise ValueError(f"Unexpected Rust payload {entry.name}")
                tool = entry.name.split("/", 2)[2]
                mode = 0o100444 if tool.endswith(".rlib") else 0o100555
                yield "rust/" + tool, mode, tar.extractfile(entry).read()
                if not pending:
                    break
            if pending:
                raise ValueError(f"Incomplete Rust archive {name}")


if __name__ == "__main__":
    if sys.argv[1:] != ["--fetch"]:
        raise SystemExit("Pass --fetch to populate the local Mac toolchain cache")
    fetch()
