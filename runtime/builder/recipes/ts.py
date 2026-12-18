"""Assemble the dependency-free local-ts-v1 compiler in the offline Mac VM."""
import base64
import hashlib
import io
import os
from pathlib import Path
import stat
import tarfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CACHE = ROOT / ".build/mac-wasm"
BUN_ARCHIVE = "bun-linux-aarch64-musl-1.2.22.tgz"
# @oven/bun-linux-aarch64-musl@1.2.22 npm dist.integrity
BUN_INTEGRITY = "Dc4/CsUgufxIwQKo8vVFtUvNSZIqVgogj7cg8GIXdNsanO/vckv8qspyLHuQB5E2Nye4nXorD76ixKuwkPTAMw=="
BUN_SHA256 = "2934fa95fabbe9a34e2f1a84af3533c10d4355bbcf1e2bf34d01d57132a485ba"
# Locked by the workspace's pnpm-lock.yaml. Only this one compiler file
# from TypeScript is executable in the VM. No package installation there.
TS_SHA256 = "569177652966bd528c319171c7dd22860dbf72bde116cbc4f644f1d02bb12e39"
LICENSE_SHA256 = "a7d00bfd54525bc694b6e32f64c7ebcf5e6b7ae3657be5cc12767bce74654a47"


def read(path, limit, pin=None):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o022 or not 0 < info.st_size <= limit):
        raise ValueError(f"Unsafe TypeScript builder input {path.name}")
    data = path.read_bytes()
    if len(data) != info.st_size or (pin and hashlib.sha256(data).hexdigest() != pin):
        raise ValueError(f"Unexpected TypeScript builder input {path.name}")
    return data


def bun():
    archive = read(CACHE / BUN_ARCHIVE, 38 << 20)
    if hashlib.sha512(archive).digest() != base64.b64decode(BUN_INTEGRITY, validate=True):
        raise ValueError("Unexpected Bun package digest")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tgz:
        info = tgz.getmember("package/bin/bun")
        if not info.isfile() or info.size != 92181376:
            raise ValueError("Invalid Bun ELF member")
        binary = tgz.extractfile(info).read()
    if hashlib.sha256(binary).hexdigest() != BUN_SHA256:
        raise ValueError("Unexpected Bun executable digest")
    return binary


def files():
    package = ROOT / "node_modules/typescript"
    yield "bun", 0o100555, bun()
    yield "ts/typescript.js", 0o100444, read(package / "lib/typescript.js", 10 << 20, TS_SHA256)
    yield "ts/LICENSE.txt", 0o100444, read(package / "LICENSE.txt", 32 << 10, LICENSE_SHA256)
    for name in ("api.d.ts", "compile.cjs", "lower.cjs", "runtime.h"):
        yield "ts/" + name, 0o100444, read(HERE / ("ts-" + name), 32 << 10)
