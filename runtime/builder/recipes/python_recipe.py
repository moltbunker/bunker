"""Fetch and verify the CPython parser for the offline ARM64 compiler VM."""
import base64
import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile

if __package__:
    from . import musl
else:
    import musl

LIMIT = 24 << 20
VERSION = "3.12.16-r0"
PIN = "d21dd05b578d14c84a735d66d8623e9454bdc18a1b3841815b37948ce3e2aa92"
ARCHIVE = musl.CACHE / f"python3-{VERSION}.apk"


def fetch():
    for folder in (musl.CACHE.parent, musl.CACHE):
        info = folder.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022):
            raise ValueError("Unsafe Mac build cache")
    key, index, _, extra = musl.verify(musl.get(musl.ALPINE + "APKINDEX.tar.gz", 4 << 20), None)
    if extra:
        raise ValueError("Unexpected Alpine index payload")
    for record in index.extractfile("APKINDEX").read().decode().split("\n\n"):
        fields = dict(line.split(":", 1) for line in record.splitlines() if ":" in line)
        if fields.get("P") != "python3":
            continue
        version = fields["V"]
        if fields["A"] != "aarch64" or version != VERSION:
            raise ValueError("Unexpected Python package")
        filename = f"python3-{version}.apk"
        print("Verifying", filename, flush=True)
        raw = musl.get(musl.ALPINE + filename, LIMIT)
        _, info, metadata, payload = musl.verify(raw, key)
        hash_field = "Q1" + base64.b64encode(hashlib.sha1(metadata).digest()).decode()
        values = info.extractfile(".PKGINFO").read().decode().splitlines()
        if (musl.digest(raw) != PIN or fields["C"] != hash_field or int(fields["S"]) != len(raw) or
                "pkgname = python3" not in values or f"pkgver = {version}" not in values or
                "arch = aarch64" not in values or f"datahash = {musl.digest(payload)}" not in values):
            raise ValueError("Python package integrity check failed")
        path = musl.CACHE / filename
        with tempfile.NamedTemporaryFile(dir=musl.CACHE) as tmp:
            tmp.write(raw)
            tmp.flush()
            if not path.exists():
                os.link(tmp.name, path)
            elif path.is_symlink() or path.read_bytes() != raw:
                raise ValueError("Existing Python package mismatch")
        print("Verified", filename, musl.digest(raw), flush=True)
        return
    raise ValueError("Missing Alpine Python package")


def read(path, limit):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or info.st_mode & 0o022 or not 0 < info.st_size <= limit):
        raise ValueError(f"Unsafe Python builder input {path.name}")
    raw = path.read_bytes()
    if len(raw) != info.st_size:
        raise ValueError(f"Unexpected Python builder input {path.name}")
    return raw


def files():
    """Include just the pinned frontend, startup files and compiler sources."""
    raw = read(ARCHIVE, LIMIT)
    if musl.digest(raw) != PIN:
        raise ValueError("Unreviewed Python package")
    _, body = musl.member(raw, 16384)
    _, data = musl.member(body, 1 << 20)
    tar, extra = musl.member(data, 96 << 20)
    if extra:
        raise ValueError("Unexpected Python payload")
    for path in ("usr/bin/python3.12", "usr/lib/libpython3.12.so.1.0",
                 "usr/lib/python3.12/LICENSE.txt", "usr/lib/python3.12/os.py",
                 "usr/lib/python3.12/encodings/__init__.py",
                 "usr/lib/python3.12/encodings/aliases.py",
                 "usr/lib/python3.12/encodings/ascii.py",
                 "usr/lib/python3.12/encodings/utf_8.py"):
        member = tar.getmember(path)
        if not member.isfile():
            raise ValueError(f"Invalid Python member {path}")
        mode = 0o100555 if path.startswith(("usr/bin/", "usr/lib/lib")) else 0o100444
        yield path, mode, tar.extractfile(member).read()
    for name in ("compile.py", "runtime.h"):
        yield "py/" + name, 0o100444, read(Path(__file__).with_name("py-" + name), 32 << 10)


if __name__ == "__main__":
    if sys.argv[1:] != ["--fetch"]:
        raise SystemExit("Pass --fetch to populate the local Mac toolchain cache")
    fetch()
