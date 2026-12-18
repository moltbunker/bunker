"""Verify the offline VM's small ARM64 userspace without installing packages."""
import base64
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib

CACHE = Path(__file__).resolve().parents[3] / ".build/mac-wasm"
ALPINE = "https://dl-cdn.alpinelinux.org/alpine/v3.22/main/aarch64/"
KEYS = "https://alpinelinux.org/keys/"
PUBLIC_KEY = "alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub"
KEY_DIGEST = "d11f6b21c61b4274e182eb888883a8ba8acdbf820dcc7a6d82a7d9fc2fd2836d"
LIMITS = {"musl": 2 << 20, "libgcc": 1 << 20, "libstdc++": 4 << 20}
PACKAGES = {
    "musl-1.2.5-r13.apk": (
        "d616c430bcbe0bf452b7f6ea2669f2cad14e85644a7599f4f495115d021742ef",
        "lib/ld-musl-aarch64.so.1", ("ld-musl-aarch64.so.1", "libc.musl-aarch64.so.1")),
    "libgcc-14.2.0-r6.apk": (
        "ba1835eec3ad8a120efd3d5020e561d53553a0513763a08f509e3ce6d4baa9ca",
        "usr/lib/libgcc_s.so.1", ("libgcc_s.so.1",)),
    "libstdc++-14.2.0-r6.apk": (
        "0d2f054057a4f932e985a129eccb79908b40964185139a0a609aed3032aba064",
        "usr/lib/libstdc++.so.6.0.33", ("libstdc++.so.6",)),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def get(url, limit):
    with tempfile.TemporaryFile(dir=CACHE) as tmp:
        subprocess.run(["/usr/bin/curl", "-q", "--proto", "=https", "--fail", "--silent",
                        "--show-error", "--max-time", "75", "--connect-timeout", "15",
                        "--max-filesize", str(limit), url],
                       env={}, stdout=tmp, check=True, timeout=85)
        tmp.seek(0)
        data = tmp.read(limit + 1)
        if not 0 < len(data) <= limit:
            raise ValueError("Invalid Alpine download size")
        return data


def member(data, limit):
    decoder = zlib.decompressobj(wbits=31)
    parsed = decoder.decompress(data, limit + 1)
    if not decoder.eof or len(parsed) > limit:
        raise ValueError("Invalid or oversized APK stream")
    return tarfile.open(fileobj=io.BytesIO(parsed), mode="r:"), decoder.unused_data


def verify(data, key):
    sig, body = member(data, 16384)
    sigs = sig.getmembers()
    if len(sigs) != 1 or not sigs[0].isfile():
        raise ValueError("Expected one APK signature")
    match = re.fullmatch(
        r"\.SIGN\.RSA(256|512)?\.(alpine-devel@lists\.alpinelinux\.org-[0-9a-f]{8}\.rsa\.pub)",
        sigs[0].name)
    if not match or match.group(2) != PUBLIC_KEY:
        raise ValueError("Unknown Alpine signature type")
    algo = "-sha" + (match.group(1) or "1")
    if key is None:
        key = get(KEYS + PUBLIC_KEY, 4096)
        if digest(key) != KEY_DIGEST:
            raise ValueError("Unexpected Alpine release key")
    tar, payload = member(body, 16 << 20)
    metadata = body[:len(body) - len(payload)]
    with tempfile.TemporaryDirectory(dir=CACHE) as td:
        pub, signature = Path(td) / "key.pem", Path(td) / "signature"
        pub.write_bytes(key)
        signature.write_bytes(sig.extractfile(sigs[0]).read())
        subprocess.run(["/usr/bin/openssl", "dgst", algo, "-verify", pub,
                        "-signature", signature], input=metadata, env={}, check=True, timeout=10)
    return key, tar, metadata, payload


def fetch():
    for folder in (CACHE.parent, CACHE):
        info = folder.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022):
            raise ValueError("Unsafe Mac build cache")
    key, index, _, extra = verify(get(ALPINE + "APKINDEX.tar.gz", 4 << 20), None)
    if extra:
        raise ValueError("Unexpected Alpine index payload")
    pending = dict(LIMITS)
    for record in index.extractfile("APKINDEX").read().decode().split("\n\n"):
        fields = dict(line.split(":", 1) for line in record.splitlines() if ":" in line)
        pkg = fields.get("P")
        if pkg not in pending:
            continue
        version = fields["V"]
        if fields["A"] != "aarch64" or not re.fullmatch(r"[a-z0-9._-]{1,48}", version):
            raise ValueError("Unexpected Alpine package")
        filename = f"{pkg}-{version}.apk"
        if filename not in PACKAGES:
            raise ValueError(f"Unreviewed Alpine package {filename}")
        print("Verifying", filename, flush=True)
        raw = get(ALPINE + filename, pending.pop(pkg))
        _, info, metadata, payload = verify(raw, key)
        hash_field = "Q1" + base64.b64encode(hashlib.sha1(metadata).digest()).decode()
        values = info.extractfile(".PKGINFO").read().decode().splitlines()
        if (digest(raw) != PACKAGES[filename][0] or fields["C"] != hash_field or
                int(fields["S"]) != len(raw) or
                f"pkgname = {pkg}" not in values or f"pkgver = {version}" not in values or
                "arch = aarch64" not in values or f"datahash = {digest(payload)}" not in values):
            raise ValueError("Alpine package integrity check failed")
        path = CACHE / filename
        with tempfile.NamedTemporaryFile(dir=CACHE) as tmp:
            tmp.write(raw)
            tmp.flush()
            if not path.exists():
                os.link(tmp.name, path)
            elif path.is_symlink() or path.read_bytes() != raw:
                raise ValueError("Existing Alpine package mismatch")
        print("Verified", filename, digest(raw), flush=True)
    if pending:
        raise ValueError("Incomplete Alpine library set")


def files():
    """Return only the selected ELF bytes. Never extract paths or links."""
    for filename, (pin, path, aliases) in PACKAGES.items():
        archive = CACHE / filename
        info = archive.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o022 or not 0 < info.st_size <= 4 << 20):
            raise ValueError(f"Unsafe Alpine package {filename}")
        raw = archive.read_bytes()
        if digest(raw) != pin:
            raise ValueError(f"Unreviewed Alpine package {filename}")
        _, body = member(raw, 16384)
        _, data = member(body, 1 << 20)
        tar, extra = member(data, 8 << 20)
        item = tar.getmember(path)
        if extra or not item.isfile():
            raise ValueError(f"Unexpected Alpine payload {filename}")
        elf = tar.extractfile(item).read()
        for alias in aliases:
            yield "lib/" + alias, 0o100555, elf


if __name__ == "__main__":
    if sys.argv[1:] != ["--fetch"]:
        raise SystemExit("Pass --fetch to populate the local Mac toolchain cache")
    fetch()
