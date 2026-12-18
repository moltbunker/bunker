"""Debian ARM64 runtime dependencies of TinyGo in the offline Mac VM."""
import base64
import hashlib
import io
import lzma
import os
import re
import stat
import sys
import tarfile
import tempfile

if __package__:
    from . import musl
else:
    import musl

DEBIAN = "https://deb.debian.org/debian/"
DIST = DEBIAN + "dists/trixie/"
KEY = "https://ftp-master.debian.org/keys/archive-key-13.asc"
# Debian's published Trixie archive signing subkey, trusted directly.
# https://lists.debian.org/debian-devel-announce/2025/04/msg00001.html
SUBKEY = "B8E5F13176D2A7A75220028078DBA3BC47EF2265"
INDEX = "main/binary-arm64/Packages.xz"
LIMITS = {"libc6": 5 << 20, "libstdc++6": 2 << 20, "libgcc-s1": 512 << 10}
PINS = {
    "libc6": ("libc6_2.41-12+deb13u5_arm64.deb",
              "0966fc3da1a26cc57647c68b5736f791b6e7eb498173a7993f63b6c89b4ed4f5"),
    "libstdc++6": ("libstdc++6_14.2.0-19_arm64.deb",
                   "6669b0c52a2e7c6af9adfdabce3ff6e286065cdfbc7b85280862b5f799daebee"),
    "libgcc-s1": ("libgcc-s1_14.2.0-19_arm64.deb",
                  "1108bc87879833d6d9a145f22a4a15cddb34e065b4b5f4b97bee586adbac2851"),
}
LIBS = {
    "libc6": {
        "ld-linux-aarch64.so.1": "ld-linux-aarch64.so.1",
        "libc.so.6": "libc.so.6",
        "libm.so.6": "libm.so.6",
    },
    "libstdc++6": {"libstdc++.so.6.0.33": "libstdc++.so.6"},
    "libgcc-s1": {"libgcc_s.so.1": "libgcc_s.so.1"},
}


def require(ok):
    if not ok:
        raise ValueError("Invalid Debian package metadata")


def number(data):
    return int.from_bytes(data, "big")


def packets(armor):
    """Read only fixed-size, uncompressed OpenPGP packets from ASCII armor."""
    body = armor.partition(b"\n\n")[2].partition(b"\n-----END PGP")[0]
    data = base64.b64decode(b"".join(body.partition(b"\n=")[0].split()), validate=True)
    while data:
        prefix, data = data[0], data[1:]
        require(prefix & 128)
        if prefix & 64:
            tag, value, data = prefix & 63, data[0], data[1:]
            if value < 192:
                size = value
            elif value < 224:
                size, data = (value - 192) * 256 + data[0] + 192, data[1:]
            else:
                require(value == 255 and len(data) >= 4)
                size, data = number(data[:4]), data[4:]
        else:
            tag, width = (prefix >> 2) & 15, 1 << (prefix & 3)
            require(width <= 4 and len(data) >= width)
            size, data = number(data[:width]), data[width:]
        require(0 < size <= len(data))
        yield tag, data[:size]
        data = data[size:]


def mpi(data):
    bits = number(data[:2])
    end = 2 + (bits + 7) // 8
    value = number(data[2:end])
    require(end <= len(data) and 0 < bits == value.bit_length())
    return value, data[end:]


def signed_release():
    """Verify one v4 RSA cleartext signature using the pinned signing key."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    for tag, key in packets(musl.get(KEY, 64 << 10)):
        if tag != 14:
            continue
        fingerprint = hashlib.sha1(b"\x99" + len(key).to_bytes(2, "big") + key).hexdigest()
        if fingerprint.upper() == SUBKEY:
            require(key[0] == 4 and key[5] == 1)
            n, rest = mpi(key[6:])
            e, rest = mpi(rest)
            require(not rest and n.bit_length() >= 3072)
            public = rsa.RSAPublicNumbers(e, n).public_key()
            break
    else:
        raise ValueError("Debian signing subkey not found")

    raw = musl.get(DIST + "InRelease", 512 << 10)
    body, separator, armor = raw.partition(b"\n-----BEGIN PGP SIGNATURE-----")
    require(separator and body.startswith(b"-----BEGIN PGP SIGNED MESSAGE-----\n"))
    body = body.partition(b"\n\n")[2]
    lines = [line.removeprefix(b"- ").rstrip(b" \t") for line in body.split(b"\n")]
    for tag, sig in packets(armor):
        if tag != 2 or sig[:3] != b"\x04\x01\x01":
            continue
        end = 6 + number(sig[4:6])
        offset = end + 2 + number(sig[end:end + 2])
        require(offset + 2 <= len(sig))
        if bytes.fromhex(SUBKEY) not in sig[6:end]:
            continue
        algorithm = {8: hashes.SHA256, 10: hashes.SHA512}[sig[3]]()
        value, rest = mpi(sig[offset + 2:])
        require(not rest)
        data = b"\r\n".join(lines) + sig[:end] + b"\x04\xff" + end.to_bytes(4, "big")
        public.verify(value.to_bytes(public.key_size // 8, "big"), data,
                      padding.PKCS1v15(), algorithm)
        require(b"Codename: trixie" in lines and b"Origin: Debian" in lines)
        return b"\n".join(lines)
    raise ValueError("Missing Debian release signature")


def unpack(data, limit):
    reader = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=128 << 20)
    raw = reader.decompress(data, max_length=limit + 1)
    require(reader.eof and not reader.unused_data and len(raw) <= limit)
    return raw


def fetch(pins=PINS, limits=LIMITS):
    for folder in (musl.CACHE.parent, musl.CACHE):
        info = folder.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                and not info.st_mode & 0o022)
    release = signed_release()
    print("Verified Debian Trixie InRelease", flush=True)
    checksums = release.split(b"\nSHA256:\n", 1)[1]
    matches = [line.split() for line in checksums.splitlines() if line.endswith(b" " + INDEX.encode())]
    require(matches and len(matches[0]) == 3)
    pin, length, path = matches[0]
    require(path == INDEX.encode() and 0 < int(length) <= 14 << 20)
    packed = musl.get(DIST + INDEX, int(length))
    require(len(packed) == int(length) and musl.digest(packed).encode() == pin)
    index = unpack(packed, 128 << 20)
    for name, limit in limits.items():
        start = index.index(b"\nPackage: " + name.encode() + b"\n") + 1
        record = index[start:index.index(b"\n\n", start)].decode()
        fields = dict(line.split(": ", 1) for line in record.splitlines()
                      if not line.startswith(" ") and ": " in line)
        path, pin, size = fields["Filename"], fields["SHA256"], int(fields["Size"])
        require(fields["Architecture"] == "arm64" and 0 < size <= limit
                and re.fullmatch(r"pool/main/[a-z0-9-]+/[a-z0-9-]+/[a-zA-Z0-9._+~-]+_arm64\.deb", path))
        filename = path.rsplit("/", 1)[1]
        print("Verifying", filename, pin, size, flush=True)
        require(pins[name] == (filename, pin))
        raw = musl.get(DEBIAN + path, size)
        require(len(raw) == size and musl.digest(raw) == pin)
        target = musl.CACHE / filename
        with tempfile.NamedTemporaryFile(dir=musl.CACHE) as tmp:
            tmp.write(raw)
            tmp.flush()
            if not target.exists():
                os.link(tmp.name, target)
            elif target.is_symlink() or target.read_bytes() != raw:
                raise ValueError("Existing Debian package mismatch")
        print("Verified", filename, flush=True)


def payload(raw, limit=32 << 20):
    """Read the fixed ar member in memory without unpacking any paths."""
    require(raw.startswith(b"!<arch>\n"))
    offset = 8
    while offset < len(raw):
        header = raw[offset:offset + 60]
        require(header[58:] == b"`\n")
        offset += 60
        size = int(header[48:58])
        require(0 < size <= len(raw) - offset)
        if header[:16].strip().rstrip(b"/") == b"data.tar.xz":
            data = unpack(raw[offset:offset + size], limit)
            return tarfile.open(fileobj=io.BytesIO(data), mode="r:")
        offset += size + (size & 1)
    raise ValueError("Missing Debian data member")


def files():
    """Copy only reviewed dynamic libraries from authenticated archives."""
    require(PINS.keys() == LIMITS.keys())
    for package, (filename, pin) in PINS.items():
        path = musl.CACHE / filename
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and not info.st_mode & 0o022 and info.st_nlink == 1
                and 0 < info.st_size <= LIMITS[package])
        raw = path.read_bytes()
        require(musl.digest(raw) == pin)
        with payload(raw) as tar:
            for name, alias in LIBS[package].items():
                member = tar.getmember("./usr/lib/aarch64-linux-gnu/" + name)
                require(member.isfile())
                data = tar.extractfile(member).read()
                require(data.startswith(b"\x7fELF\x02\x01") and data[18:20] == b"\xb7\0")
                yield "lib/" + alias, 0o100555, data


if __name__ == "__main__":
    if sys.argv[1:] != ["--fetch"]:
        raise SystemExit("Pass --fetch to populate the local Mac toolchain cache")
    fetch()
