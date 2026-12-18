"""Rust 1.93.0 and the GNU linker for the reference builder's ARM64 Linux guest.

That guest runs Cargo natively. Build scripts, procedural macros and tests
are ARM64 Linux programs, so it needs the native standard library and a
linker besides the Wasm target. No C compiler proper is staged: `cc` only
links.

    python3 -B runtime/builder/recipes/native.py --fetch
    python3 -B runtime/builder/recipes/native.py --media NEW_DIRECTORY
"""
import hashlib
import io
import os
from pathlib import Path
import stat
import sys
import tarfile

if __package__:
    from . import glibc, rust
else:
    import glibc
    import rust

HOST = "aarch64-unknown-linux-gnu"
# Rust 1.93.0 multirust-channel-manifest.toml xz_hash entries.
RUST = {
    f"rustc-1.93.0-{HOST}": (
        "1a9045695892ec08d8e9751bf7cf7db71fe27a6202dd12ce13aca48d0602dbde", 96 << 20),
    f"rust-std-1.93.0-{HOST}": (
        "84e82ff52c39c64dfd0e1c2d58fd3d5309d1d2502378131544c0d486b44af20a", 48 << 20),
    f"cargo-1.93.0-{HOST}": (
        "5998940b8b97286bb67facb1a85535eeb3d4d7a61e36a85e386e5c0c5cfe5266", 24 << 20),
    f"rust-std-1.93.0-{rust.TARGET}": rust.PINS[f"rust-std-1.93.0-{rust.TARGET}"],
}
# Debian Trixie records, read from the signed package index.
DEBS = {
    "libc6": glibc.PINS["libc6"],
    "libgcc-s1": glibc.PINS["libgcc-s1"],
    "zlib1g": ("zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_arm64.deb",
               "0e41b3d7ad8ad7fcd36dd4d61ca91a70018478fc4af652e044f4be770784ddff"),
    "libzstd1": ("libzstd1_1.5.7+dfsg-1_arm64.deb",
                 "924540bd59fdbfa77a0604360efdaca54411a43daf11c7e002a3c64791b67448"),
    "libjansson4": ("libjansson4_2.14-2+b3_arm64.deb",
                    "7938472b1ddfa8b0c8f58d5f44406ae7a77a342dbb502a02f6bf292b4f853ab0"),
    "libsframe1": ("libsframe1_2.44-3_arm64.deb",
                   "d4a90764fa79858347aaa3197bc4489404f005d9cdbea9b2ec75a607ea5ff518"),
    "libctf0": ("libctf0_2.44-3_arm64.deb",
                "12cb7df9eafd965c00c38a8720c5b78e7b0106390f69fe180a3b3589f407d550"),
    "libbinutils": ("libbinutils_2.44-3_arm64.deb",
                    "c51c0cc0272202d00fc3e6da8b96bfed2a428c239b689363abddd3bac6bd7a02"),
    "binutils-aarch64-linux-gnu": ("binutils-aarch64-linux-gnu_2.44-3_arm64.deb",
                                   "79cbf1459118bce3535133ffbf1fd2adbd57af65271f95c829af5cfa7f474168"),
    "gcc-14-aarch64-linux-gnu": ("gcc-14-aarch64-linux-gnu_14.2.0-19_arm64.deb",
                                 "5ff736a332ba5d60ad463355ed25c8c39da1281acf9155cc2f8a55fc1d478be8"),
    "libgcc-14-dev": ("libgcc-14-dev_14.2.0-19_arm64.deb",
                      "64b8ebc7182a69aa9525df6eab5e7eb849b947e350d821549f8a8a3e9b19e5ba"),
    "libc6-dev": ("libc6-dev_2.41-12+deb13u5_arm64.deb",
                  "ff13ef61799ef4a9526a9e9568a8b91311f25f4211ea2ab1dd63028c000b0451"),
}
LIMITS = {name: 5 << 20 for name in DEBS} | {"gcc-14-aarch64-linux-gnu": 20 << 20}


MULTIARCH = "aarch64-linux-gnu"
GCC = f"usr/lib/gcc/{MULTIARCH}/14/"
# Exact members of the pinned Rust archives, with their byte counts. Every
# regular file of the two standard library folders is taken as well.
TOOLS = {
    f"rustc-1.93.0-{HOST}": {
        "rustc/bin/rustc": 2319968,
        "rustc/lib/librustc_driver-4b86bfaf06ab67c3.so": 108808888,
        "rustc/lib/libLLVM.so.21.1-rust-1.93.0-stable": 155403200,
        f"rustc/lib/rustlib/{HOST}/bin/rust-lld": 8043704,
    },
    f"cargo-1.93.0-{HOST}": {"cargo/bin/cargo": 39149024},
    f"rust-std-1.93.0-{HOST}": f"rust-std-{HOST}/lib/rustlib/{HOST}/lib/",
    f"rust-std-1.93.0-{rust.TARGET}": f"rust-std-{rust.TARGET}/lib/rustlib/{rust.TARGET}/lib/",
}
PROGRAMS = ("opt/rust/bin/cargo", "opt/rust/bin/rustc",
            f"opt/rust/lib/rustlib/{HOST}/bin/rust-lld")
# Package member to guest path. The archive holds no links, so each library
# sits under the one name its users ask for. A trailing * marks a program.
LIB = f"lib/{MULTIARCH}/"
DEV = f"usr/lib/{MULTIARCH}/"
MEMBERS = {
    "libc6": {DEV + "ld-linux-aarch64.so.1": "lib/ld-linux-aarch64.so.1*"} | {
        DEV + name: LIB + name for name in (
            "libc.so.6", "libm.so.6", "libmvec.so.1", "libdl.so.2", "libpthread.so.0", "librt.so.1")},
    "libgcc-s1": {DEV + "libgcc_s.so.1": LIB + "libgcc_s.so.1"},
    "zlib1g": {DEV + "libz.so.1.3.1": LIB + "libz.so.1"},
    "libzstd1": {DEV + "libzstd.so.1.5.7": LIB + "libzstd.so.1"},
    "libjansson4": {DEV + "libjansson.so.4.14.0": LIB + "libjansson.so.4"},
    "libsframe1": {DEV + "libsframe.so.1.0.0": LIB + "libsframe.so.1"},
    "libctf0": {DEV + "libctf.so.0.0.0": LIB + "libctf.so.0"},
    "libbinutils": {DEV + "libbfd-2.44-system.so": LIB + "libbfd-2.44-system.so"},
    "binutils-aarch64-linux-gnu": {f"usr/bin/{MULTIARCH}-ld.bfd": "usr/bin/ld*"},
    # The driver also looks for its helpers below usr/lib/gcc.
    "gcc-14-aarch64-linux-gnu": {
        f"usr/bin/{MULTIARCH}-gcc-14": "usr/bin/cc*",
        f"usr/libexec/gcc/{MULTIARCH}/14/collect2": GCC + "collect2*",
        f"usr/libexec/gcc/{MULTIARCH}/14/lto-wrapper": GCC + "lto-wrapper*",
        f"usr/libexec/gcc/{MULTIARCH}/14/liblto_plugin.so": GCC + "liblto_plugin.so",
    },
    "libgcc-14-dev": {GCC + name: GCC + name for name in (
        "crtbegin.o", "crtbeginS.o", "crtend.o", "crtendS.o", "libgcc.a", "libgcc_eh.a", "libgcc_s.so")},
    "libc6-dev": {DEV + name: DEV + name for name in (
        "Scrt1.o", "crt1.o", "crti.o", "crtn.o", "libc.so", "libc_nonshared.a", "libm.so",
        "libdl.a", "libpthread.a", "librt.a", "libutil.a")},
}


def fetch():
    rust.fetch(RUST)
    glibc.fetch(DEBS, LIMITS)


def rust_files():
    for name, wanted in TOOLS.items():
        data = rust.verified(rust.CACHE / (name + ".tar.xz"), name, RUST)
        pending = {} if isinstance(wanted, str) else {name + "/" + k: v for k, v in wanted.items()}
        with tarfile.open(fileobj=io.BytesIO(data), mode="r|xz", bufsize=1 << 20) as tar:
            for entry in tar:
                if isinstance(wanted, str):
                    tail = entry.name.removeprefix(name + "/" + wanted)
                    if tail == entry.name or "/" in tail or not entry.isfile():
                        continue
                elif entry.name not in pending:
                    continue
                elif not entry.isfile() or entry.size != pending.pop(entry.name):
                    raise ValueError(f"Unexpected Rust payload {entry.name}")
                yield "opt/rust/" + entry.name.split("/", 2)[2], tar.extractfile(entry).read()
        if pending:
            raise ValueError(f"Incomplete Rust archive {name}")


def debian_files():
    glibc.require(MEMBERS.keys() == DEBS.keys())
    for package, (filename, pin) in DEBS.items():
        path = rust.CACHE / filename
        info = path.lstat()
        glibc.require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                      and not info.st_mode & 0o022 and info.st_nlink == 1
                      and 0 < info.st_size <= LIMITS[package])
        raw = path.read_bytes()
        glibc.require(hashlib.sha256(raw).hexdigest() == pin)
        with glibc.payload(raw, 160 << 20) as tar:
            for member, guest in MEMBERS[package].items():
                entry = tar.getmember("./" + member)
                glibc.require(entry.isfile())
                yield guest, tar.extractfile(entry).read()


def files():
    """Yield (guest path, is a program, bytes) in the order of tools.list."""
    found = {}
    for name, data in list(rust_files()) + list(debian_files()):
        program = name.endswith("*") or name in PROGRAMS
        name = name.removesuffix("*")
        arm64 = data.startswith(b"\x7fELF\x02\x01\x01") and data[18:20] == b"\xb7\0"
        glibc.require(name not in found and data and len(data) <= 256 << 20 and (arm64 or not program))
        found[name] = (program, data)
    for name in sorted(found, key=str.encode):
        yield name, *found[name]


def media(directory):
    """Lay the tools out as plain private files and write their inventory."""
    directory = Path(directory)
    directory.mkdir(mode=0o700)
    lines, total = [], 0
    for name, program, data in files():
        path = directory / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with open(path, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as out:
            out.write(data)
        lines.append(f"{hashlib.sha256(data).hexdigest()} {len(data)} {'x' if program else 'r'} {name}\n")
        total += len(data)
    inventory = "".join(lines).encode()
    with open(directory / "tools.list", "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as out:
        out.write(inventory)
    print(len(lines), "files", total, "bytes", flush=True)
    print("inventory_sha256", hashlib.sha256(inventory).hexdigest(), flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--fetch"]:
        fetch()
    elif len(sys.argv) == 3 and sys.argv[1] == "--media":
        media(sys.argv[2])
    else:
        raise SystemExit("Pass --fetch to fill the local cache, or --media NEW_DIRECTORY to lay the tools out")
