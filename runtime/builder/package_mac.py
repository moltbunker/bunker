"""Assemble the local Mac CLI from reviewed tools only. No author input or network."""
import gzip
import hashlib
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / ".build/mac-wasm"
WHEEL = "7994b27f3cbfcedea43f9b7552e38b45857bdf0e9a45065474092dd74e7048cf"
ZIG = "f05af6e545f04b3b3183f1b16eab1155b8e9156e899255f7928d43b81fd8c426"
KERNEL = "0c57da85c644612106cba32d3528151c73b752ad72eb0f20b898f677406e5e65"
QEMU = "2239f9f1d01b6c06764fada9300c5701990c3f113b1c3533a19c993f08096642"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checked(path, expected, limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or not 0 < info.st_size <= limit:
        raise ValueError(f"unsafe tool input {path.name}")
    data = path.read_bytes()
    if digest(data) != expected:
        raise ValueError(f"review required for changed {path.name}")
    return data


def base_image(init, zig, extra=()):
    # A single compressed newc member. The only other member comes from
    # the CLI and contains one opaque, independently measured source file.
    image = bytearray()

    def add(ino, name, mode, data=b"", major=0, minor=0):
        fields = (ino, mode, 0, 0, 2 if stat.S_ISDIR(mode) else 1, 0,
                  len(data), 0, 0, major, minor, len(name) + 1, 0)
        image.extend(("070701" + "".join(f"{n:08x}" for n in fields) + name + "\0").encode())
        image.extend(bytes(-len(image) % 4))
        image.extend(data)
        image.extend(bytes(-len(image) % 4))

    for ino, directory in enumerate(("dev", "proc", "tmp"), 1):
        add(ino, directory, 0o040755)
    add(4, "dev/console", 0o020600, major=5, minor=1)
    add(5, "dev/null", 0o020666, major=1, minor=3)
    add(6, "dev/urandom", 0o020444, major=1, minor=9)
    add(7, "dev/random", 0o020444, major=1, minor=8)
    add(8, "init", 0o100555, init)
    if zig:
        add(9, "zig", 0o100555, zig)
        for ino, name in enumerate(("adapter.c", "bunker.h"), 10):
            add(ino, name, 0o100444, (ROOT / "sdk/c" / name).read_bytes())
    seen = {"dev", "proc", "tmp", "init", "zig", "adapter.c", "bunker.h",
            "agent.c", "agent.ts", "agent.rs", "agent.js", "agent.py", "agent.go", "TRAILER!!!"}
    ino = 12
    for name, mode, data in extra:
        path = Path(name)
        if (path.is_absolute() or ".." in path.parts or path.as_posix() != name
                or name in seen or name == "." or mode not in (0o100555, 0o100444)
                or len(image) + len(data) > 768 << 20):
            raise ValueError(f"Unsafe toolchain entry {name}")
        for folder in reversed(path.parents):
            if folder != Path(".") and str(folder) not in seen:
                add(ino, str(folder), 0o040755)
                seen.add(str(folder))
                ino += 1
        add(ino, name, mode, data)
        seen.add(name)
        ino += 1
    add(ino, "TRAILER!!!", 0)
    packed = gzip.compress(image, compresslevel=1, mtime=0)
    if len(packed) > (224 if extra else 96) << 20:
        raise ValueError("builder image exceeds the host limit")
    return packed + bytes(-len(packed) % 4)


def main():
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise SystemExit("Apple silicon is required")
    os.umask(0o077)
    BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if BASE.resolve() != BASE or BASE.stat().st_uid != os.getuid() or BASE.stat().st_mode & 0o077:
        raise SystemExit("expected private .build/mac-wasm")
    zig = checked_zig()
    assemble(zig)


def checked_zig():
    wheel = BASE / "compiler.whl"
    import io
    with zipfile.ZipFile(io.BytesIO(checked(wheel, WHEEL, 80233732))) as archive:
        info = archive.getinfo("ziglang/zig")
        if info.file_size != 151209344:
            raise ValueError("unexpected compiler length")
        zig = archive.read(info)
        if digest(zig) != ZIG:
            raise ValueError("compiler digest mismatch")
    return zig


def assemble(zig):
    kernel = checked(ROOT / ".build/linux/debian-20250803+deb13u8-arm64", KERNEL, 48 << 20)
    host = checked(Path("/opt/homebrew/bin/qemu-system-aarch64").resolve(), QEMU, 64 << 20)
    env = dict(os.environ, GOWORK="off", GOPROXY="off", GOTOOLCHAIN="local")
    with tempfile.TemporaryDirectory(dir=BASE) as td:
        tmp = Path(td)
        subprocess.run(["go", "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w",
                        "-o", tmp / "init", "main_linux.go", "rust_linux.go"], cwd=ROOT / "runtime/builder/portable",
                       env=dict(env, GOOS="linux", GOARCH="arm64", CGO_ENABLED="0"), check=True)
        base = base_image((tmp / "init").read_bytes(), zig)
        for name, data in (("kernel", kernel), ("host", host), ("base.cpio.gz", base)):
            (tmp / name).write_bytes(data)
            (tmp / name).chmod(0o400)

        pins = [KERNEL, QEMU, digest(base)]
        for name in ("bunker-worker", "bunker-validator"):
            path = tmp / name
            shutil.copyfile(ROOT / "target/debug" / name, path)
            path.chmod(0o700)
            subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none",
                            "--options", "runtime", path], env={}, check=True)
            path.chmod(0o500)
            pins.append(digest(path.read_bytes()))

        # The daemon pins the complete local tool set. Do not select binaries
        # through a PATH lookup, manifest field or author-provided argument.
        attestation = ".".join(pins)
        target = BASE / ("kit-" + digest(attestation.encode()))
        if not target.exists():
            (tmp / "init").unlink()
            tmp.rename(target)
        else:
            for name in ("kernel", "host", "base.cpio.gz", "bunker-worker", "bunker-validator"):
                checked(target / name, digest((tmp / name).read_bytes()), 128 << 20)
        command = ["go", "build", "-mod=readonly", "-trimpath", "-tags=builder_vm"]
        daemon = BASE / "bunkerd"
        kit = "-ldflags=-X main.macWasmPins=" + attestation
        subprocess.run([*command, kit + " -X main.macWasmKit=" + digest(attestation.encode()) +
                        " -X main.macWasmWorker=" + pins[3],
                        "-o", daemon, "./cmd/bunkerd"], cwd=ROOT / "node", env=env, check=True)
        subprocess.run([*command, kit + " -X main.macHarnessDaemon=" + digest(daemon.read_bytes()),
                        "-o", BASE / "bunker", "./cmd/bunker"], cwd=ROOT / "node", env=env, check=True)
        print(BASE / "bunker", BASE / "bunkerd")


if __name__ == "__main__":
    main()
