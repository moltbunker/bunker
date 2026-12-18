"""Pin the Linux ARM64 TinyGo compiler and its Go source tree for the offline Mac VM."""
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
TINYGO = "tinygo0.45.0.linux-arm64.tar.gz"
GO = "go1.27.5.linux-arm64.tar.gz"
PINS = {
    TINYGO: ("https://github.com/tinygo-org/tinygo/releases/download/v0.45.0/" + TINYGO,
             "20884c786bd891a6dc7f195d9fd71ddf2a9554039a039d9d5b986667cfb81576", 183539176),
    GO: ("https://dl.google.com/go/" + GO,
         "6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb", 67208130),
}


def check_cache():
    for folder in (CACHE.parent, CACHE):
        info = folder.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022):
            raise ValueError("Unsafe Mac build cache")


def verified(path, name):
    _, pin, size = PINS[name]
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or info.st_mode & 0o022 or info.st_size != size):
        raise ValueError(f"Unsafe Go archive for {name}")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != pin:
        raise ValueError(f"Unexpected Go archive digest for {name}")
    return data


def fetch():
    check_cache()
    for name, (url, _, size) in PINS.items():
        path = CACHE / name
        if not path.exists():
            with tempfile.NamedTemporaryFile(dir=CACHE) as tmp:
                subprocess.run(
                    ["/usr/bin/curl", "-q", "--proto", "=https", "--location",
                     "--proto-redir", "=https", "--max-redirs", "4", "--fail", "--silent",
                     "--show-error", "--max-time", "180", "--connect-timeout", "15",
                     "--max-filesize", str(size), url],
                    stdout=tmp, timeout=190, check=True, env={},
                )
                verified(Path(tmp.name), name)
                os.link(tmp.name, path)
        verified(path, name)
        print("Verified", name, size, flush=True)


ADAPTER = "ceda86e044a7aed6cb8323fc24095553c411c877386c488ce99dba520664bf14"
BINARIES = {
    "tinygo/bin/tinygo": 174526880,
    "tinygo/bin/wasm-opt": 22588968,
    "go/bin/go": 15931374,
    "go/pkg/tool/linux_arm64/compile": 26606635,
}
# Avoid vendor device SDKs, host compiler commands and unused native targets.
# The pinned Go command only resolves the package graph. TinyGo supplies LLVM,
# the wasm linker and its own runtime.
SOURCES = ("tinygo/src/", "tinygo/lib/compiler-rt-builtins/", "tinygo/lib/clang/",
           "tinygo/lib/musl/", "tinygo/lib/wasi-libc/", "tinygo/lib/picolibc/",
           "go/src/", "go/pkg/include/")
EXCLUDE = ("tinygo/src/device/", "tinygo/src/examples/", "go/src/cmd/")


def files():
    check_cache()
    path = Path(__file__).with_name("tinygo") / "adapter.go"
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or not 0 < info.st_size < 16384:
        raise ValueError("Unsafe TinyGo adapter")
    adapter = path.read_bytes()
    if hashlib.sha256(adapter).hexdigest() != ADAPTER:
        raise ValueError("Review required for changed TinyGo adapter")
    yield "project/src/bunker.local/agent/adapter.go", 0o100444, adapter
    pending = set(BINARIES)
    for name in PINS:
        data = verified(CACHE / name, name)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r|gz", bufsize=1 << 20) as tar:
            for entry in tar:
                if not entry.isfile():
                    continue
                key = entry.name
                if key in BINARIES:
                    if key not in pending or entry.size != BINARIES[key]:
                        raise ValueError(f"Unexpected Go executable {key}")
                    pending.remove(key)
                    mode = 0o100555
                elif (key in ("go/VERSION", "go/go.env", "tinygo/targets/wasm-unknown.json",
                              "tinygo/src/device/asm.go") or key.startswith("tinygo/src/device/arm/")):
                    mode = 0o100444
                elif (key.startswith(SOURCES) and not key.startswith(EXCLUDE)
                      and "/testdata/" not in key and not key.endswith("_test.go")):
                    mode = 0o100444
                else:
                    continue
                if entry.size > 200 << 20 or not key.isascii():
                    raise ValueError("Unexpected Go archive member")
                yield key, mode, tar.extractfile(entry).read()
    if pending:
        raise ValueError("Incomplete Go toolchain")


if __name__ == "__main__":
    if sys.argv[1:] != ["--fetch"]:
        raise SystemExit("Pass --fetch to populate the local Mac toolchain cache")
    fetch()
