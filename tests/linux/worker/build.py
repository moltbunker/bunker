"""Build a static Linux worker using cached components, without changing rustup."""

import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import time

from fetch import MUSL, ROOT, RUST, TARGETS, WORK, require_space, verify, workspace

REGISTRY = "index.crates.io-1949cf8c6b5b557f"


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, timeout=15, text=True).strip()


def toolchain():
    rustc = output("rustup", "which", "--toolchain", RUST, "rustc")
    cargo = output("rustup", "which", "--toolchain", RUST, "cargo")
    version = output(rustc, "-Vv")
    if f"release: {RUST}" not in version.splitlines():
        raise SystemExit("Unexpected Rust compiler")
    host = next(line[6:] for line in version.splitlines() if line.startswith("host: "))
    linker = Path(output(rustc, "--print", "sysroot")) / "lib" / "rustlib" / host / "bin" / "rust-lld"
    if not linker.is_file():
        raise SystemExit("Missing bundled Rust linker")
    return rustc, cargo, str(linker)


def cargo_home(path):
    # Reuse only public registry metadata and locked crates. Cargo extracts
    # target-only packages into this disposable home. No credentials or user
    # configuration are copied, and all Cargo commands require offline mode.
    cache = Path.home() / ".cargo" / "registry"
    index = cache / "index" / REGISTRY
    if not index.is_dir():
        raise SystemExit("Missing cached public Cargo index")
    (path / "registry" / "index").mkdir(parents=True)
    (path / "registry" / "index" / REGISTRY).symlink_to(index, target_is_directory=True)
    packages = path / "registry" / "cache" / REGISTRY
    packages.mkdir(parents=True)
    lock = (ROOT / "Cargo.lock").read_text()
    pattern = (r'(?m)^name = "([a-zA-Z0-9_-]+)"\nversion = "([a-zA-Z0-9.+-]+)"\n'
               r'source = "registry\+https://github.com/rust-lang/crates.io-index"\nchecksum = "([a-f0-9]{64})"')
    for name, version, digest in re.findall(pattern, lock):
        crate = f"{name}-{version}.crate"
        source = cache / "cache" / REGISTRY / crate
        if not source.exists():
            source = WORK / crate
        if not source.exists():
            continue  # Cargo reports any required missing package for this target.
        if (source.is_symlink() or not source.is_file() or source.stat().st_size > 64 << 20 or
                hashlib.sha256(source.read_bytes()).hexdigest() != digest):
            raise SystemExit(f"Unverified local archive for {name}")
        (packages / crate).symlink_to(source)


def extract(archive, dest, prefix, allowed):
    # Never execute an archive installer, follow links, or materialize arbitrary paths.
    total = 0
    with tarfile.open(verify(WORK / archive, archive), "r:*") as stream:
        for item in stream:
            if not item.name.startswith(prefix) or item.isdir():
                continue
            relative = item.name[len(prefix):]
            if not relative.startswith(allowed):
                continue
            path = PurePosixPath(relative)
            total += item.size
            if (not item.isfile() or path.is_absolute() or ".." in path.parts or
                    total > 350 << 20):
                raise SystemExit("Unsafe toolchain member")
            output_file = dest / path
            output_file.parent.mkdir(parents=True, exist_ok=True)
            with output_file.open("xb") as target, stream.extractfile(item) as source:
                shutil.copyfileobj(source, target)


def configure(tmp, target, linker, env):
    cpu = target.split("-")[0]
    archive = f"rust-std-{RUST}-{target}"
    sysroot = tmp / "sysroot"
    extract(archive + ".tar.xz", sysroot, f"{archive}/rust-std-{target}/",
            (f"lib/rustlib/{target}/lib/",))
    libc = tmp / "musl"
    extract(MUSL, libc, "musl-1.2.5/",
            (f"arch/{cpu}/", "arch/generic/", "include/", "tools/mkalltypes.sed"))
    arch = libc / "arch" / cpu
    headers = libc / "include"
    with (arch / "bits" / "alltypes.h").open("xb") as output_file:
        subprocess.run(["/usr/bin/sed", "-f", str(libc / "tools/mkalltypes.sed"),
                        str(arch / "bits" / "alltypes.h.in"), str(headers / "alltypes.h.in")],
                       check=True, stdout=output_file, timeout=10)
    clang = "/usr/bin/clang"
    builtin = Path(output(clang, "-print-resource-dir")) / "include"
    includes = [arch, libc / "arch" / "generic", headers, builtin]
    if any(" " in str(p) for p in includes):
        raise SystemExit("The C cross-build requires paths without spaces")
    flags = [f"--target={target}", "-nostdinc", *(f"-I{p}" for p in includes)]
    subprocess.run([clang, *flags, "-x", "c", "-fsyntax-only", "-"], timeout=10, check=True,
                   input=b"#include <setjmp.h>\n#include <stdlib.h>\n#include <stdint.h>\n")
    key = target.replace("-", "_")
    return dict(env, **{
        f"CC_{key}": clang, f"AR_{key}": "/usr/bin/ar", f"CFLAGS_{key}": " ".join(flags),
        "CARGO_ENCODED_RUSTFLAGS": "\x1f".join([
            "--sysroot", str(sysroot), f"-Clinker={linker}", "-Clinker-flavor=ld.lld",
            "-Clink-self-contained=yes", "-Ctarget-feature=+crt-static", "-Crelocation-model=static",
            "-Cstrip=symbols",
        ]),
    })


def check_elf(path, arch):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 96 << 20:
        raise SystemExit(f"Missing or invalid static worker for {arch}")
    data = path.read_bytes()
    machine = {"arm64": 183, "amd64": 62}[arch]
    if (len(data) < 64 or data[:6] != b"\x7fELF\x02\x01" or
            struct.unpack_from("<HH", data, 16) != (2, machine)):
        raise SystemExit(f"Expected a Linux {arch} ELF executable")
    phoff, = struct.unpack_from("<Q", data, 32)
    entsize, count = struct.unpack_from("<HH", data, 54)
    if entsize != 56 or not 1 <= count <= 256 or phoff + entsize * count > len(data):
        raise SystemExit("Invalid ELF program table")
    types = {struct.unpack_from("<I", data, phoff + i * entsize)[0] for i in range(count)}
    if 1 not in types or types.intersection({2, 3}):
        raise SystemExit("Refusing worker with a dynamic segment or interpreter")


def build(arch, tmp, cargo, linker, env):
    target = TARGETS[arch]
    require_space(900 << 20)
    with tempfile.TemporaryDirectory(dir=tmp) as local:
        flags = configure(Path(local), target, linker, env)
        cmd = [cargo, "build", "--locked", "--offline", "--jobs", "2",
               "-p", "bunker-worker", "--bin", "bunker-worker", "--target", target]
        deadline = time.monotonic() + 1200
        with subprocess.Popen(cmd, cwd=ROOT, env=flags) as process:
            try:
                while process.poll() is None:
                    require_space(256 << 20)
                    if time.monotonic() >= deadline:
                        raise SystemExit("Worker compilation exceeded 20 minutes")
                    time.sleep(0.25)
            finally:
                if process.poll() is None:
                    process.terminate()
            if process.returncode:
                raise SystemExit(f"Compilation failed for {target}")
        products = tmp / "target" / target
        binary = products / "debug" / "bunker-worker"
        check_elf(binary, arch)
        out = WORK / arch
        if out.is_symlink():
            raise SystemExit("Unsafe worker output directory")
        out.mkdir(mode=0o700, exist_ok=True)
        if out.stat().st_uid != os.geteuid() or out.stat().st_mode & 0o7777 != 0o700:
            raise SystemExit("Unexpected worker output permissions")
        binary.chmod(0o500)
        binary.replace(out / "bunker-worker")
        # Retain shared host tools for the next build, discard target-only objects.
        products.rename(Path(local) / "products")
        print(f"Built static worker for {target}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", nargs="?", choices=[*TARGETS, "both"], default="both")
    parser.add_argument("--check", action="store_true", help="Check all local inputs without building")
    args = parser.parse_args()
    selected = list(TARGETS) if args.arch == "both" else [args.arch]
    workspace()
    require_space(300 << 20)
    rustc, cargo, linker = toolchain()
    with tempfile.TemporaryDirectory(dir=WORK, prefix="cargo-") as work:
        tmp = Path(work)
        home = tmp / "home"
        cargo_home(home)
        env = dict(os.environ, RUSTC=rustc, CARGO_HOME=str(home), CARGO_NET_OFFLINE="true",
                   CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(tmp / "target"))
        missing = False
        for arch in selected:
            target = TARGETS[arch]
            run = subprocess.run([cargo, "tree", "--locked", "--offline", "--target", target,
                                  "-p", "bunker-worker"], cwd=ROOT, env=env, timeout=120,
                                 stdout=subprocess.DEVNULL)
            missing |= run.returncode != 0
            for name in (MUSL, f"rust-std-{RUST}-{target}.tar.xz"):
                if not (WORK / name).exists():
                    print(f"Missing {name}", flush=True)
                    missing = True
                else:
                    verify(WORK / name, name)
        if missing:
            raise SystemExit("Required Linux build inputs are missing")
        if not args.check:
            for arch in selected:
                build(arch, tmp, cargo, linker, env)


if __name__ == "__main__":
    main()
