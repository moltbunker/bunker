"""Build the offline Mac recipe images without opening or compiling user projects."""
from itertools import chain
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from package_mac import BASE, ROOT, base_image, checked, checked_zig, digest
from recipes import musl, rust, ts


def package(language):
    if language not in ("rust", "typescript", "javascript", "python", "go"):
        raise ValueError("Unknown compiler image")
    rust.check_cache()
    with tempfile.TemporaryDirectory(dir=BASE) as td:
        tmp = Path(td)
        env = dict(os.environ, GOOS="linux", GOARCH="arm64", CGO_ENABLED="0",
                   GOWORK="off", GOPROXY="off", GOTOOLCHAIN="local")
        subprocess.run(["go", "build", "-buildvcs=false", "-trimpath",
                        f"-ldflags=-s -w -X main.language={language}", "-o", tmp / "init",
                        "main_linux.go", "rust_linux.go",
                        *(["tinygo_linux.go"] if language == "go" else [])], cwd=ROOT / "runtime/builder/portable",
                       env=env, check=True, timeout=90)
        if language == "go":
            from recipes import glibc, tinygo
            libraries, frontend = glibc, tinygo
        elif language == "python":
            from recipes import python_recipe
            libraries, frontend = musl, python_recipe
        else:
            libraries, frontend = musl, rust if language == "rust" else ts
        zig = checked_zig() if language in ("typescript", "javascript", "python") else None
        image = base_image((tmp / "init").read_bytes(), zig, chain(libraries.files(), frontend.files()))
        if language in ("javascript", "python", "go") and len(image) > 160 << 20:
            raise ValueError("Image exceeds the compact VM profile")
        pin = digest(image)
        output = BASE / f"{language}-{pin}.cpio.gz"
        if output.exists():
            checked(output, pin, 224 << 20)
        else:
            local = tmp / "base.cpio.gz"
            local.write_bytes(image)
            local.chmod(0o400)
            os.link(local, output)
        print(language, pin, len(image), flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    for name in sys.argv[1:] or ("typescript", "rust", "javascript", "python", "go"):
        package(name)
