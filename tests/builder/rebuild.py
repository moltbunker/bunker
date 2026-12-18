"""Lay out the reference agent's frozen public inputs as the builder guest sees them.

For a rebuild on another machine. The folder holds the twelve source files,
the 34 pinned crates unpacked as the guest unpacks them, Cargo's settings and
a build script. Run that script where the folders sit at /source, /vendor and
/cargo, with Rust 1.93.0 and its wasm32-unknown-unknown library at /opt/rust,
a C linker, no network and a writable /tmp. Its last lines are the SHA-256
and size of the core. Paths are part of the result, so keep them.

    python3 -B tests/builder/rebuild.py NEW_DIRECTORY [CRATE_CACHE]
"""
import gzip
import hashlib
import io
import json
import os
import re
import sys
import tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if len(sys.argv) not in (2, 3):
    raise SystemExit(__doc__)
OUT = sys.argv[1]
CRATES = sys.argv[2] if len(sys.argv) == 3 else os.path.join(
    os.environ.get("CARGO_HOME", os.path.expanduser("~/.cargo")), "registry/cache/index.crates.io-1949cf8c6b5b557f")
FILES = ["Cargo.lock", "Cargo.toml", "agent.wit", "rust-toolchain.toml", "sdk/rust/Cargo.toml",
         "sdk/rust/paper-index/Cargo.toml", "sdk/rust/paper-index/src/index.rs",
         "sdk/rust/paper-index/src/lib.rs", "sdk/rust/src/lib.rs", "sdk/rust/tests/contract.rs",
         "tests/fixtures/papers.json", "tests/fixtures/papers.tsv"]
CONFIG = b"""[source.crates-io]
replace-with = "local"

[source.local]
directory = "/vendor"

[net]
offline = true
"""

os.mkdir(OUT)
for name in FILES:
    path = name
    if name in ("Cargo.toml", "Cargo.lock"):
        path = "tests/fixtures/build/paper-index/" + name
    data = open(os.path.join(ROOT, path), "rb").read()
    if name.endswith("index.rs"):
        data += b"\n// public author revision 2\n"  # the edit the builder tests make
    target = os.path.join(OUT, "source", name)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    open(target, "wb").write(data)
lock = open(os.path.join(OUT, "source/Cargo.lock")).read()
assert hashlib.sha256(lock.encode()).hexdigest() == "5f5d93beda776ef19f6fb2de00ea35e20a6a9decceed1f47e74b18617dc2e04b"
pins = re.findall(r'name = "([^"]+)"\nversion = "([^"]+)"\nsource = "[^"]+"\nchecksum = "([0-9a-f]{64})"', lock)
assert len(pins) == 34, len(pins)
for name, version, pin in pins:
    crate = f"{name}-{version}"
    raw = open(os.path.join(CRATES, crate + ".crate"), "rb").read()
    assert hashlib.sha256(raw).hexdigest() == pin, crate
    sums = {}
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(raw))) as tar:
        for entry in tar:
            assert entry.isfile() and entry.name.startswith(crate + "/"), entry.name
            content = tar.extractfile(entry).read()
            target = os.path.join(OUT, "vendor", entry.name)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            open(target, "wb").write(content)
            sums[entry.name[len(crate) + 1:]] = hashlib.sha256(content).hexdigest()
    json.dump({"package": pin, "files": sums}, open(os.path.join(OUT, "vendor", crate, ".cargo-checksum.json"), "w"))
os.makedirs(os.path.join(OUT, "cargo"))
open(os.path.join(OUT, "cargo/config.toml"), "wb").write(CONFIG)
open(os.path.join(OUT, "build.sh"), "w").write("""#!/bin/sh
set -eu
mkdir -p /tmp/work
cd /source
export PATH=/opt/rust/bin:/usr/bin:/bin LD_LIBRARY_PATH=/opt/rust/lib LC_ALL=C HOME=/tmp/work TMPDIR=/tmp/work
export CARGO_HOME=/tmp/work/.cargo CARGO_TARGET_DIR=/tmp/work/target CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=1 CARGO_TERM_COLOR=never RUST_TEST_THREADS=1
rustc --version --verbose | head -6
cargo --config /cargo/config.toml build --frozen --target wasm32-unknown-unknown --profile guest -p paper-index 2>&1 | tail -3
sha256sum /tmp/work/target/wasm32-unknown-unknown/guest/paper_index.wasm
wc -c /tmp/work/target/wasm32-unknown-unknown/guest/paper_index.wasm
""")
os.chmod(os.path.join(OUT, "build.sh"), 0o755)
print("ok", len(pins), "crates")
