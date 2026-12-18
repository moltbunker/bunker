"""Audit or send only build inputs to the operator's private Linux host."""
import argparse
import hashlib
import io
from pathlib import Path
import re
import shlex
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[2]
FILES = (
    "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "Makefile", "agent.wit", "paper-index.yaml",
    "node/go.mod", "node/go.sum", "node/internal/records/testdata/plan.hex",
    "node/internal/runtime/worker.sb", "sdk/rust/paper-index/component.sha256",
    "tests/native-linux/build.sh", "tests/native-linux/delegated.sh",
    "tests/fixtures/control-status.hex", "tests/fixtures/control-status.json", "tests/fixtures/node.toml",
    "tests/fixtures/papers.json", "tests/fixtures/papers.tsv", "tests/fixtures/plan.cbor.hex",
    "tests/fixtures/plan.json", "tests/fixtures/worker-result.hex",
)
GLOBS = (
    "node/cmd/**/*.go", "node/internal/**/*.go", "node/internal/storage/migrations/*.sql",
    "node/internal/storage/queries/*.sql", "runtime/**/*.rs", "runtime/**/Cargo.toml",
    "sdk/rust/**/*.rs", "sdk/rust/**/Cargo.toml", "protocol/protobuf/bunker/*/v1/*.proto",
)
VM_FILES = (
    "tests/native-linux/with-kvm.sh", "tests/linux/kernel.py", "tests/linux/run.py",
    "tests/linux/paper/paper.py", "tests/linux/paper/init.go",
)
SSH = [
    "/usr/bin/ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
    "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=8", "-o", "ConnectionAttempts=1",
    "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes",
    "-o", "ControlPath=none",
]
REMOTE = """set -eu
umask 077
test "$(id -u)" != 0
test "$(uname -sm)" = "Linux x86_64"
base="$HOME/bunker-linux"
if ! test -e "$base"; then
    mkdir -m 700 "$base"
    printf '1\\n' > "$base/.native-build-v1"
fi
test ! -L "$base"
test "$(stat -c '%u:%a' "$base")" = "$(id -u):700"
test -f "$base/.native-build-v1"
test ! -L "$base/.native-build-v1"
test "$(cat "$base/.native-build-v1")" = 1
test ! -L "$base/cache"
mkdir -p -m 700 "$base/cache"
test "$(stat -c '%u:%a' "$base/cache")" = "$(id -u):700"
run=$(mktemp -d "$base/run.XXXXXXXX")
cd "$run"
printf 'Native build %s\\n' "${run##*/}"
tar -xzf - --no-same-owner --no-same-permissions
printf '%s  MANIFEST.sha256\\n' @HASH@ | sha256sum --check --status
sha256sum --check --quiet MANIFEST.sha256
exec /usr/bin/env -i HOME="$base/cache" LANG=C.UTF-8 PATH=/usr/bin:/bin \\
  XDG_RUNTIME_DIR="/run/user/$(id -u)" /usr/bin/timeout 2400 /bin/bash tests/native-linux/@SCRIPT@
"""


def snapshot(kvm=False):
    names = set(FILES)
    if kvm:
        names.update(VM_FILES)
    for pattern in GLOBS:
        names.update(path.relative_to(ROOT).as_posix() for path in ROOT.glob(pattern))
    result = {}
    total = 0
    for name in sorted(names):
        path = ROOT / name
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._/-]*", name) or not path.is_file():
            raise SystemExit("Unexpected build input")
        if path.resolve(strict=True) != path or path.stat().st_nlink != 1:
            raise SystemExit("Linked build input")
        if any(part.startswith(".") or part in {"target", "vendor", "node_modules"} for part in path.parts[len(ROOT.parts):]):
            raise SystemExit("Unexpected hidden or cached input")
        total += path.stat().st_size
        if total > 12 << 20 or path.stat().st_size > 2 << 20:
            raise SystemExit("Oversized source snapshot")
        data = path.read_bytes()
        if b"\x00" in data or re.search(rb"-----BEGIN [^-]*PRIVATE KEY-----", data):
            raise SystemExit("Unexpected binary or private key in source")
        result[name] = data
    result["MANIFEST.sha256"] = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in result.items()
    ).encode()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["manifest", "check", "run"])
    parser.add_argument("host", nargs="?")
    parser.add_argument("--kvm", action="store_true", help="Also test in a disposable KVM guest")
    args = parser.parse_args()
    files = snapshot(args.kvm)
    digest = hashlib.sha256(files["MANIFEST.sha256"]).hexdigest()
    if args.action == "manifest":
        print(files["MANIFEST.sha256"].decode(), end="")
        return
    print(f"{len(files)-1} files, {sum(map(len, files.values()))} bytes, manifest {digest}", flush=True)
    if args.action == "check":
        return
    if not re.fullmatch(r"[a-z][a-z0-9_-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*", args.host or ""):
        raise SystemExit("Supply user@host")
    reviewed = ROOT / ".build" / ("kvm-inputs.sha256" if args.kvm else "native-inputs.sha256")
    if not reviewed.is_file() or reviewed.is_symlink() or reviewed.read_bytes() != files["MANIFEST.sha256"]:
        raise SystemExit("Source snapshot changed or missing. Review and refresh the input manifest.")
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.mode, entry.size = 0o600, len(data)
            tar.addfile(entry, io.BytesIO(data))
    script = "with-kvm.sh" if args.kvm else "build.sh"
    command = "/bin/bash -c " + shlex.quote(REMOTE.replace("@HASH@", digest).replace("@SCRIPT@", script))
    result = subprocess.run([*SSH, args.host, command], input=archive.getvalue(), timeout=2460)
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
