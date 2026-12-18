"""Small offline negative checks for the two Mac source recipes."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/desktop"))
sys.path.insert(0, str(ROOT / "runtime/builder/recipes"))
from package_smoke import check_local_build, require
from rust import project_files
from wasm_setup import stop_node


def refuse(cli, root, name, source):
    dest = root / name
    body = json.dumps({"source": source, "input": ""}, separators=(",", ":")).encode()
    args = [cli, "--node", root / "node", "wasm", "create", "--public", "--language", "typescript", "--route", "upper",
            "--sha256", hashlib.sha256(source.encode()).hexdigest(), "--out", dest,
            "--expect-sha256", hashlib.sha256(b"").hexdigest()]
    result = subprocess.run(args, cwd=root, env={}, input=body, capture_output=True, timeout=100)
    stage = next((s for s in ("input", "capacity", "toolchain", "timeout", "destination", "mismatch",
                              "compile", "cancelled", "validation", "test")
                  if result.stderr.strip() == ("wasm_create_" + s).encode()), "unknown")
    require(result.returncode == 1 and result.stderr.strip() == b"wasm_create_compile" and not result.stdout,
            f"Missing compile refusal for {name} (exit {result.returncode}, stage {stage}, request={dest.exists()})")
    require({p.name for p in dest.iterdir()} == {"request.json", "agent.ts"}, "Unexpected artifacts")
    retry = subprocess.run(args, cwd=root, env={}, input=body, capture_output=True, timeout=12)
    require(retry.returncode == 1 and retry.stderr.strip() == b"wasm_create_destination",
            "A spent build directory must stay closed")
    print("PASS", name, "and retry refusal", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    bundle = Path(sys.argv[1]).absolute()
    check_local_build(bundle)
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-recipe-") as work:
        root = Path(work)
        for name, _, data in project_files(ROOT / "runtime/builder/recipes/rust"):
            (root / name).write_bytes(data + (b"\n" if name == "Cargo.lock" else b""))
        try:
            list(project_files(root))
        except ValueError as exc:
            require("changed Rust recipe file Cargo.lock" in str(exc), "Wrong lockfile refusal")
        else:
            raise RuntimeError("Changed Rust lockfile passed")
        print("PASS changed Rust lockfile rejected before packaging")
        cli = bundle / "Contents/Resources/bin/bunker"
        entry = "export function handle(r: Uint8Array, x: Uint8Array, y: Uint8Array): number"
        try:
            refuse(cli, root, "type-error", entry + " { const n: boolean = 0; return 0; }")
            refuse(cli, root, "import", 'import "./other";\n' + entry + " { return 0; }")
        finally:
            stop_node(cli.parent, root / "node")
