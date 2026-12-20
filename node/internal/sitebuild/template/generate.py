"""Rebuild the fixed public data reader. No website is read or run here."""
from base64 import b64encode
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

template = Path(__file__).resolve().parent
root = template.parents[3]
if subprocess.check_output(["wat2wasm", "--version"]).strip() != b"1.0.39":
    raise SystemExit("Use WABT 1.0.39 for the reproducible static reader")
with TemporaryDirectory() as work:
    core = Path(work) / "site.wasm"
    subprocess.run(["wat2wasm", template / "site.wat", "-o", core], check=True)
    component = subprocess.check_output([
        "cargo", "run", "--locked", "--offline", "-p", "bunker-wasm",
        "--example", "site_template", "--", core], cwd=root)
    (template / "site.b64").write_bytes(b64encode(component) + b"\n")
