"""Drive the packaged website picker, preview and local signed deployment."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from package_smoke import ROOT, check_local_build, require
from wasm_setup import agents, cli, prepare_input, start_node, stop_node


def public_files(folder):
    folder.mkdir(mode=0o755)
    (folder / "index.html").write_text("""<!doctype html>
<html lang="en"><title>Orbital atlas</title>
<link rel="stylesheet" href="/atlas.css">
<body><main><small>FIELD NOTES &nbsp; / &nbsp; 01</small>
<h1>Orbital atlas</h1><p>Three observations of the night sky.</p>
<a href="/moon.html">Open the lunar map</a></main>
<script>document.body.style.background = 'red'</script></body></html>""")
    (folder / "atlas.css").write_text("""
body { background:#17304e; color:white; font:20px system-ui; margin:0 }
main { padding:50px } h1 { font-size:52px; margin:18px 0 0 }
small { color:#bcd9f1 } a { color:#fff; font-weight:600 }
""")
    (folder / "moon.html").write_text("""<!doctype html><title>Moon</title>
<img alt="The Moon" width="300" src="/moon.svg"><a href="/">Atlas</a>""")
    # Include a genuine multi-chunk asset without relying on third-party files.
    (folder / "moon.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" width="300" height="300"><desc>' +
        "Core sample. " * 26000 + '</desc><circle cx="150" cy="150" r="128" fill="#efcca2"/></svg>')


def exercise(work, bundle):
    resources = bundle / "Contents/Resources"
    payload = resources / "bin"
    prepare_input(work, payload)
    public_files(work / "public pages")
    node, profile = start_node(work, payload)
    host = ROOT / "apps/desktop/.vite/electron-test/Electron.app/Contents/MacOS/Electron"
    try:
        result = subprocess.run(
            [host, f"--user-data-dir={work / 'electron'}", "--disable-background-networking",
             "--disable-component-update", Path(__file__).with_suffix(".cjs")],
            cwd=work, stdin=subprocess.DEVNULL, capture_output=True, timeout=220, text=True,
            env={"HOME": str(work), "TMPDIR": str(work), "BUNKER_SITE_RESOURCES": str(resources)})
        for line in result.stderr.splitlines():
            if line.startswith("SITE_CHECK "):
                print(line[:180], flush=True)
        require(not result.returncode and "SITE_OK" in result.stdout, "Website desktop flow failed")
        [agent] = agents(payload, profile)
        build = work / "Orbital atlas"
        receipt = json.loads((build / "receipt.json").read_bytes())
        require(receipt["profile"] == "local-site-v1" and agent["component_sha256"] == receipt["component_sha256"]
                and agent["activation_sha256"] and agent["name"] == "orbital-atlas" and agent["state"] == "serving"
                and [item["state"] for item in agent["clones"]] == ["serving"] * 3,
                "The CLI could not confirm the same signed site on three clones")
        address = cli(payload, "site", "address", agent["id"], "--node", profile, "--json")
        require(address["url"] == agent["site_url"] and address["release"] == agent["release_sha256"]
                and address["url"] == (work / "address.txt").read_text(),
                "The copied address does not match the CLI and the active site")
        print("PASS cancelled picker, tamper refusal, isolated preview, package review, signed release, separate activation,"
              " three clones serving, address copy and local viewer")
    finally:
        stop_node(payload, profile, node)
        shots = Path(tempfile.mkdtemp(dir=ROOT / ".build/mac-app", prefix="site-"))
        for image in work.glob("*.png"):
            shutil.copyfile(image, shots / image.name)
        print("Screens", shots, flush=True)


if __name__ == "__main__":
    require(len(sys.argv) == 2, "Supply the packaged app")
    os.umask(0o077)
    app = Path(sys.argv[1]).absolute()
    check_local_build(app)
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as tmp:
        exercise(Path(tmp), app)
