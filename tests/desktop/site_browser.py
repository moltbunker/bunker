"""Check both site CLI modes in a fresh Chrome profile on Apple silicon."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import tempfile

from cli_json import Bunker, alive, test_tools
from package_smoke import check_local_build, require

CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")


@contextmanager
def local_server(cli, manifest, *args):
    with subprocess.Popen([cli.exe, "site", *args, "--watch-stdin", "--node", cli.node, "--json"],
                          cwd=cli.cwd, env={}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as server:
        try:
            require(select.select([server.stdout], [], [], 35)[0], "Website did not start")
            line = server.stdout.readline(1024)
            require(line, "Website closed before announcing a URL")
            ready = json.loads(line)
            require(ready["manifest"] == manifest and
                    re.fullmatch(r"http://127[.]0[.]0[.]1:[1-9][0-9]{3,4}/", ready["url"]),
                    "Expected the reviewed website on loopback")
            yield ready["url"]
        finally:
            server.stdin.close()
            try:
                require(server.wait(timeout=8) == 0, "Website did not exit on stdin close")
            except subprocess.TimeoutExpired:
                server.terminate()
                raise


def visit(work, origin):
    # The fixture has no external content. Force a new browser and empty cache
    # so the live visit cannot accidentally use preview resources.
    with tempfile.TemporaryDirectory(dir=work) as home:
        page = subprocess.run([
            CHROME, "--headless", "--no-first-run", "--no-default-browser-check",
            "--disable-background-networking", "--disable-sync", "--disable-extensions",
            "--disable-default-apps", "--disable-component-update", "--disable-breakpad",
            "--no-proxy-server", "--no-pings", "--password-store=basic", "--use-mock-keychain",
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
            f"--user-data-dir={home}", "--dump-dom", origin + "atlas/"],
            env={"HOME": home, "TMPDIR": home, "PATH": os.environ["PATH"]},
            cwd=home, capture_output=True, timeout=60, check=True)
        require(b'data-result="verified"' in page.stdout, "Chrome failed to render CSS, script or image")


def exercise(work, payload):
    exe, vault = test_tools(work, payload)
    cli = Bunker(exe, work / "node", work)
    public = work / "public"
    (public / "atlas").mkdir(parents=True)
    (public / "index.html").write_text('<!doctype html><a href="atlas/">Atlas</a>')
    (public / "atlas/index.html").write_text(
        '<!doctype html><title>Lunar chart</title><link rel="stylesheet" href="../styles.css">'
        '<body><img alt="Moon" src="/moon.svg"><script src="../test.js"></script></body>')
    (public / "styles.css").write_text("body{color:rgb(18,34,56)}")
    (public / "test.js").write_text("""
        window.addEventListener("load", () => {
          const image = document.images[0];
          if (image.complete && image.naturalWidth === 480 && image.naturalHeight === 320 &&
              getComputedStyle(document.body).color === "rgb(18, 34, 56)") {
            document.body.dataset.result = "verified";
          }
        });
    """)
    asset = ('<svg xmlns="http://www.w3.org/2000/svg" width="480" height="320"><desc>' +
             "lunar survey " * 90000 + '</desc><circle cx="240" cy="160" r="80" fill="gold"/></svg>')
    (public / "moon.svg").write_text(asset)
    try:
        folder = work / "atlas"
        build, _ = cli.json("site", "pack", public, "--out", folder)
        require(build["files"] == 5 and build["pages"] == 2 and
                hashlib.sha256((folder / "agent.wasm").read_bytes()).hexdigest() == build["component"],
                "Unexpected website package")
        public.rename(work / "hidden-source")
        with local_server(cli, build["manifest"], "preview", folder, "--sha256", build["component"]) as origin:
            visit(work, origin)
        print("PASS Chrome preview with JavaScript, CSS and large image", flush=True)
        args = ["site", "deploy", folder, "--minutes", "10", "--vault", vault,
                "--receipt-sha256", build["receipt"], "--sha256"]
        cli.refused(*args, build["receipt"])
        deployed, _ = cli.json(*args, build["component"], timeout=180)
        require(alive(deployed, "atlas"), "Expected the site on three clones")
        folder.rename(work / "hidden-build")
        with local_server(cli, build["manifest"], "serve", "atlas", "--release", deployed["release_sha256"]) as origin:
            visit(work, origin)
        print("PASS Chrome from three active clones without the source or package folder")
    finally:
        cli.stop()


if __name__ == "__main__":
    require(len(sys.argv) == 2 and CHROME.is_file(), "Supply the local package on a Mac with Chrome")
    app = Path(sys.argv[1]).absolute()
    check_local_build(app)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="bunker-package-", dir="/private/tmp") as tmp:
        exercise(Path(tmp), app / "Contents/Resources/bin")
