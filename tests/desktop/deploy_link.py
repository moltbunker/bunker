"""Deploy an agent from a link to a public repository, with a stand-in for GitHub.

A small server on this computer plays both GitHub hosts. The test CLI is
linked to use it. The repository holds a project from `bunker new`, plus an
install script, a Makefile and a package file that nothing may ask for.

Shown here: the agent deploys from the link and shows the exact commit it
came from, also in the app's window; only three small requests are made; a
project that can't be built and a repository without a project are refused
before the builder starts. With following on, a new commit is built and shown
while the old version keeps running, a commit is built once, one that can't
be built is said so, and the daemon looks by itself after it starts.

    python3 -B tests/desktop/deploy_link.py "$APP"
"""
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

from cli_json import Bunker, alive, test_tools
from package_smoke import check_local_build, require

COMMIT = "5ca1ab1e" * 5
SECOND, BROKEN, THIRD = "c0ffee11" * 5, "deadbeef" * 5, "0ddba11c" * 5
REPO = "moltbunker/prover"


class StandIn(http.server.BaseHTTPRequestHandler):
    head, commits, asked = COMMIT, {}, []

    def do_GET(self):
        StandIn.asked.append(self.path)
        body = None
        if self.path == f"/api/repos/{REPO}/commits/HEAD" and self.headers["Accept"] == "application/vnd.github.sha":
            body = StandIn.head.encode()
        elif self.path.startswith(f"/raw/{REPO}/"):
            commit, _, name = self.path.removeprefix(f"/raw/{REPO}/").partition("/")
            body = StandIn.commits.get(commit, {}).get(name)
        self.send_response(200 if body is not None else 404)
        self.end_headers()
        self.wfile.write(body or b"")

    def log_message(self, *_):
        pass


def refused(b, *args):
    """A refused deploy: exit 1, nothing on standard output, and the JSON error after the progress lines."""
    run, _ = b.run("deploy", *args, "--name", "other", "--json")
    require(run.returncode == 1 and run.stdout == b"", "A refused link wasn't refused cleanly")
    return json.loads(run.stderr.decode("utf8").strip().splitlines()[-1])["error"]


def exercise(work, app):
    payload = app / "Contents/Resources/bin"
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), StandIn)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    exe, vault = test_tools(work, payload, flags=f" -X main.testGitHub=http://127.0.0.1:{server.server_port}")
    (work / "agents").mkdir(mode=0o700)
    # The folder the app opens when it is started without a profile.
    (work / "electron").mkdir(mode=0o700)
    b = Bunker(exe, work / "electron/local-node", work / "agents")
    link = f"https://github.com/{REPO}"
    source = f"github.com/{REPO}@{COMMIT}"
    try:
        made, _ = b.json("new", "prover", "--lang", "c")
        folder = Path(made["folder"])
        project = (folder / "bunker.json").read_bytes()
        code = (folder / "agent.c").read_bytes()
        StandIn.commits = {
            COMMIT: {
                "bunker.json": project, "agent.c": code,
                "install.sh": b"#!/bin/sh\nexit 1\n", "Makefile": b"all:\n\tfalse\n",
                "package.json": b'{"scripts":{"postinstall":"false"}}',
                "cobol/bunker.json": project.replace(b'"c"', b'"cobol"'),
            },
            SECOND: {"bunker.json": project, "agent.c": code + b"/* second */\n"},
            BROKEN: {"bunker.json": project.replace(b'"c"', b'"cobol"'), "agent.c": code},
            THIRD: {"bunker.json": project, "agent.c": code + b"/* third */\n"},
        }

        plan, _ = b.json("deploy", link, "--plan", timeout=600)
        require(plan["deployed"] is False and plan["source"] == source and plan["name"] == "prover",
                "The plan didn't name the exact commit")
        want = [f"/api/repos/{REPO}/commits/HEAD", f"/raw/{REPO}/{COMMIT}/bunker.json", f"/raw/{REPO}/{COMMIT}/agent.c"]
        require(StandIn.asked == want, f"The fetch asked for {StandIn.asked}")
        print("CHECK plan from a link", {"source": plan["source"], "requests": len(StandIn.asked)}, flush=True)

        deployed, took = b.json("deploy", link, "--follow", "--minutes", "10", "--vault", vault, timeout=600)
        require(alive(deployed, "prover") and deployed["source"] == source and deployed["follow"] == "HEAD",
                "The agent from the link isn't alive with its source")
        shown, _ = b.json("show", "prover")
        listed, _ = b.json("ls")
        require(shown["source"] == source and [a.get("source") for a in listed] == [source],
                "show and ls lost the source")
        text, _ = b.run("show", "prover")
        require(f"github.com/{REPO}, commit {COMMIT[:12]}" in text.stdout.decode(), "show doesn't say where the agent came from")
        answer, _ = b.json("ask", "prover", "bunker")
        require(answer["reply"] == "BUNKER", "The agent from the link gave another answer")
        print(f"CHECK deployed from a link in {took:.0f}s", {"source": shown["source"], "reply": answer["reply"]}, flush=True)

        window = ["node", Path(__file__).with_name("deploy_link.mjs"), app, b.node, deployed["id"],
                  f"github.com/{REPO}, commit {COMMIT[:12]}", "the main branch on GitHub"]
        subprocess.run(window, check=True, timeout=120)

        # Refusals come before the builder: one or two requests and no build folder.
        sources = work / "electron/sources"
        before = sorted(str(p) for p in sources.rglob("*"))
        StandIn.asked.clear()
        error = refused(b, f"{link}/tree/{COMMIT}/cobol")
        require("can't build" in error and StandIn.asked == [f"/raw/{REPO}/{COMMIT}/cobol/bunker.json"],
                f"An unsupported project wasn't refused first: {error}")
        StandIn.asked.clear()
        error = refused(b, f"{link}/tree/{COMMIT}/docs")
        require("no bunker.json in docs" in error and len(StandIn.asked) == 1, f"A folder without a project: {error}")
        error = refused(b, "https://github.com/moltbunker/missing")
        require("no public repository" in error, f"A missing repository: {error}")
        error = refused(b, "http://github.com/moltbunker/prover")
        require("https" in error, f"A plain http link: {error}")
        require(sorted(str(p) for p in sources.rglob("*")) == before, "A refused link left files behind")
        print("CHECK refused before a build", {"unsupported": True, "no_project": True, "missing": True, "http": True}, flush=True)

        # Following. Nothing newer: one small request and no note.
        def looked():
            StandIn.asked.clear()
            found, _ = b.json("follow", "--check", timeout=600)
            return found, len(StandIn.asked)
        require(looked() == ([{"name": "prover", "result": "current"}], 1), "A look at the running commit found something")

        # A new commit is built and noted. What runs stays as it is.
        StandIn.head = SECOND
        second = f"github.com/{REPO}@{SECOND}"
        require(looked() == ([{"name": "prover", "result": "built", "update": second}], 3), "The new commit wasn't built")
        shown, _ = b.json("show", "prover")
        require(shown["update"] == second and shown["update_built"] is True and shown["source"] == source
                and shown["release_sha256"] == deployed["release_sha256"] and alive(shown, "prover"),
                "The new version changed the running agent")
        words = b.run("show", "prover")[0].stdout.decode()
        require(f"commit {SECOND[:12]} is built and tested. It is not live" in words
                and f"bunker retire prover, then bunker deploy https://github.com/{REPO}/tree/{SECOND}" in words,
                "show doesn't ask the owner about the new version")
        answer, _ = b.json("ask", "prover", "still")
        require(answer["reply"] == "STILL", "The old version stopped answering")
        # The same commit is not built again, and its link deploys that exact version.
        require(looked() == ([{"name": "prover", "result": "built", "update": second}], 1), "A commit was built twice")
        plan, _ = b.json("deploy", f"https://github.com/{REPO}/tree/{SECOND}", "--plan", "--name", "next", timeout=600)
        require(plan["source"] == second and plan["deployed"] is False, "The new version's link doesn't plan")
        print("CHECK a new commit was built and is not live", {"update": shown["update"], "running": shown["source"]}, flush=True)
        subprocess.run([*window, f"Commit {SECOND[:12]} is built and tested. It is not live. To go live, from a terminal: "
                        f"bunker retire prover, then bunker deploy https://github.com/{REPO}/tree/{SECOND}"], check=True, timeout=120)

        # A commit that can't be built costs two requests and no build.
        StandIn.head = BROKEN
        found, asked = looked()
        require(found[0]["result"] == "not_built" and found[0]["update"] == f"github.com/{REPO}@{BROKEN}"
                and "can't build" in found[0]["reason"] and asked == 2, f"A commit Bunker can't build: {found}")
        shown, _ = b.json("show", "prover")
        require(shown["update"] == f"github.com/{REPO}@{BROKEN}" and "update_built" not in shown, "A refused commit reads as built")
        require("can't be built on this computer" in b.run("show", "prover")[0].stdout.decode(), "show hides the refused commit")
        print("CHECK a commit that can't be built is said so", {"requests": asked}, flush=True)

        # The node keeps all of it across a restart, and looks by itself a minute after it starts.
        StandIn.head = THIRD
        b.run("daemon", "stop", timeout=30)
        b.run("daemon", "start", timeout=60)
        again, _ = b.json("show", "prover")
        require(again["source"] == source and again["id"] == deployed["id"] and again["follow"] == "HEAD"
                and again["update"] == f"github.com/{REPO}@{BROKEN}", "A restart lost the source or what it follows")
        print("CHECK source and follow kept across a restart", {"source": again["source"]}, flush=True)
        end = time.monotonic() + 150
        while again.get("update") != f"github.com/{REPO}@{THIRD}":
            require(time.monotonic() < end, "The daemon never looked by itself")
            time.sleep(3)
            again, _ = b.json("show", "prover")
        require(again["update_built"] is True and again["source"] == source and alive(again, "prover"),
                "The daemon's own look changed the running agent")
        print("CHECK the daemon looked by itself", {"update": again["update"]}, flush=True)

        off, _ = b.json("follow", "prover", "--off")
        require("follow" not in off and "update" not in off, "Following didn't turn off")
        require(looked() == ([], 0), "A look went out with following off")
        on, _ = b.json("follow", "prover", "--branch", "main")
        require(on["follow"] == "main" and "update" not in on, "Following a branch didn't turn on")
        print("CHECK following turns off and on", {"follow": on["follow"]}, flush=True)

        b.json("retire", "prover", "--yes")
    finally:
        b.stop()
        server.shutdown()
    print("PASS deployed from a link, showed its exact commit, built new commits without going live "
          "and refused what it can't build", flush=True)


if __name__ == "__main__":
    require(len(sys.argv) == 2, "Supply the packaged app")
    os.umask(0o077)
    app = Path(sys.argv[1]).absolute()
    check_local_build(app)
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as tmp:
        exercise(Path(tmp), app)
