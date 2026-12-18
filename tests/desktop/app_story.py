"""Watch one agent in the packaged Mac app while the command line deploys, hurts and stops it.

The app must tell the same story as the node: alive only while three clones
answer in a fresh list, a clone that went dark, the spare that took its place,
and, once the node is off, only when the agent was last seen alive.

The agent is deployed with a CLI built from the same source and pinned to a
test signer, as cli_json.py does, into the folder the app itself manages.
Nothing here clicks a button that needs a person: deploying and stopping from
inside the window are checked by hand.

    python3 -B tests/desktop/app_story.py "$APP" [TEST_CLI]
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from cli_json import Bunker, alive, test_tools
from package_smoke import check_local_build, require

if __name__ == "__main__":
    require(len(sys.argv) in (2, 3), "Supply the packaged app and, if you have one, the test CLI")
    os.umask(0o077)
    app = Path(sys.argv[1]).absolute()
    check_local_build(app)
    given = Path(sys.argv[2]).absolute() if len(sys.argv) == 3 else None
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as tmp:
        work = Path(tmp)
        exe, vault = test_tools(work, app / "Contents/Resources/bin", given)
        (work / "agents").mkdir(mode=0o700)
        # The folder the app opens when it is started without a profile.
        (work / "electron").mkdir(mode=0o700)
        b = Bunker(exe, work / "electron/local-node", work / "agents")
        try:
            b.json("new", "story", "--lang", "c")
            deployed, took = b.json("deploy", "./story", "--minutes", "10", "--vault", vault, timeout=600)
            require(alive(deployed, "story"), "deploy didn't report an alive agent")
            print(f"CHECK deployed from the command line in {took:.0f}s", flush=True)
            subprocess.run(["node", Path(__file__).with_name("app_story.mjs"), app, b.node, exe,
                            deployed["id"]], check=True, timeout=240)
        finally:
            b.stop()
