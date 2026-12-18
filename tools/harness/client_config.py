"""Print settings for one verified Mac package without changing any client file."""
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/desktop"))
from package_smoke import check_local_build, require


def config(app, actor, command):
    check_local_build(app)
    exe = str(app / "Contents/Resources/bin/bunker")
    args = ["harness", "mcp", "--actor", actor]
    # Discovery is offline. Calling a tool here could start the user's node
    # just to print a command or settings.
    probe = (b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}\n'
             b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
             b'{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n')
    check = subprocess.run([exe, *args], env={}, input=probe, timeout=12, capture_output=True, check=True)
    hello, listing = (json.loads(row) for row in check.stdout.splitlines())
    names = {tool["name"] for tool in listing["result"]["tools"]}
    require(hello["result"]["serverInfo"]["name"] == "bunker-local" and
            {"bunker_capabilities", "bunker_build", "bunker_deploy"} <= names, "Missing bundled agent adapter")
    if actor == "codex":
        fields = {"command": exe, "args": args, "tool_timeout_sec": 480}
        if command:
            invocation = ["codex"]
            for key, value in fields.items():
                invocation.extend(["-c", f"mcp_servers.bunker.{key}={json.dumps(value, ensure_ascii=False)}"])
            return shlex.join(invocation)
        values = [f"{key} = {json.dumps(value, ensure_ascii=False)}" for key, value in fields.items()]
        return "\n".join(["[mcp_servers.bunker]", *values])
    settings = {"mcpServers": {"bunker": {"type": "stdio", "command": exe, "args": args}}}
    if command:
        return shlex.join(["claude", "--mcp-config", json.dumps(settings), "--strict-mcp-config"])
    return json.dumps(settings, indent=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("actor", choices=("codex", "claude-code"))
    parser.add_argument("--command", action="store_true", help="Print a one-session launcher command")
    parser.add_argument("--launch", action="store_true", help="Start a single user-selected client in this folder")
    options = parser.parse_args()
    settings = config(options.app.absolute(), options.actor, options.command or options.launch)
    if options.launch:
        argv = shlex.split(settings)
        os.execvp(argv[0], argv)
    print(settings)
