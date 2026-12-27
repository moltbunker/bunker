"""Verify tool discovery with installed clients. No model prompts or user configuration."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

from client_config import config, require, ROOT

EXPECTED = {"bunker_" + name for name in (
    "capabilities", "build", "test", "deploy", "resume", "status", "query", "stop",
    "creations_prepare", "creations_drafts", "creations_resume", "creations_list",
    "creations_earnings", "creations_activity", "creations_claim",
    "creations_launch", "creations_launch_status",
)}


def has_tools(tools):
    names = {tool["name"] if isinstance(tool, dict) else tool for tool in tools}
    return len(tools) == len(EXPECTED) and names == EXPECTED


@contextmanager
def client(app, actor, args):
    launch = shlex.split(config(app, actor, True))
    binary = shutil.which(launch[0])
    require(binary, f"Install {actor} to verify this integration")
    with tempfile.TemporaryDirectory(dir=ROOT / ".build/mac-wasm") as work:
        env = {
            "PATH": "/opt/homebrew/bin:/usr/bin:/bin", "TERM": "dumb", "HOME": work,
            "TMPDIR": work, "CODEX_HOME": work, "CLAUDE_CONFIG_DIR": work,
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
            "DISABLE_AUTOUPDATER": "1", "DISABLE_TELEMETRY": "1",
            "ANTHROPIC_BASE_URL": "http://127.0.0.1:1",
        }
        version = subprocess.run([binary, "--version"], env=env, cwd=work, timeout=10,
                                 check=True, capture_output=True, text=True)
        print(version.stdout.strip()[:64], flush=True)
        proc = subprocess.Popen([binary, *args, *launch[1:]], cwd=work, env=env, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
        try:
            yield proc, work
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)


def send(proc, packet, accept=None):
    proc.stdin.write((json.dumps(packet) + "\n").encode())
    if not accept:
        return
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if not select.select([proc.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
            break
        line = proc.stdout.readline(2 << 20)
        require(line.endswith(b"\n"), "Unterminated client response")
        message = json.loads(line)
        if accept(message):
            return message
    raise TimeoutError("Client handshake did not finish")


def check_codex(app):
    args = ["app-server", "-c", "analytics.enabled=false", "-c", "check_for_update_on_startup=false",
            "-c", 'model_providers.offline.name="local"', "-c", 'model_provider="offline"',
            "-c", 'model_providers.offline.base_url="http://127.0.0.1:1/v1"']
    with client(app, "codex", args) as (proc, work):
        def rpc(num, method, params):
            return send(proc, {"id": num, "method": method, "params": params},
                        lambda m: m.get("id") == num and ("result" in m or "error" in m))
        rpc(1, "initialize", {"clientInfo": {"name": "bunker-check", "version": "1.0.0"},
                              "capabilities": {"experimentalApi": True}})
        send(proc, {"method": "initialized"})
        servers = rpc(2, "mcpServerStatus/list", {})["result"]["data"]
        require(any(s["name"] == "bunker" and has_tools(s["tools"]) for s in servers), "Missing tools")
        thread = rpc(3, "thread/start", {"ephemeral": True, "cwd": work, "approvalPolicy": "never",
                                         "sandbox": "read-only", "modelProvider": "offline"})
        session = {"threadId": thread["result"]["thread"]["id"], "server": "bunker"}
        time.sleep(0.5)
        # A successful capability call uses the account's real daemon even
        # under an isolated HOME. Check that method with a disposable node
        # in check_mac.py. This client must refuse caller-selected profiles.
        call = rpc(4, "mcpServer/tool/call", {**session, "tool": "bunker_capabilities",
                                             "arguments": {"profile": "invalid"}})
        require("error" in call or call.get("result", {}).get("isError"), "Expected profile refusal")
        denied = rpc(5, "mcpServer/tool/call", {**session, "tool": "bunker_build",
                                               "arguments": {"operation_id": "invalid"}})
        require("error" in denied or denied.get("result", {}).get("isError"), "Expected invalid build refusal")
        print("PASS Codex discovery, profile and invalid request refusal")


def check_claude(app):
    args = ["--bare", "--print", "--no-session-persistence", "--verbose",
            "--input-format", "stream-json", "--output-format", "stream-json"]
    with client(app, "claude-code", args) as (proc, _):
        def control(name):
            packet = {"type": "control_request", "request_id": name, "request": {"subtype": name}}
            reply = send(proc, packet, lambda m: m.get("type") == "control_response"
                         and m["response"].get("request_id") == name)
            return reply["response"]["response"]
        control("initialize")
        for _ in range(5):
            time.sleep(0.7)
            for server in control("mcp_status")["mcpServers"]:
                if server["name"] == "bunker" and server["status"] == "connected":
                    require(has_tools(server["tools"]) and server["serverInfo"]["name"] == "bunker-local",
                            "Unexpected MCP server")
                    print(f"PASS Claude Code connection and {len(EXPECTED)} tools")
                    return
        raise RuntimeError("Claude Code did not connect")


if __name__ == "__main__":
    os.umask(0o077)
    bundle = Path(sys.argv[1]).absolute()
    check_codex(bundle)
    check_claude(bundle)
