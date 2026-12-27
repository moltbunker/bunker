"""Rehearse the host SDKs and MCP with disposable homes. No signing or browser."""

import argparse
import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]


async def check_mcp(binary, cases, expected):
    env = {"HOME": os.environ["HOME"], "BUNKER_CREATIONS_PORT": "14310"}
    if os.environ.get("BUNKER_CREATIONS_ORIGIN") == "http://127.0.0.1:14532":
        env.update({k: os.environ[k] for k in ("BUNKER_CREATIONS_ORIGIN", "BUNKER_CREATIONS_DEPLOYMENT")})
    proc = await asyncio.create_subprocess_exec(
        binary, "creations", "mcp", env=env,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, limit=2 << 20,
    )

    async def rpc(method, params=None, notify=False):
        packet = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if not notify:
            packet["id"] = 1
        proc.stdin.write(json.dumps(packet).encode() + b"\n")
        await proc.stdin.drain()
        if not notify:
            row = await asyncio.wait_for(proc.stdout.readline(), 16)
            return json.loads(row)["result"]

    async def call(q):
        result = await rpc("tools/call", {
            "name": "bunker_creations_" + q["action"],
            "arguments": {k: v for k, v in q.items() if k != "action"},
        })
        if result["isError"]:
            raise RuntimeError("MCP failed for " + q["action"])
        return result["structuredContent"]

    try:
        await rpc("initialize", {"protocolVersion": "2025-06-18"})
        await rpc("notifications/initialized", notify=True)
        if len((await rpc("tools/list"))["tools"]) != 9:
            raise RuntimeError("Unexpected standalone discovery")
        if (await call({"action": "drafts"})).get("drafts"):
            raise RuntimeError("MCP saw local client drafts")
        for q, other in zip(cases, expected):
            current = await call(q)
            for row in (other, current):
                for draft in row.get("drafts", []):
                    draft.pop("createdAt")
            if current != other:
                raise RuntimeError("SDK and MCP disagree for " + q["action"])
    finally:
        proc.stdin.close()
        try:
            await asyncio.wait_for(proc.wait(), 2)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
    if proc.returncode:
        raise RuntimeError("MCP exit failure")


def check(binary, account, pool):
    sys.path.insert(0, str(ROOT / "sdk/python"))
    from bunker_creations import Client

    with tempfile.TemporaryDirectory() as home, patch.dict(
        os.environ, HOME=str(Path(home).resolve()), BUNKER_CREATIONS_PORT="14310"
    ):
        client = Client(binary)
        q = {"action": "prepare", "agent": "3-stars", "name": "Pulsar Scout",
             "symbol": "PULS", "category": "Research", "description": "Read & compare"}
        direct = os.environ.get("BUNKER_CREATIONS_ORIGIN") == "http://127.0.0.1:14532"
        if direct:
            q["name"] = "Local pulse"
        draft = client.request(q)
        cases = [q, {"action": "drafts"}, {"action": "resume", "id": draft["drafts"][0]["id"]}]
        if account:
            cases.extend({"action": op, "account": account} for op in ("list", "earnings", "activity"))
            if pool:
                cases.append({"action": "claim", "account": account, "poolId": pool})
        if direct:
            cases.extend({"action": op, "id": draft["drafts"][0]["id"], "account": "0x" + "1" * 40}
                         for op in ("launch", "launch_status"))
        expected = [client.request(case) for case in cases]
        if direct and (expected[-1]["status"] != "finalized" or expected[-2]["agentId"] != expected[-1]["agentId"]):
            raise RuntimeError("Incorrect V3 launch identity or status")
        for case, reply in zip(cases, expected):
            if asyncio.run(client.request_async(case)) != reply:
                raise RuntimeError("Python clients disagree for " + case["action"])
        asyncio.run(check_mcp(binary, cases, expected))
        print(f"PASS sync/async Python and MCP, {len(cases)} actions each", flush=True)

    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOPROXY="off",
               BUNKER_CREATIONS_TEST_BINARY=binary, BUNKER_CREATIONS_TEST_ACCOUNT=account,
               BUNKER_CREATIONS_TEST_POOL=pool, BUNKER_CREATIONS_PORT="14310")
    env.setdefault("GOCACHE", str(ROOT / ".build/creations/go-cache"))
    subprocess.run(["go", "test", "-mod=readonly", "-count=1", "-v", "."],
                   cwd=ROOT / "sdk/go/creations", env=env, check=True, timeout=120)
    subprocess.run([ROOT / "node_modules/.bin/vitest", "run", "sdk/typescript/src/creations.test.ts"],
                   cwd=ROOT, env=env, check=True, timeout=120)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--account", default="", help="Public wallet on the disposable local catalog")
    parser.add_argument("--pool", default="", help="Owned pool with a positive claimable balance")
    args = parser.parse_args()
    if args.pool and not args.account:
        parser.error("--pool requires --account")
    check(str(args.binary.resolve(strict=True)), args.account, args.pool)
