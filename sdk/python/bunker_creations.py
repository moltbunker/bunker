"""Host client for public Creations data. The browser handles owner review."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
from typing import Any, Literal, TypedDict, Union, cast


class _Prepare(TypedDict):
    action: Literal["prepare"]
    name: str
    symbol: str


class Prepare(_Prepare, total=False):
    agent: str
    category: Literal["Research", "Monitoring", "Development", "Creative", "Other"]
    description: str


class Drafts(TypedDict):
    action: Literal["drafts"]


class Resume(TypedDict):
    action: Literal["resume"]
    id: str


class Catalog(TypedDict):
    action: Literal["list", "earnings", "activity"]
    account: str


class Claim(TypedDict):
    action: Literal["claim"]
    account: str
    poolId: str


class Launch(TypedDict):
    action: Literal["launch", "launch_status"]
    id: str
    account: str


Request = Union[Prepare, Drafts, Resume, Catalog, Claim, Launch]


class _Label(TypedDict, total=False):
    agent: str


class Draft(_Label):
    id: str
    name: str
    symbol: str
    category: str
    description: str
    createdAt: int


class Market(TypedDict):
    poolId: str
    agentId: str
    name: str
    symbol: str
    creator: str
    token: str
    earned: str
    claimed: str
    claimable: str


class Event(TypedDict):
    kind: str
    hash: str
    block: int
    time: int


class _Result(TypedDict):
    version: Literal[1]
    action: str


class Result(_Result, total=False):
    drafts: list[Draft]
    markets: list[Market]
    events: list[Event]
    reviewUrl: str
    chainId: Literal[84532]
    deployment: str
    account: str
    agentId: str
    status: Literal["not_found", "recent", "finalized"]
    token: str
    poolId: str


class CreationsError(Exception):
    """No fields or diagnostics from the CLI are included."""


_FIELDS = {
    "prepare": {"name", "symbol"}, "drafts": set(), "resume": {"id"},
    "list": {"account"}, "earnings": {"account"}, "activity": {"account"},
    "claim": {"account", "poolId"},
    "launch": {"id", "account"}, "launch_status": {"id", "account"},
}
_MAX_REPLY = 512 * 1024 + 1


def _hex(value: str, digits: int) -> bool:
    return bool(re.fullmatch(rf"0x[0-9a-fA-F]{{{digits}}}", value) and value[2:].strip("0"))


def _encode(q: dict[str, str]) -> bytes:
    action = q.get("action", "")
    if not all(type(v) is str for v in q.values()) or action not in _FIELDS:
        raise CreationsError("Invalid request")
    required = {"action"} | _FIELDS[action]
    optional = {"agent", "category", "description"} if action == "prepare" else set()
    if not required <= q.keys() <= required | optional:
        raise CreationsError("Invalid request fields")
    if ("account" in q and not _hex(q["account"], 40) or
            "poolId" in q and not _hex(q["poolId"], 64) or
            "id" in q and not re.fullmatch("[a-f0-9]{32}", q["id"])):
        raise CreationsError("Invalid public identifier")
    try:
        data = json.dumps({"version": 1, **q}, ensure_ascii=False, separators=(",", ":")).encode()
    except UnicodeError:
        raise CreationsError("Invalid request text") from None
    if len(data) > 8192:
        raise CreationsError("Request too large")
    return data


def _unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(items)
    if len(items) != len(obj):
        raise ValueError
    return obj


def _profile(data: bytes, env: dict[str, str]) -> tuple[str, str]:
    pin = json.loads(data.decode(), object_pairs_hook=_unique)
    if (not isinstance(pin, dict) or set(pin) != {"version", "action", "chainId", "deployment", "origin"}
            or type(pin["version"]) is not int or pin["version"] != 1 or pin["action"] != "launcher"
            or type(pin["chainId"]) is not int or pin["chainId"] != 84532):
        raise ValueError
    origin, deployment = pin["origin"], pin["deployment"]
    if (origin != "http://127.0.0.1:14532" and (len(origin) > 261 or not re.fullmatch(
            r"https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", origin))):
        raise ValueError
    if not _hex(deployment, 64) or deployment != deployment.lower():
        raise ValueError
    if env.get("BUNKER_CREATIONS_ORIGIN") or env.get("BUNKER_CREATIONS_DEPLOYMENT"):
        if (origin, deployment) != (env.get("BUNKER_CREATIONS_ORIGIN"), env.get("BUNKER_CREATIONS_DEPLOYMENT")):
            raise ValueError
    return origin, deployment


def _launch(reply: dict[str, Any], q: dict[str, str], pin: tuple[str, str]) -> None:
    draft, = reply["drafts"]
    origin, deployment = pin
    if (draft["id"] != q["id"] or not draft["name"] or not draft["symbol"]
            or type(reply["chainId"]) is not int or reply["chainId"] != 84532
            or reply["deployment"] != deployment or reply["account"] != q["account"].lower()
            or not _hex(reply["agentId"], 64)):
        raise ValueError
    if q["action"] == "launch_status":
        if reply["status"] == "not_found":
            if "poolId" in reply or "token" in reply:
                raise ValueError
        elif (reply["status"] not in ("recent", "finalized") or
              not _hex(reply["token"], 40) or not _hex(reply["poolId"], 64)):
            raise ValueError
        return
    payload = {"version": 3, "chainId": 84532, "deployment": deployment,
               "name": draft["name"], "symbol": draft["symbol"], "account": reply["account"]}
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    # Match the CLI's JSON escapes before comparing the complete URL.
    for char in "&<>\u2028\u2029":
        text = text.replace(char, f"\\u{ord(char):04x}")
    encoded = base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")
    if reply["reviewUrl"] != f"{origin}/#/create?draft={encoded}":
        raise ValueError


def _decode(data: bytes, q: dict[str, str], port: str, pin: tuple[str, str] | None = None) -> Result:
    reply = json.loads(data.decode(), object_pairs_hook=_unique)
    action = q["action"]
    allowed = {
        "prepare": {"drafts", "reviewUrl"}, "drafts": {"drafts"}, "resume": {"drafts", "reviewUrl"},
        "list": {"markets"}, "earnings": {"markets"}, "activity": {"events"},
        "claim": {"markets", "reviewUrl"},
        "launch": {"drafts", "chainId", "account", "deployment", "agentId", "reviewUrl"},
        "launch_status": {"drafts", "chainId", "account", "deployment", "agentId", "status", "token", "poolId"},
    }[action]
    if (not isinstance(reply, dict) or type(reply.get("version")) is not int or
            reply["version"] != 1 or reply.get("action") != action or
            reply.keys() - allowed - {"version", "action"}):
        raise ValueError
    origin = f"http://127.0.0.1:{port}"
    if action in ("resume", "prepare") and not reply["reviewUrl"].startswith(origin + "/#/create?draft="):
        raise ValueError
    for key, fields, numbers, limit in (
        ("drafts", Draft.__annotations__.keys(), {"createdAt"}, 100),
        ("markets", Market.__annotations__.keys(), set(), 1000),
        ("events", Event.__annotations__.keys(), {"block", "time"}, 100),
    ):
        rows = reply.get(key, [])
        if not isinstance(rows, list) or len(rows) > limit:
            raise ValueError
        for row in rows:
            if not isinstance(row, dict) or not fields - {"agent"} <= row.keys() <= fields:
                raise ValueError
            for k, v in row.items():
                if type(v) is not (int if k in numbers else str):
                    raise ValueError
    for draft in reply.get("drafts", []):
        if not re.fullmatch("[a-f0-9]{32}", draft["id"]) or draft["createdAt"] <= 0:
            raise ValueError
    for market in reply.get("markets", []):
        if (market["creator"].lower() != q["account"].lower() or not _hex(market["token"], 40)
                or not _hex(market["poolId"], 64) or not _hex(market["agentId"], 64)
                or any(not re.fullmatch(r"[0-9]{1,32}(\.[0-9]{1,18})?", market[k])
                       for k in ("earned", "claimed", "claimable"))):
            raise ValueError
    for event in reply.get("events", []):
        if not _hex(event["hash"], 64) or event["block"] < 0 or event["time"] <= 0 or not event["kind"]:
            raise ValueError
    if action in ("resume", "prepare"):
        draft, = reply["drafts"]
        if action == "prepare":
            q = {"description": "", "category": "Other", **q}
        if any(draft.get(k) != v for k, v in q.items() if k != "action"):
            raise ValueError
    if action == "claim":
        market, = reply["markets"]
        if (market["poolId"].lower() != q["poolId"].lower() or not market["claimable"].strip("0.")
                or reply["reviewUrl"] != f"{origin}/#/admin/{market['poolId']}/fees"):
            raise ValueError
    if action in ("launch", "launch_status"):
        if pin is None:
            raise ValueError
        _launch(reply, q, pin)
    return cast(Result, reply)


class Client:
    def __init__(self, binary: str):
        if (not os.path.isabs(binary) or os.path.normpath(binary) != binary
                or binary == "/" or "\0" in binary):
            raise CreationsError("Choose an absolute CLI path")
        self._binary = binary

    def request(self, request: Request, *, timeout: float = 15) -> Result:
        """Use request_async inside an event loop."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.request_async(request, timeout=timeout))
        raise CreationsError("Use request_async inside an event loop")

    async def request_async(self, request: Request, *, timeout: float = 15) -> Result:
        """Make one bounded call. Check drafts if a prepare response is lost."""
        q = cast(dict[str, str], dict(request))
        payload = _encode(q)
        home = os.environ.get("HOME", "")
        port = os.environ.get("BUNKER_CREATIONS_PORT") or "4350"
        if not os.path.isabs(home) or port not in ("4350", "4310", "14310") or not 0 < timeout <= 15:
            raise CreationsError("Invalid CLI settings")
        env = {"HOME": home, "BUNKER_CREATIONS_PORT": port}

        async def run(packet: bytes) -> bytes:
            proc = await asyncio.create_subprocess_exec(
                self._binary, "creations", "request", cwd="/",
                env=env,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL, limit=_MAX_REPLY,
            )
            try:
                assert proc.stdin and proc.stdout
                proc.stdin.write(packet)
                await proc.stdin.drain()
                proc.stdin.close()
                data = await proc.stdout.readline()
                if len(data) > _MAX_REPLY or (data and not data.endswith(b"\n")) or await proc.stdout.read(1):
                    raise ValueError
                if await proc.wait():
                    raise CreationsError("Creations request unavailable")
                return data
            finally:
                if proc.returncode is None:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                    await proc.communicate()

        async def exchange() -> Result:
            pin = None
            if q["action"] in ("launch", "launch_status"):
                for key in ("BUNKER_CREATIONS_ORIGIN", "BUNKER_CREATIONS_DEPLOYMENT"):
                    env[key] = os.environ.get(key, "")
                pin = _profile(await run(b'{"version":1,"action":"launcher"}'), env)
                env["BUNKER_CREATIONS_ORIGIN"], env["BUNKER_CREATIONS_DEPLOYMENT"] = pin
            return _decode(await run(payload), q, port, pin)

        try:
            return await asyncio.wait_for(exchange(), timeout)
        except asyncio.TimeoutError:
            raise CreationsError("Creations request timed out") from None
        except OSError:
            raise CreationsError("Creations request unavailable") from None
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise CreationsError("Unexpected Creations reply") from None
