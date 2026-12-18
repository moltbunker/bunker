"""One Mac integration. Only the two reviewed sources below may be built."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

import mac_replicas as mac

AUTHOR = "d72c3ead6ebdbd85de06357d4d7a4b46e6f2af4068039546cc3c6792e55399ba"
GENERATED = "67a4354d444aab8108f1871df6b16b290977454807d5d4b1e48db3be950bc120"


def invoke(profile, *args, refusal=None):
    cmd = [mac.CLI, "--node", profile, "wasm", *args, "--public"]
    run = subprocess.run(cmd, cwd=mac.ROOT, stdin=subprocess.DEVNULL, capture_output=True,
                         timeout=180, env={})
    if refusal is not None:
        if run.returncode != 1 or run.stdout or refusal not in run.stderr:
            raise RuntimeError("expected refusal")
        return
    if run.returncode != 0:
        raise RuntimeError(run.stderr.decode("utf-8", "replace")[:200])
    return json.loads(run.stdout)


def require(condition):
    if not condition:
        raise RuntimeError("unexpected build or reply")


def compiled(directory, result):
    data = (directory / "agent.wasm").read_bytes()
    require(result["matched_builds"] == 2 and
            result["component_sha256"] == hashlib.sha256(data).hexdigest() and
            json.loads((directory / "receipt.json").read_bytes()) == result)
    return result["component_sha256"]


def build(profile):
    directory = Path(tempfile.mkdtemp(prefix="author-", dir=mac.KIT))
    print(directory, flush=True)
    author, project, child = (directory / name for name in ("author", "proposal", "child"))
    first = invoke(profile, "build", "sdk/c/examples/author.c", "--sha256", AUTHOR, "--out", author,
                   "--route", "write", "--input", "3", "--expect-sha256", GENERATED)
    parent = compiled(author, first)
    proposal = invoke(profile, "run", author / "agent.wasm", "--sha256", parent, "--route", "write",
                      "--input", "3", "--source-out", project)
    source = project / "agent.c"
    require(proposal["source_sha256"] == GENERATED and
            proposal["author_component_sha256"] == parent and
            hashlib.sha256(source.read_bytes()).hexdigest() == GENERATED)
    print("Agent produced the reviewed C program", flush=True)

    # A proposal on its own grants no permission. Never take the expected
    # source pin or expected behavior from the guest.
    args = ["build", source, "--out", child, "--route", "shift",
            "--input", "xyz", "--expect", "abc"]
    invoke(profile, *args, "--sha256", AUTHOR, refusal=b"different from --sha256")
    require(not child.exists())
    result = invoke(profile, *args, "--sha256", GENERATED)
    pin = compiled(child, result)
    invoke(profile, *args, "--sha256", GENERATED, refusal=b"wasm_create_destination")
    check = invoke(profile, "run", child / "agent.wasm", "--sha256", pin, "--route", "shift",
                   "--input", "bunker")
    require(check["reply"] == "exqnhu" and check["component_sha256"] == pin and pin != parent)
    print("Generated agent", pin, check["reply"])


def main():
    with mac.control_node("--agents") as profile:
        build(profile)


if __name__ == "__main__":
    main()
