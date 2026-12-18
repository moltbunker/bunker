"""Call between two sites behind stand-in home routers and say which path worked.

    python3 -B tests/nat/run.py [--node [--back | --stranger]] [--repeat N] [--observers N] [--out FILE] [A:B ...]

Needs Go with the module cache filled and a Docker daemon on Linux (Colima on
a Mac). Every call gets its own throwaway container with no network; lab.sh
builds the routers inside it. A site kind is one of open, home, strict,
noudp, double or hotspot.

Exit status 0 means an echo came back on every call, directly or through
the relay. With --stranger it also means that every call during the flood
arrived and that the node gave the stranger no answer.
"""
import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
IMAGE = "bunker-nattest:local"
PAIRS = ["home:home", "home:open", "open:home", "home:double", "home:noudp",
         "home:strict", "strict:home", "strict:strict", "home:hotspot"]


def build():
    arch = subprocess.run(["docker", "version", "--format", "{{.Server.Arch}}"],
                          check=True, capture_output=True, text=True).stdout.strip()
    context = tempfile.mkdtemp(prefix="nattest-")
    try:
        env = dict(os.environ, GOOS="linux", GOARCH=arch, CGO_ENABLED="0", GOWORK="off")
        subprocess.run(["go", "build", "-trimpath", "-o", os.path.join(context, "nattest"), "."],
                       check=True, cwd=HERE, env=env)
        # The node itself, and the tool that signs a test list of meeting points.
        subprocess.run(["go", "build", "-trimpath", "-o", context, "./cmd/bunkerd", "./internal/discovery/meetingfixture"],
                       check=True, cwd=os.path.join(HERE, "..", "..", "node"), env=env)
        for name in ("net.sh", "lab.sh", "node.sh", "Dockerfile"):
            shutil.copy(os.path.join(HERE, name), context)
        subprocess.run(["docker", "build", "-q", "-t", IMAGE, context], check=True, stdout=subprocess.DEVNULL)
    finally:
        shutil.rmtree(context)


def call(job):
    number, a, b, observers, back = job
    name = f"nattest-{os.getpid()}-{number}"
    row = {"a": a, "b": b, "observers": observers, "path": "none"}
    lab = ["--entrypoint", "/bin/sh", IMAGE, "/node.sh", a, b, *back] if observers is None else [IMAGE, a, b, str(observers)]
    try:
        done = subprocess.run(["docker", "run", "--rm", "--name", name, "--privileged", "--network", "none", *lab],
                              capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True)
        row["error"] = "the lab did not finish in 180 seconds"
        return row
    if observers is None:
        for line in done.stdout.splitlines():
            if line.startswith("NODE {"):
                row.update(json.loads(line[5:]))
        if done.returncode != 0 or row["path"] == "none":
            row["error"] = (done.stdout + done.stderr)[-900:]
        return row
    for line in done.stdout.splitlines():
        if line.startswith("CALL {"):
            row["call"] = json.loads(line[5:])
        elif line.startswith("WAIT {"):
            row.setdefault("wait", []).append(json.loads(line[5:]))
    result = row.get("call", {})
    if result.get("direct_echo") is True:
        row["path"] = "direct"
    elif result.get("relay_echo") is True:
        row["path"] = "relay"
    if done.returncode != 0 or "call" not in row:
        row["error"] = (done.stdout + done.stderr)[-600:]
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("pairs", nargs="*", default=PAIRS, metavar="A:B")
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--observers", type=int, default=4)
    parser.add_argument("--out")
    parser.add_argument("--node", action="store_true",
                        help="call between two Bunker nodes through their own meeting points (node.sh)")
    parser.add_argument("--stranger", action="store_true",
                        help="with --node: then let a stranger flood the waiting node and the meeting points "
                             "and see whether the caller still gets through")
    parser.add_argument("--back", action="store_true",
                        help="with --node: then switch every meeting point off, restart the caller and "
                             "see whether the two nodes find each other again")
    args = parser.parse_args()
    if (args.back or args.stranger) and not args.node or (args.back and args.stranger):
        parser.error("--back and --stranger each need --node, one at a time")

    build()
    jobs = [(n * len(args.pairs) + i, *pair.split(":"), None if args.node else args.observers,
             ["back"] * args.back + ["stranger"] * args.stranger)
            for n in range(args.repeat) for i, pair in enumerate(args.pairs)]
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        rows = list(pool.map(call, jobs))
    if args.out:
        with open(args.out, "w") as f:
            json.dump(rows, f, indent=1)
    if args.node:
        failed = 0
        for pair in args.pairs:
            mine = [r for r in rows if f"{r['a']}:{r['b']}" == pair]
            failed += sum(r["path"] == "none" for r in mine)
            if args.stranger:
                # Every call has to arrive during the flood, and the node must not answer the stranger.
                failed += sum(r["path"] != "none" and (r.get("calls") != "4/4" or r.get("strange_keys") not in ("- -", "0 0"))
                              for r in mine)
            print(f"{pair:16} {' '.join(r['path'] for r in mine)}"
                  + (f"   back without a point: {' '.join(r.get('back', '-') for r in mine)}" if args.back else "")
                  + (f"   calls during the flood: {' '.join(r.get('calls', '-') for r in mine)}"
                     f", direct: {' '.join(r.get('straight', '-') for r in mine)}" if args.stranger else ""))
            for r in mine:
                if "error" in r:
                    print("   ", r["error"].strip().replace("\n", "\n    "))
        print(f"FAIL: {failed} of {len(rows)} runs" if failed else
              f"PASS: the nodes reached each other on all {len(rows)} calls")
        return 1 if failed else 0

    failed = 0
    for pair in args.pairs:
        mine = [r for r in rows if f"{r['a']}:{r['b']}" == pair]
        paths = [r["path"] for r in mine]
        failed += paths.count("none")
        via = sorted({r["call"]["direct_path"].split("/")[3] for r in mine if r["path"] == "direct"})
        times = sorted(r["call"]["direct_ms"] for r in mine if r["path"] == "direct")
        tried = [r for r in mine if "relay_ms" in r.get("call", {})]
        relay = sorted(r["call"]["relay_ms"] for r in tried)
        print(f"{pair:16} {' '.join(paths):24}"
              + (f" relay echo {sum(r['call'].get('relay_echo') is True for r in tried)}/{len(tried)}"
                 f", relay in {relay[len(relay) // 2]} ms" if relay else " dialled without the relay")
              + (f", direct over {'+'.join(via)} after {times[len(times) // 2]} ms" if times else ""))
        for r in mine:
            if "error" in r:
                print("   ", r["error"].strip().replace("\n", "\n    "))
    print("FAIL: no path on", failed, "calls" if failed != 1 else "call") if failed else print(
        f"PASS: an echo came back on all {len(rows)} calls")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
