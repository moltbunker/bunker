"""Exercise a new or prebuilt agent, Mac owner creation and signed deployment."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from package_smoke import ROOT, check_local_build, require
from package_mac import KIT_DIR, KIT_FILES, RECIPE_IMAGES, REVIEW_IMAGE, REVIEW_KIT, build_daemon, digest, owner_command

RECIPES = {
    "--create": ("c", "c", "local-c-v1"),
    "--create-rust": ("rust", "rs", "local-rust-v1"),
    "--create-typescript": ("typescript", "ts", "local-ts-v1"),
    "--create-javascript": ("javascript", "js", "local-js-v1"),
    "--create-python": ("python", "py", "local-python-v1"),
    "--create-go": ("go", "go", "local-tinygo-v1"),
}


def prepare_prompt(work, payload):
    # The private test copy links an AppKit driver. It still runs the
    # packaged Rust signer, whose digest the helper verifies before use.
    require(work.parent == Path("/private/tmp") and work.name.startswith("bunker-package-")
            and work.resolve(strict=True) == work, "Unsafe owner fixture directory")
    native = work / "native"
    native.mkdir(mode=0o700)
    authority = native / "bunker-authority"
    shutil.copyfile(payload / authority.name, authority)
    authority.chmod(0o700)
    pin = hashlib.sha256(authority.read_bytes()).hexdigest()
    prompt = native / "bunker-owner"
    subprocess.run(owner_command(prompt, pin, ROOT / "tests/desktop/owner_input.m"),
                   check=True, timeout=40)
    prompt.chmod(0o700)
    subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none",
                    "--options", "runtime", prompt], check=True, timeout=15)
    return native


def prepare_input(work, payload):
    native = prepare_prompt(work, payload)
    # Build exactly the packaged daemon with one test-only change, the
    # digest of the prompt that can drive its own disposable fields.
    for name in ("bunker-worker", "bunker-validator"):
        shutil.copyfile(payload / name, native / name)
        (native / name).chmod(0o700)
    subprocess.run(["/bin/cp", "-Rc", payload / KIT_DIR, native / KIT_DIR], check=True, timeout=120)
    pins = ".".join(digest(native / KIT_DIR / name) for name, _, _ in KIT_FILES)
    require(hashlib.sha256(pins.encode("ascii")).hexdigest() == REVIEW_KIT, "Wrong compiler kit")
    build_daemon(native, pins, native / "bunkerd")
    (native / "bunkerd").chmod(0o700)
    return native


def fixture_vault(work):
    """Provision an existing vault so the clients each exercise explicit open."""
    vault = work / "owner/owner.vault"
    subprocess.run([work / "native/bunker-owner", "init-new", vault], cwd="/", env={},
                   stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=30)
    return vault


def cli(payload, *args, timeout=15):
    run = subprocess.run([payload / "bunker", *args], cwd="/", env={}, capture_output=True,
                         timeout=timeout)
    if run.returncode:
        raise RuntimeError(f"bunker {args[0]} failed: "
                           + run.stderr.decode("utf8", "replace")[:150])
    return json.loads(run.stdout) if "--json" in args else run.stdout


def agents(payload, profile):
    return cli(payload, "agents", "list", "--json", "--profile", profile)


def start_node(work, payload):
    """Start the test node on the app's own profile, with the Node menu's flags."""
    data = work / "electron"
    data.mkdir(mode=0o700, exist_ok=True)
    profile = data / "local-node"
    node = subprocess.Popen([work / "native/bunkerd", "run", "--profile", profile, "--desktop-lifecycle",
                             "--desktop-review", "--agents"], cwd="/", env={},
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True)
    deadline = time.monotonic() + 20
    while node.poll() is None and time.monotonic() < deadline:
        try:
            listed = agents(payload, profile)
        except (RuntimeError, subprocess.TimeoutExpired):
            time.sleep(.25)
            continue
        require(listed == [], "A new profile already lists agents")
        return node, profile
    stop_node(payload, profile, node)
    raise RuntimeError("The node did not answer")


def stop_node(payload, profile, node=None):
    """Stop the node as the Node menu does. No clone may outlive it.

    Without a process handle, stop a node that another fixture started."""
    def running():
        # The node and every clone run with a profile inside this one.
        return subprocess.run(["/usr/bin/pgrep", "-f", str(profile)],
                              capture_output=True).returncode == 0

    ours = node is not None
    if node.poll() is None if ours else running():
        subprocess.run([payload / "bunker", "stop", "--profile", profile], cwd="/", env={},
                       capture_output=True, timeout=10)
    if ours:
        try:
            node.wait(timeout=20)
        except subprocess.TimeoutExpired:
            node.kill()
            node.wait()
            raise RuntimeError("The node did not stop")
    deadline = time.monotonic() + (5 if ours else 25)
    while running():
        if time.monotonic() > deadline:
            subprocess.run(["/usr/bin/pkill", "-KILL", "-f", str(profile)], capture_output=True)
            raise RuntimeError("A clone outlived the node")
        time.sleep(.2)


def check_created_build(build, component, create, payload):
    language, extension, profile = RECIPES[create]
    image = REVIEW_IMAGE if language == "c" else RECIPE_IMAGES[language]
    pins = [image if name == "base.cpio.gz" else digest(payload / KIT_DIR / name)
            for name, _, _ in KIT_FILES]
    kit = hashlib.sha256(".".join(pins).encode("ascii")).hexdigest()
    require(len(pins) == 5 and (language != "c" or kit == REVIEW_KIT), "Wrong recipe kit")
    # Keep a snapshot of just the measured public output. Never export
    # profiles, the owner vault or any other files from the test directory.
    public = {}
    require(build.resolve(strict=True) == build, "Unexpected build directory")
    for name, limit in ((f"agent.{extension}", 64 << 10), ("agent.wasm", 2 << 20),
                        ("request.json", 4096), ("receipt.json", 4096)):
        fd = os.open(build / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_nlink == 1 and 0 < info.st_size <= limit,
                    "Unexpected build file")
            public[name] = file.read(limit + 1)
            require(len(public[name]) == info.st_size, "Changed build file")
    source = public[f"agent.{extension}"]
    request = json.loads(public["request.json"])
    receipt = json.loads(public["receipt.json"])
    require(0 < len(source) <= 64 << 10 and request == {
        "profile": profile,
        "source_sha256": hashlib.sha256(source).hexdigest(),
        "kit_sha256": kit,
        "image_sha256": image,
        "route": "upper",
        "input_sha256": hashlib.sha256(b"Bunker 2.0").hexdigest(),
        "expected_reply_sha256": hashlib.sha256(b"BUNKER 2.0").hexdigest(),
    }, "Saved source or pinned build request differs from the starter")
    require(all(receipt[key] == value for key, value in request.items())
            and hashlib.sha256(public["agent.wasm"]).hexdigest() == component
            and receipt["matched_builds"] == 2 and receipt["component_sha256"] == component,
            "The deployed component lacks a matching two-build receipt")
    return public


def exercise(work, bundle, build, create=None):
    resources = bundle / "Contents/Resources"
    payload = resources / "bin"
    prepare_input(work, payload)
    host = ROOT / "apps/desktop/.vite/electron-test/Electron.app/Contents/MacOS/Electron"
    public = None
    # The app reaches agents only through its node, so start one first.
    node, profile = start_node(work, payload)
    try:
        boot = subprocess.run(
            [host, f"--user-data-dir={work / 'electron'}", "--disable-background-networking",
             "--disable-component-update", Path(__file__).with_name("wasm_fleet.cjs"), "--setup",
             *([create] if create else [])],
            cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={"HOME": str(work), "TMPDIR": str(work), "BUNKER_TEST_BUILD": str(build),
                 "BUNKER_TEST_ARCHIVE": str(resources / "app.asar")}, text=True,
            timeout=405 if create else 175,
        )
        for line in boot.stderr.splitlines():
            if line.startswith("FLEET_CHECK "):
                print(line[:200], flush=True)
        require(boot.returncode == 0 and "FLEET_OK" in boot.stdout, "Desktop flow failed")
        listed = agents(payload, profile)
        require(len(listed) == 1, "Expected exactly one agent")
        agent = listed[0]
        keys = [clone.get(role) for clone in agent["clones"] for role in ("provider", "spare")]
        require(agent["state"] == "stopped" and agent.get("activation_sha256") and
                agent["component_sha256"] == hashlib.sha256((build / "agent.wasm").read_bytes()).hexdigest()
                and len(agent["clones"]) == 3 and all(keys) and len(set(keys)) == 6,
                "Missing owner-approved activation or spare assignments")
        if create:
            public = check_created_build(build, agent["component_sha256"], create, payload)
            print("PASS", RECIPES[create][0], "starter creation, two matching builds, "
                  "test reply and independent retest")
        print("PASS build review, mismatched probe refusal, vault creation, signed release, "
              "three ready clones, signed activation, all serving and clean stop")
    finally:
        stop_node(payload, profile, node)
        pictures = list(work.glob("*.png"))
        if pictures or public:
            shots = Path(tempfile.mkdtemp(dir=ROOT / ".build/mac-app", prefix="setup-"))
            for image in pictures:
                shutil.copyfile(image, shots / image.name)
            print("Screens", shots, flush=True)
            if public:
                dest = shots / "build"
                dest.mkdir(mode=0o700)
                for name, data in public.items():
                    with (dest / name).open("xb") as file:
                        file.write(data)
                        os.fchmod(file.fileno(), 0o400)
                print("Verified build", dest, flush=True)


if __name__ == "__main__":
    require(len(sys.argv) == 3, "Supply the Mac package and one of "
            + ", ".join(RECIPES) + " or a reviewed shift build")
    os.umask(0o077)
    app = Path(sys.argv[1]).absolute()
    check_local_build(app)
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as tmp:
        create = sys.argv[2] if sys.argv[2] in RECIPES else None
        require(create or not sys.argv[2].startswith("--"), "Unknown build profile")
        build = Path(tmp) / "Uppercase" if create else Path(sys.argv[2]).absolute()
        exercise(Path(tmp), app, build, create)
