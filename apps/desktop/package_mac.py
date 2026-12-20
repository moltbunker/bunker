"""Build a local, ad hoc signed Apple silicon app using only cached dependencies."""

import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import shutil
import stat
import subprocess
import tempfile

DESKTOP = Path(__file__).resolve().parent
ROOT = DESKTOP.parents[1]
OUT = ROOT / ".build/mac-app"
GO_BINS = ("bunker", "bunkerd")
RUST_BINS = ("bunker-worker", "bunker-validator", "bunker-authority")
NATIVE = GO_BINS + RUST_BINS + ("bunker-owner",)
# Order matches installedWasmTools and runtime/builder/package_mac.py. Never
# replace a reviewed worker with the independently built daemon worker.
REVIEW_KIT = "8c5f76d096be621a4d6227f76b34b4e9c5c7edbebd50eafbdeedebf4e22388e4"
REVIEW_IMAGE = "16db579ffc7b13301f47758269bf32c2d2ab03dcde5f120bc47e71e629026395"
KIT_DIR = "kit-" + REVIEW_KIT
# Additional roots are produced by runtime/builder/package_recipes.py.
# They share the original kernel, hypervisor, validator and worker.
PRIOR_RECIPE_IMAGES = {
    "rust": "20507a60a56d2f2fef336cfe7c6da64ea49d5f0e1d9c285fd66356adde473701",
    "typescript": "74b3a6b5437d5c134dc79dba71e1b7962dab0dc5b7e84640f652a56ade99676c",
}
RECIPE_IMAGES = {
    **PRIOR_RECIPE_IMAGES,
    "go": "1403325cf9432d3b5df085e70d01798ee482b450f76267f8bb85cacd613b07c3",
    "javascript": "f1748f91d23cab48472f7d8b97dca7ccc1a6a2b202b5c162a3731f7dd8af58b2",
    "python": "661283ee583177cba0f24187bb121ea9484df1eda889df9c17f53ef1554c738c",
}
KIT_FILES = (("kernel", 0o400, 48 << 20), ("host", 0o400, 64 << 20),
             ("base.cpio.gz", 0o400, 96 << 20), ("bunker-worker", 0o500, 128 << 20),
             ("bunker-validator", 0o500, 128 << 20))
COMPONENT = "paper-index.component.wasm"
ELECTRON = "electron-v45.6.1-darwin-arm64.zip"
ELECTRON_SHA = "dc75a922132e76691ab5fbbbd35c57faf0f584752ceb047cdb1cd207b3711eec"


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            sha.update(chunk)
    return sha.hexdigest()


def require_owned(path, directory=False):
    st = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o7022:
        raise ValueError(f"Unexpected ownership, permissions or type for {path.name}")


def copy_input(path, dest, cap, expected=None):
    if path.resolve(strict=True) != path:
        raise ValueError(f"Unexpected link at {path.name}")
    require_owned(path)
    if not 0 < path.stat().st_size <= cap:
        raise ValueError(f"Invalid size for {path.name}")
    out = dest / path.name
    with path.open("rb") as source, out.open("xb") as target:
        shutil.copyfileobj(source, target)
    if expected is not None and digest(out) != expected:
        raise ValueError(f"Digest mismatch for {path.name}")
    return out


def run(*args, cwd=ROOT, timeout=180, **env):
    subprocess.run(args, check=True, cwd=cwd, timeout=timeout, env={**os.environ, **env})


def check_native(path):
    require_owned(path)
    if subprocess.check_output(["/usr/bin/lipo", "-archs", path], timeout=10).strip() != b"arm64":
        raise ValueError(f"Expected a native arm64 executable for {path.name}")
    run("/usr/bin/codesign", "--verify", "--strict", path, timeout=15)


def build_rust():
    # Cargo can use a target-specific subdirectory even on a native build.
    # An old binary in target/debug is never a fallback for the current run.
    target = ROOT / "target"
    result = subprocess.run(
        ["cargo", "build", "--locked", "--offline", "--bin", "bunker-worker",
         "--bin", "bunker-validator", "--bin", "bunker-authority", "--target-dir", target, "--message-format=json"],
        cwd=ROOT, timeout=600, check=True, stdout=subprocess.PIPE,
    )
    outputs = {}
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if event["reason"] == "compiler-message":
            print(event["message"]["rendered"])
        if event["reason"] != "compiler-artifact" or not event.get("executable"):
            continue
        name = event["target"]["name"]
        if name not in RUST_BINS:
            continue
        exe = Path(event["executable"])
        if (name in outputs or event["target"]["kind"] != ["bin"] or exe.name != name
                or not exe.is_relative_to(target) or exe != exe.resolve(strict=True)):
            raise ValueError(f"Unexpected Cargo output for {name}")
        outputs[name] = exe
    if set(outputs) != set(RUST_BINS):
        raise ValueError("Incomplete Cargo build")
    return outputs


def recipe_limit(language):
    return (224 if language in PRIOR_RECIPE_IMAGES else 160) << 20


def kit_inventory(directory, *, require_recipes=False):
    require_owned(directory, directory=True)
    extra = {f"{lang}.cpio.gz" for lang in RECIPE_IMAGES}
    included = {p.name for p in directory.iterdir()} & extra
    if require_recipes and included != extra:
        raise ValueError("Missing Mac compiler images")
    # The previous two-image kit remains readable for upgrades. A newly
    # built package must contain the complete current set.
    images = RECIPE_IMAGES
    if not require_recipes and included == {f"{lang}.cpio.gz" for lang in PRIOR_RECIPE_IMAGES}:
        images = PRIOR_RECIPE_IMAGES
        extra = {f"{lang}.cpio.gz" for lang in images}
    if (directory.resolve(strict=True) != directory or stat.S_IMODE(directory.stat().st_mode) != 0o700
            or (included and included != extra)
            or {p.name for p in directory.iterdir()} != {name for name, _, _ in KIT_FILES} | included):
        raise ValueError("Unexpected compiler kit directory")
    pins = {}
    for name, mode, cap in KIT_FILES:
        path = directory / name
        require_owned(path)
        info = path.lstat()
        if (info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != mode
                or not 0 < info.st_size <= cap):
            raise ValueError(f"Unsafe compiler kit file {name}")
        pins[name] = digest(path)
    attestation = ".".join(pins.values())
    if (hashlib.sha256(attestation.encode("ascii")).hexdigest() != REVIEW_KIT
            or pins["base.cpio.gz"] != REVIEW_IMAGE):
        raise ValueError("Compiler kit differs from the reviewed local-c-v1 tools")
    if included:
        for language, pin in images.items():
            name = language + ".cpio.gz"
            path = directory / name
            require_owned(path)
            st = path.lstat()
            if (st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o400 or not 0 < st.st_size <= recipe_limit(language)
                    or digest(path) != pin):
                raise ValueError(f"Unverified {language} compiler image")
            pins[name] = pin
    return pins


def stage_kit(payload):
    source = ROOT / ".build/mac-wasm" / KIT_DIR
    pins = kit_inventory(source)
    dest = payload / KIT_DIR
    dest.mkdir(mode=0o700)
    for name, mode, cap in KIT_FILES:
        copy_input(source / name, dest, cap, pins[name]).chmod(mode)
    for language, expected in RECIPE_IMAGES.items():
        path = source.parent / f"{language}-{expected}.cpio.gz"
        image = copy_input(path, dest, recipe_limit(language), expected)
        image.chmod(0o400)
        image.rename(dest / (language + ".cpio.gz"))
    return ".".join(pins[name] for name, _, _ in KIT_FILES)


def kit_pins(attestation):
    return (f"-X main.macWasmPins={attestation} "
            f"-X main.macRustImage={RECIPE_IMAGES['rust']} -X main.macTSImage={RECIPE_IMAGES['typescript']} "
            f"-X main.macJSImage={RECIPE_IMAGES['javascript']} -X main.macPythonImage={RECIPE_IMAGES['python']} "
            f"-X main.macGoImage={RECIPE_IMAGES['go']} ")


def build_daemon(payload, attestation, output):
    worker_pin = digest(payload / "bunker-worker")
    run("go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath",
        "-tags=builder_vm",
        f"-ldflags={kit_pins(attestation)}-X main.macWasmKit=bundled -X main.macWasmWorker={worker_pin} "
        f"-X main.macOwnerPin={digest(payload / 'bunker-owner')} -X main.providerWorkerPin={worker_pin} "
        f"-X main.providerValidatorPin={digest(payload / 'bunker-validator')}",
        "-o", output, "./cmd/bunkerd", cwd=ROOT / "node",
        GOFLAGS="-p=2", GOWORK="off", GOPROXY="off", GOTOOLCHAIN="local",
        GOOS="darwin", GOARCH="arm64", CGO_ENABLED="1")


def owner_command(output, authority, *extra_sources, entry=None):
    # Link the reviewed mark into the signed helper. A request cannot choose
    # an image and the signer never loads the renderer or reads a theme file.
    native = DESKTOP / "native"
    mark = ROOT / "docs/brand/moltbot.svg"
    require_owned(mark)
    if digest(mark) != "dc1dc8e2300dc403f62dfc63469732dc8fcfe223701aa815e2048bbeec8554ae":
        raise ValueError("Unexpected owner prompt artwork")
    return ["/usr/bin/clang", "-fobjc-arc", "-framework", "Cocoa", "-framework", "Security",
            "-Wall", "-Wextra", "-Werror", f'-DBUNKER_AUTHORITY_SHA256="{authority}"',
            "-Xlinker", "-sectcreate", "-Xlinker", "__TEXT", "-Xlinker", "__owner_mark", "-Xlinker", mark,
            entry or native / "owner.m", native / "owner-panel.m", *extra_sources, "-o", output]


def native_payload(stage):
    payload = stage / "bin"
    payload.mkdir(mode=0o700)
    attestation = stage_kit(payload)
    component_hash = (ROOT / "sdk/rust/paper-index/component.sha256").read_text().strip()
    copy_input(ROOT / "target" / COMPONENT, payload, 2 << 20, component_hash)
    for source in build_rust().values():
        exe = copy_input(source, payload, 128 << 20)
        exe.chmod(0o700)
        run("/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none",
            "--options", "runtime", exe, timeout=15)
    authority = digest(payload / "bunker-authority")
    prompt = payload / "bunker-owner"
    run(*owner_command(prompt, authority))
    prompt.chmod(0o700)
    run("/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none",
        "--options", "runtime", prompt, timeout=15)
    build_daemon(payload, attestation, payload / "bunkerd")
    pins = (kit_pins(attestation) +
            f"-X main.macHarnessDaemon={digest(payload / 'bunkerd')} "
            f"-X main.macHarnessOwner={digest(payload / 'bunker-owner')} "
            f"-X main.macStorageAuthorityPin={authority}")
    run("go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath",
        "-tags=builder_vm", f"-ldflags={pins}",
        "-o", payload / "bunker", "./cmd/bunker", cwd=ROOT / "node",
        GOFLAGS="-p=2", GOWORK="off", GOPROXY="off", GOTOOLCHAIN="local",
        GOOS="darwin", GOARCH="arm64", CGO_ENABLED="1")
    for name in NATIVE:
        check_native(payload / name)
    return inventory(payload, require_kit=True)


def inventory(payload, *, require_kit=False):
    names = NATIVE + (COMPONENT,)
    require_owned(payload, directory=True)
    entries = {p.name for p in payload.iterdir()}
    # The installer also verifies older, review-only builds.
    with_kit = require_kit or KIT_DIR in entries
    if entries != set(names) | ({KIT_DIR} if with_kit else set()):
        raise ValueError("Unexpected native payload")
    for name in names:
        require_owned(payload / name)
    files = {name: digest(payload / name) for name in names}
    if with_kit:
        for name, pin in kit_inventory(payload / KIT_DIR, require_recipes=require_kit).items():
            files[f"{KIT_DIR}/{name}"] = pin
    return files


def client_launchers(stage):
    # Launch only on user action. Keep the public examples in their own project
    # so opening a coding session doesn't select a private workspace by default.
    samples = stage / "public-examples"
    samples.mkdir(mode=0o700)
    for lang, suffix in (("rust", "rs"), ("typescript", "ts"), ("javascript", "js"),
                         ("python", "py"), ("go", "go")):
        copy_input(ROOT / "sdk" / lang / "local-agent" / f"agent.{suffix}", samples, 65536)
    for label, actor in (("Codex", "codex"), ("Claude Code", "claude-code")):
        shortcut = stage / f"Bunker with {label}.command"
        with shortcut.open("x") as f:
            f.write('#!/bin/zsh -f\nset -eu\n')
            f.write('base="${0:A:h}"\ncd "$base/public-examples"\n')
            f.write('exec /usr/bin/python3 -I -B "$base/../../../tools/harness/client_config.py" '
                    f'"$base/out/Bunker-darwin-arm64/Bunker.app" {actor} --launch\n')
        shortcut.chmod(0o700)


def package():
    if platform.system() != "Darwin" or platform.machine() != "arm64" or os.getuid() == 0:
        raise SystemExit("Use an unprivileged native Apple silicon shell")
    for path in (OUT.parent, OUT):
        path.mkdir(mode=0o700, exist_ok=True)
        require_owned(path, directory=True)
    stage = Path(tempfile.mkdtemp(prefix="run-", dir=OUT))
    print("Local build", stage, flush=True)
    archive = copy_input(DESKTOP / ".vite" / ELECTRON, stage, 192 << 20, ELECTRON_SHA)
    try:
        expected = native_payload(stage)
        run("node", "package-mac.mjs", cwd=DESKTOP, BUNKER_MAC_STAGE=str(stage),
            npm_config_offline="true", CI="1")
    finally:
        archive.unlink()
    app = stage / "out/Bunker-darwin-arm64/Bunker.app"
    resources = app / "Contents/Resources"
    with (app / "Contents/Info.plist").open("rb") as f:
        info = plistlib.load(f)
    if (info["CFBundleExecutable"] != "bunker-desktop"
            or info["CFBundleIdentifier"] != "dev.moltbunker.bunker.local"
            or not info.get("ElectronAsarIntegrity")):
        raise ValueError("Missing Mac application identity or archive integrity")
    addon = resources / "app.asar.unpacked/.vite/native/control-peer.node"
    require_owned(addon)
    if digest(addon) != digest(DESKTOP / ".vite/native/control-peer.node"):
        raise ValueError("Unexpected socket peer module")
    # Sign this freshly assembled local copy only. No signing identity lookup,
    # keychain access, timestamp service, installer, notarization or upload.
    frameworks = app / "Contents/Frameworks"
    nested = ("Mantle.framework", "ReactiveObjC.framework", "Squirrel.framework",
              "Bunker Helper.app", "Bunker Helper (GPU).app",
              "Bunker Helper (Plugin).app", "Bunker Helper (Renderer).app")
    for item in [*(frameworks / name for name in nested), app]:
        require_owned(item, directory=True)
        run("/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", item)
    run("/usr/bin/codesign", "--verify", "--deep", "--strict", app)
    if inventory(resources / "bin", require_kit=True) != expected:
        raise ValueError("Packaged binaries differ from the native build")
    for name in NATIVE:
        check_native(resources / "bin" / name)
    manifest = {"schema": 1, "platform": "darwin-arm64", "version": info["CFBundleShortVersionString"],
                "electron_sha256": ELECTRON_SHA, "bin": expected, "asar_sha256": digest(resources / "app.asar"),
                "addon_sha256": digest(addon)}
    with (stage / "build.json").open("x") as f:
        json.dump(manifest, f, sort_keys=True, indent=2)
        f.write("\n")
    client_launchers(stage)
    print(app)


if __name__ == "__main__":
    package()
