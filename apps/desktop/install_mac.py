"""Install one trusted local Apple silicon build in this workspace only."""

import ctypes
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

from package_mac import (ELECTRON_SHA, OUT, ROOT, digest, inventory, require_owned,
                         run)

DESTINATION = ROOT / "local"
APP = "Bunker.app"


def move_exclusive(source, target):
    # macOS renamex_np(RENAME_EXCL) atomically refuses even an empty directory
    # or a dangling link created after the initial destination check.
    rename = ctypes.CDLL(None, use_errno=True).renamex_np
    rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(os.fsencode(source), os.fsencode(target), 0x00000004):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def verified_build(app):
    stage = app.parents[2] if len(app.parents) >= 3 else None
    if (not stage or stage.parent != OUT or not re.fullmatch(r"run-[a-zA-Z0-9_-]{8}", stage.name)
            or app != stage / "out/Bunker-darwin-arm64" / APP
            or app.resolve(strict=True) != app):
        raise ValueError("Choose the exact local app path printed by package_mac.py")
    for folder in (ROOT, OUT.parent, OUT, stage, stage / "out", app.parent, app):
        require_owned(folder, directory=True)
    manifest = stage / "build.json"
    require_owned(manifest)
    if manifest.stat().st_size > 8192:
        raise ValueError("Unexpected build inventory")
    raw = manifest.read_bytes()
    record = json.loads(raw)
    if (record["schema"] != 1 or record["platform"] != "darwin-arm64"
            or record["electron_sha256"] != ELECTRON_SHA):
        raise ValueError("Expected a matching Apple silicon build")
    verify_payload(app, record)
    return raw, record


def verify_payload(app, record):
    require_owned(app, directory=True)

    def failed(error):
        raise error

    for folder, dirs, names in os.walk(app, followlinks=False, onerror=failed):
        for name in dirs + names:
            path = Path(folder) / name
            if path.is_symlink():
                # Electron frameworks use internal relative aliases.
                target = os.readlink(path)
                if os.path.isabs(target) or not path.resolve(strict=True).is_relative_to(app):
                    raise ValueError("Link outside the application")
            else:
                require_owned(path, directory=name in dirs)
    resources = app / "Contents/Resources"
    addon = resources / "app.asar.unpacked/.vite/native/control-peer.node"
    if (inventory(resources / "bin") != record["bin"]
            or digest(resources / "app.asar") != record["asar_sha256"]
            or digest(addon) != record["addon_sha256"]):
        raise ValueError("Local build contents changed")
    run("/usr/bin/codesign", "--verify", "--deep", "--strict", app, timeout=30)


def install(app):
    if platform.system() != "Darwin" or platform.machine() != "arm64" or os.getuid() == 0:
        raise ValueError("Use an unprivileged Apple silicon shell")
    if os.path.lexists(DESTINATION):
        raise FileExistsError("local already exists. The existing installation was left in place.")
    raw, record = verified_build(app)
    with tempfile.TemporaryDirectory(dir=OUT, prefix="install-") as work:
        stage = Path(work) / "local"
        stage.mkdir(mode=0o700)
        for name in ("LICENSE", "LICENSES.chromium.html", "version"):
            require_owned(app.parent / name)
            run("/bin/cp", "-p", app.parent / name, stage / name)
        run("/bin/cp", "-cRp", app, stage / APP)
        verify_payload(stage / APP, record)
        with (stage / "build.json").open("xb") as manifest:
            manifest.write(raw)
        move_exclusive(stage, DESTINATION)
    return DESTINATION / APP


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 -B apps/desktop/install_mac.py /absolute/path/to/Bunker.app")
    try:
        print(install(Path(sys.argv[1])))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error)) from error
