"""Use a disposable, windowless owner for the local client handoff test."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

from package_smoke import ROOT, check_local_build, require
from package_mac import digest
import wasm_setup


def build_prompt(work, payload, vault):
    require(work.parent == Path("/private/tmp") and re.fullmatch(r"bunker-package-[a-zA-Z0-9_-]+", work.name)
            and work.resolve(strict=True) == work and work.stat().st_uid == os.geteuid()
            and (work.stat().st_mode & 0o7777) == 0o700, "Expected private fixture")
    require(vault in {work / "owner/owner.vault",
                      work / "node.harness/codex/owner/owner.vault",
                      work / "node.harness/claude-code/owner/owner.vault"}
            and not vault.parent.exists() and not vault.parent.is_symlink(), "Expected an unused test vault")
    native = work / "native"
    native.mkdir(mode=0o700)
    authority = native / "bunker-authority"
    shutil.copyfile(payload / authority.name, authority)
    authority.chmod(0o700)
    # Compile only the existing validation, digest, directory and bounded
    # authority-pipe routines. The AppKit entry point is not linked.
    source = (ROOT / "apps/desktop/native/owner.m").read_text()
    helpers = (source[:source.index("static size_t readPhrase(")]
               + source[source.index("static pid_t startAuthority("):source.index("int main(")])
    helpers = helpers.replace('#import "owner-panel.h"', '#import <Foundation/Foundation.h>')
    (native / "owner_io.h").write_text(helpers)
    helper = native / "bunker-owner"
    subprocess.run(["/usr/bin/clang", "-fobjc-arc", "-framework", "Foundation", "-Wall", "-Wextra", "-Werror",
                    f'-DBUNKER_AUTHORITY_SHA256="{digest(authority)}"', f'-DFIXTURE_WORK="{work}"',
                    f'-DFIXTURE_VAULT="{vault}"', "-I", native, Path(__file__).with_suffix(".m"),
                    "-o", helper], check=True, timeout=40)
    helper.chmod(0o700)
    subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none",
                    "--options", "runtime", helper], check=True, timeout=15)
    for action, path in (("init-new", work / "other/owner.vault"), ("kit-make", vault)):
        denied = subprocess.run([helper, action, path], cwd="/", env={}, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=10)
        require(denied.returncode == 1 and not denied.stdout and not path.parent.exists(),
                "The isolated helper accepted the wrong target or operation")
    return native


def prepare(work, payload, vault):
    def prompt(root, package):
        require(root == work and package == payload, "Unexpected test build")
        return build_prompt(work, payload, vault)

    with patch.object(wasm_setup, "prepare_prompt", prompt):
        return wasm_setup.prepare_input(work, payload)


def exercise(bundle):
    check_local_build(bundle)
    payload = bundle / "Contents/Resources/bin"
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="bunker-package-") as directory:
        work = Path(directory)
        native = prepare(work, payload, work / "owner/owner.vault")
        node, profile = wasm_setup.start_node(work, payload)
        try:
            subprocess.run(["node", Path(__file__).with_name("cross_client.mjs"), bundle, profile,
                            native / "bunkerd", work], cwd=ROOT, stdin=subprocess.DEVNULL,
                           env={"HOME": str(work), "PATH": os.environ["PATH"], "TMPDIR": str(work)},
                           check=True, timeout=720)
        finally:
            # The handoff can restart this daemon with the same profile.
            wasm_setup.stop_node(payload, profile, node if node.poll() is None else None)


if __name__ == "__main__":
    require(len(sys.argv) == 2, "Supply the local Bunker.app path")
    os.umask(0o077)
    exercise(Path(sys.argv[1]).absolute())
