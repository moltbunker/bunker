"""Offline checks for the native source transfer. No SSH process is launched."""
import hashlib
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import host


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.source = self.root / "node/cmd/tool/main.go"
        self.source.parent.mkdir(parents=True)
        self.source.write_bytes(b"package main\n")
        (self.root / ".build").mkdir()
        (self.root / ".env").write_bytes(b"synthetic excluded")
        (self.root / ".build/notes.go").write_bytes(b"synthetic excluded")
        self.reviewed = self.root / ".build/native-inputs.sha256"
        config = patch.multiple(host, ROOT=self.root, FILES=(), GLOBS=("node/cmd/**/*.go",))
        self.addCleanup(config.stop)
        config.start()

    def test_exact_manifest_and_regular_files(self):
        files = host.snapshot()
        self.assertEqual(list(files), ["node/cmd/tool/main.go", "MANIFEST.sha256"])
        digest = hashlib.sha256(self.source.read_bytes()).hexdigest()
        self.assertEqual(files["MANIFEST.sha256"], f"{digest}  node/cmd/tool/main.go\n".encode())
        self.reviewed.write_bytes(files["MANIFEST.sha256"])
        with patch("sys.argv", ["host.py", "run", "builder@example.invalid"]), patch.object(host.subprocess, "run") as run:
            run.return_value.returncode = 0
            with self.assertRaises(SystemExit) as result:
                host.main()
            self.assertEqual(result.exception.code, 0)
            run.assert_called_once()
            command = run.call_args.args[0]
            self.assertIn("StrictHostKeyChecking=yes", command)
            self.assertIn("ForwardAgent=no", command)
            self.assertIn(hashlib.sha256(self.reviewed.read_bytes()).hexdigest(), command[-1])
            with tarfile.open(fileobj=io.BytesIO(run.call_args.kwargs["input"]), mode="r:gz") as archive:
                self.assertEqual(archive.getnames(), list(files))
                for member in archive:
                    self.assertTrue(member.isfile())
                    self.assertEqual(member.mode, 0o600)
                    self.assertEqual(archive.extractfile(member).read(), files[member.name])

    def test_changed_files_stop_before_ssh(self):
        self.reviewed.write_bytes(host.snapshot()["MANIFEST.sha256"])
        self.source.write_bytes(b"changed")
        with patch("sys.argv", ["host.py", "run", "builder@example.invalid"]), patch.object(host.subprocess, "run") as run:
            with self.assertRaisesRegex(SystemExit, "snapshot changed"):
                host.main()
            run.assert_not_called()

    def test_guest_requires_its_own_manifest_and_explicit_flag(self):
        extra = self.root / "guest.py"
        extra.write_bytes(b"synthetic extra input")
        self.reviewed.write_bytes(host.snapshot()["MANIFEST.sha256"])
        argv = ["host.py", "run", "builder@example.invalid", "--kvm"]
        with patch.object(host, "VM_FILES", ("guest.py",)), patch("sys.argv", argv), patch.object(host.subprocess, "run") as run:
            with self.assertRaisesRegex(SystemExit, "snapshot changed"):
                host.main()
            run.assert_not_called()
            guest = host.snapshot(kvm=True)
            self.assertNotIn("guest.py", host.snapshot())
            self.assertIn("guest.py", guest)
            self.reviewed.with_name("kvm-inputs.sha256").write_bytes(guest["MANIFEST.sha256"])
            run.return_value.returncode = 1
            with self.assertRaises(SystemExit) as result:
                host.main()
            self.assertEqual(result.exception.code, 1)
            run.assert_called_once()
            self.assertIn("tests/native-linux/with-kvm.sh", run.call_args.args[0][-1])

    def test_links_are_never_transferred(self):
        link = self.source.with_name("link.go")
        link.symlink_to(self.source)
        with self.assertRaisesRegex(SystemExit, "Linked"):
            host.snapshot()
        link.unlink()
        os.link(self.source, link)
        with self.assertRaisesRegex(SystemExit, "Linked"):
            host.snapshot()

    def test_unexpected_content(self):
        for data in (b"\x00", b"-----BEGIN OPENSSH PRIVATE KEY-----", b"a" * ((2 << 20) + 1)):
            self.source.write_bytes(data)
            with self.assertRaises(SystemExit):
                host.snapshot()

    def test_hidden_and_cached_paths(self):
        for directory in (".git", "vendor", "target", "node_modules"):
            with self.subTest(directory=directory):
                dest = self.source.parent / directory
                dest.mkdir()
                file = dest / "extra.go"
                file.write_bytes(b"excluded")
                with self.assertRaisesRegex(SystemExit, "hidden or cached"):
                    host.snapshot()
                file.unlink()


if __name__ == "__main__":
    unittest.main()
