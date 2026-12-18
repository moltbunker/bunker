"""Focused Apple silicon checks for the local installer. No UI or network."""

import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "apps/desktop"))
import install_mac


@unittest.skipUnless(sys.platform == "darwin", "Requires macOS exclusive rename")
class LocalInstall(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=install_mac.OUT)
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)

    def test_existing_destination(self):
        source, target = self.work / "stage", self.work / "local"
        source.mkdir()
        target.mkdir()
        original = target.stat().st_ino
        with self.assertRaises(FileExistsError):
            install_mac.move_exclusive(source, target)
        self.assertEqual(original, target.stat().st_ino)
        self.assertTrue(source.is_dir())
        with patch.object(install_mac, "DESTINATION", target):
            with self.assertRaises(FileExistsError):
                install_mac.install(source)
        target.rmdir()
        target.symlink_to("missing")
        with self.assertRaises(FileExistsError):
            install_mac.move_exclusive(source, target)
        self.assertEqual(os.readlink(target), "missing")
        self.assertTrue(source.is_dir())

    def test_refuse_unrelated_bundle_and_escaping_link(self):
        app = self.work / "Bunker.app"
        app.mkdir()
        with self.assertRaises(ValueError):
            install_mac.verified_build(app)
        (app / "alias").symlink_to("..")
        with self.assertRaisesRegex(ValueError, "Link outside"):
            install_mac.verify_payload(app, {})


if __name__ == "__main__":
    unittest.main()
