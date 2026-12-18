"""Host-side input rejection checks. Never start a VM, fetch or run guest code."""

import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

import paper


class GuestInputs(unittest.TestCase):
    def test_worker_headers(self):
        # Header parser inputs only. These bytes cannot execute.
        header = bytearray(120)
        header[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HHI", header, 16, 2, 62, 1)
        struct.pack_into("<Q", header, 32, 64)
        struct.pack_into("<HH", header, 54, 56, 1)
        struct.pack_into("<IIQQQQQQ", header, 64, 1, 5, 0, 0, 0, 120, 120, 4096)
        with self.assertRaisesRegex(SystemExit, "recorded native build"):
            paper.static_worker(header, "0" * 64)
        for field, offset, value in [
            ("magic", 0, 0), ("endian", 5, 2), ("arch", 18, 183), ("dynamic", 64, 2),
            ("interpreter", 64, 3), ("not-executable", 68, 4), ("stride", 54, 1),
            ("offset", 32, 65), ("empty", 56, 0), ("truncated", 96, 121),
        ]:
            data = header.copy()
            data[offset] = value
            with self.subTest(field), self.assertRaises(SystemExit):
                paper.static_worker(data, hashlib.sha256(data).hexdigest())

    def test_input_file_boundary(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work).resolve() / "data"
            path.write_bytes(b"fixture")
            path.chmod(0o600)
            self.assertEqual(paper.checked_input(path, 7, False), b"fixture")
            with self.assertRaises(SystemExit):
                paper.checked_input(path, 7)
            with self.assertRaises(SystemExit):
                paper.checked_input(path, 6, False)
            path.chmod(0o620)
            with self.assertRaises(SystemExit):
                paper.checked_input(path, 7, False)
            path.chmod(0o600)
            alias = path.with_name("alias")
            alias.symlink_to(path)
            with self.assertRaises(SystemExit):
                paper.checked_input(alias, 7, False)
            os.link(path, path.with_name("second"))
            with self.assertRaises(SystemExit):
                paper.checked_input(path, 7, False)

    def test_no_implicit_mode_switch(self):
        for arguments in [
            ["kvm", "amd64"],
            ["kvm", "amd64", "--worker-sha256", "incomplete"],
            ["kvm", "arm64", "--worker-sha256", "a" * 64],
            ["prerequisites", "amd64", "--worker-sha256", "a" * 64],
        ]:
            cmd = [sys.executable, "-B", str(paper.HERE / "paper.py"), *arguments]
            result = subprocess.run(cmd, capture_output=True, timeout=5)
            with self.subTest(arguments):
                self.assertEqual(result.returncode, 2)
                self.assertNotIn(b"PASS", result.stdout)
                self.assertNotIn(b"Building", result.stdout)


if __name__ == "__main__":
    unittest.main()
