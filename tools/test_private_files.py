#!/usr/bin/env python3
"""Owner-only files on POSIX and on native Windows Python (no os.fchmod there)."""

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import remote_contract


class PrivateFilesTest(unittest.TestCase):
    def test_bundle_files_are_owner_only(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "bundle"
            remote_contract.write_private_bundle(output, {"secret.txt": b"code"})
            secret = output / "secret.txt"
            self.assertEqual(b"code", secret.read_bytes())
            if os.name == "nt":
                for path in (secret, output):
                    acl = subprocess.run([remote_contract._windows_tool("icacls.exe"), str(path)],
                                         capture_output=True, text=True, check=True).stdout
                    # The current user, plus at most what Python's own 0o700 directory
                    # grants on Windows (SYSTEM, Administrators: the equivalent of root);
                    # nothing inherited from the parent folder.
                    self.assertNotIn("(I)", acl)
                    if path == secret:
                        entries = [line for line in acl.splitlines()[:-2] if line.strip()]
                        self.assertEqual(1, len(entries), acl)
                    for group in ("Everyone", "BUILTIN\\Users", "Authenticated Users"):
                        self.assertNotIn(group, acl)
            else:
                self.assertEqual(0o600, stat.S_IMODE(secret.stat().st_mode))
                self.assertEqual(0o700, stat.S_IMODE(output.stat().st_mode))

    def test_an_existing_file_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "key"
            remote_contract.write_owner_only(path, b"one")
            with self.assertRaises(FileExistsError):
                remote_contract.write_owner_only(path, b"two")
            self.assertEqual(b"one", path.read_bytes())


if __name__ == "__main__":
    unittest.main()
