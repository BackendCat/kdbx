"""Check the scripts in a temporary tree. No compiler or release files are needed."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Scripts(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.here = Path(folder.name)
        self.env = {"PATH": f"{self.here}:/usr/bin:/bin", "TMPDIR": str(self.here)}

    def executable(self, name, text):
        path = self.here / name
        path.write_text("#!/bin/bash\n" + text)
        path.chmod(0o700)
        return str(path)

    def call(self, *args):
        return subprocess.run(["/bin/bash", *args], cwd=self.here, env=self.env, capture_output=True, timeout=10)

    def test_checkout(self):
        other = self.here / "other"
        self.env["CDPATH"] = str(other)
        for name in ["tools/release.sh", "tools/licenses.sh", "tools/unproved.sh", "tests/run.sh", "tests/refused/code.sh"]:
            with self.subTest(name=name):
                script = self.here / name
                script.parent.mkdir(parents=True, exist_ok=True)
                (other / script.parent.relative_to(self.here)).mkdir(parents=True, exist_ok=True)
                lines = (ROOT / name).read_text().splitlines()
                end = next(i for i, line in enumerate(lines) if line.startswith("cd "))
                script.write_text("\n".join(lines[:end + 1] + ["pwd", ""]))
                self.assertEqual(self.call(name).stdout.decode().strip(), str(self.here))

    def test_status(self):
        (self.here / "tools").mkdir()
        shutil.copy(ROOT / "tools/release.sh", self.here / "tools")
        self.executable("git", "exit 128\n")
        self.executable("file", "touch reached\nexit 1\n")
        result = self.call("tools/release.sh", "example", "/bin/false")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.here / "reached").exists())

if __name__ == "__main__":
    unittest.main()
