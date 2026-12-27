"""Check the scripts in a temporary tree. No compiler or release files are needed."""

import os
import shutil
import subprocess
import sys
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

    def test_assertions(self):
        for name in ["conflict.py", "earlier.py"]:
            with self.subTest(script=name):
                result = subprocess.run([sys.executable, "-O", ROOT / "tests" / name],
                                        cwd=self.here, capture_output=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"enable assertions", result.stderr)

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

    def test_authors(self):
        # Only the file selection needs the upstream folders.
        selector = (ROOT / "tools/licenses.sh").read_text().split("files=$(find ", 1)[1].split("while IFS=", 1)[0]
        third_party = self.here / "third_party"
        third_party.mkdir()
        for name in ("LICENSE", "AUTHORS", "author.rs"):
            (third_party / name).touch()
        script = self.executable("collect", 'set -eo pipefail\nfolders=(./third_party)\nfiles=$(find ' + selector + 'echo "$files"\n')
        result = self.call(script)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.splitlines(), [b"./third_party/AUTHORS", b"./third_party/LICENSE"])

    def test_status(self):
        (self.here / "tools").mkdir()
        shutil.copy(ROOT / "tools/release.sh", self.here / "tools")
        self.executable("git", "exit 128\n")
        self.executable("file", "touch reached\nexit 1\n")
        result = self.call("tools/release.sh", "example", "/bin/false")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.here / "reached").exists())

    def test_refusals(self):
        base = self.here / "tests/refused"
        patch = base / "code/sample/one.patch"
        patch.parent.mkdir(parents=True)
        shutil.copy(ROOT / "tests/refused/code.sh", base)
        (self.here / "sample").mkdir()
        (self.here / "sample/item").write_text("before\n")
        self.env["RATTLE_BUILD"] = self.executable("check", r"""
path=${1#//}
item=${path%:*}/item
if grep -qx before "$item"; then
    if [[ ${nested:-0} == 0 ]]; then
        nested=1 /bin/bash tests/refused/code.sh || exit 1
    fi
    test -f "$item"
    exit
fi
echo 'wrong item'
exit 1
""")
        for header, good in [("Refused: wrong item", True), ("", False), ("Refused:  ", False),
                             ("Refused: wrong item\nRefused: missing", False)]:
            with self.subTest(header=header):
                patch.write_text(header + "\n--- a/item\n+++ b/item\n@@ -1 +1 @@\n-before\n+after\n")
                self.env["nested"] = "0" if good else "1"
                result = self.call("tests/refused/code.sh")
                self.assertEqual(result.returncode == 0, good, result.stderr)


if __name__ == "__main__":
    unittest.main()
