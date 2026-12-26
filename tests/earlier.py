"""Only invented files. Run with the absolute kdbx_cli and keepassxc-cli paths."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

from pykeepass import PyKeePass
from survival import database, Version


def check(program, xc):
    def run(tool, *args, passwords=1):
        return subprocess.run([tool, *args], input=b"pass\n" * passwords,
                              capture_output=True, timeout=30)

    past = Version(1, "hidden-old", "hidden-recovery", b"hidden-bytes")
    shared = Version(10, "hidden-now")
    a, b, m = map(Path, "ABM")
    a.write_bytes(database([(1, [past, shared]), (2, [past])], limit=1))
    b.write_bytes(database([(1, [Version(20, "hidden-now")])], limit=1))
    m.write_bytes(b.read_bytes())
    merge = run(xc, "merge", "-s", m, a)
    assert merge.returncode == 0, merge
    db = PyKeePass(m, password="pass")
    assert len(db.entries) == 2
    first = db.find_entries(title="hidden-title-1", first=True)
    assert first.password == shared.password
    # Some versions of XC may keep the history. Also check a fixed result
    # with the omitted version, independent of the installed merger.
    if first.history:
        m.write_bytes(database([(1, [Version(20, "hidden-now")]), (2, [past])], limit=1))
    for options in ([], ["--all"]):
        report = run(program, "lost", *options, a, b, m, passwords=3)
        assert report.returncode == 1, report
        assert b"hidden" not in report.stdout + report.stderr
        assert report.stdout.splitlines()[-2] == (
            b"Missing values from earlier versions, counted once per copy and entry: 3. Keep the originals.")
        lines = [s for s in report.stdout.decode().splitlines() if ", earlier version " in s]
        assert lines == ["Copy 1, entry 1, earlier version 1, " + label + ": missing from MERGED and its history"
                         for label in ("password at field 2", "protected field 3", "attachment 1")], lines
    # Same UUID and same contents in M's history, even with a different pool order.
    m.write_bytes(database([(1, [past, Version(20, "hidden-now")]), (2, [past])],
                           limit=1, spare=[b"spare"]))
    report = run(program, "lost", a, b, m, passwords=3)
    assert report.returncode == 0 and b"earlier version" not in report.stdout and b"Missing values" not in report.stdout, report
    help_text = run(program, "lost", "--help")
    assert help_text.returncode == 0 and b"A whole earlier version can be gone" in help_text.stdout


if __name__ == "__main__":
    assert __debug__ and len(sys.argv) == 3 and all(Path(s).is_absolute() for s in sys.argv[1:])
    with tempfile.TemporaryDirectory() as work:
        os.environ["HOME"] = work
        os.chdir(work)
        check(*sys.argv[1:])
    print("source history checks passed")
