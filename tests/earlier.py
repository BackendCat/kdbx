"""Only invented files. Run with the absolute kdbx_cli and keepassxc-cli paths."""
from dataclasses import replace
from pathlib import Path
import os
import subprocess
import sys
import tempfile

from pykeepass import PyKeePass
from sealing import content, seal
from survival import database, Version
from trees import document, identity, string, times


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
        assert lines == ["Copy 1, entry 1, earlier version 1: combination missing from MERGED and its history."] + [
            "Copy 1, entry 1, earlier version 1, " + label + ": missing from MERGED and its history"
            for label in ("password at field 2", "protected field 3", "attachment 1")], lines
    # Same UUID and same contents in M's history, even with a different pool order.
    m.write_bytes(database([(1, [past, Version(20, "hidden-now")]), (2, [past])],
                           limit=1, spare=[b"spare"]))
    report = run(program, "lost", a, b, m, passwords=3)
    assert report.returncode == 0 and b"earlier version" not in report.stdout and b"Missing values" not in report.stdout, report
    # A has (p,r). M still has p with s and r with q. Even --all
    # used to give 0. Repeating a state with a new time counts once.
    pair = Version(1, "p", "r")
    other = replace(pair, time=2, code="s")
    now = replace(pair, time=10, password="q")
    extra = (2, [past])
    b.write_bytes(database([(1, [other, now])]))
    m.write_bytes(database([(1, [other, now]), extra]))
    for original, status, warning in (
        ([pair, now], 1, "earlier version 1: combination"),
        ([pair, replace(pair, time=3), now], 1, "earlier version 1: combination"),
        ([pair], 5, "current combination"),
        ([pair, replace(pair, time=3)], 5, "current combination"),
    ):
        a.write_bytes(database([(1, original), extra]))
        for options in ([], ["--all"]):
            report = run(program, "lost", *options, a, b, m, passwords=3)
            assert report.returncode == status, report
            lines = [s for s in report.stdout.decode().splitlines() if "missing from MERGED" in s]
            sep = ", " if status == 1 else ": "
            assert lines == [f"Copy 1, entry 1{sep}{warning} missing from MERGED and its history."], lines
    # The combination also includes the exact attachment bytes, under the same name.
    a.write_bytes(database([(1, [pair, now]), extra]))
    split = replace(pair, time=2, data=b"other")
    b.write_bytes(database([(1, [split, now])]))
    m.write_bytes(database([(1, [split, now]), extra]))
    report = run(program, "lost", a, b, m, passwords=3)
    assert report.returncode == 1 and b"earlier version 1: combination missing" in report.stdout, report
    # Matching one occurrence twice would turn this into a clean merge.
    def repeated(count, extra):
        value = string("Code", "same")
        entry = f"<Entry><UUID>{identity(1)}</UUID>{times(1)}{value * count}</Entry>"
        if extra:
            entry += f"<Entry><UUID>{identity(2)}</UUID>{times(2)}{value}</Entry>"
        return seal(content(document(f"<Group><UUID>{identity(7)}</UUID>{entry}</Group>")))

    a.write_bytes(repeated(2, True))
    b.write_bytes(repeated(1, False))
    m.write_bytes(repeated(1, True))
    report = run(program, "lost", a, b, m, passwords=3)
    assert report.returncode == 5 and b"current combination missing" in report.stdout, report
    assert b"3 current" not in report.stdout and b"4 current" in report.stdout, report
    help_text = run(program, "lost", "--help")
    assert help_text.returncode == 0 and b"combination of fields and attachments" in help_text.stdout


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("enable assertions")
    assert len(sys.argv) == 3 and all(Path(s).is_absolute() for s in sys.argv[1:])
    with tempfile.TemporaryDirectory() as work:
        os.environ["HOME"] = work
        os.chdir(work)
        check(*sys.argv[1:])
    print("source history checks passed")
