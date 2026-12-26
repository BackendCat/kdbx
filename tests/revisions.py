"""Reopen both merge orders. A winning password alone says nothing about the history or its files."""

import shutil
import time

from checking import BUILT, WORK, check, opened, report, run, saved_by_keepassxc, skip
from model import time as stamp
from sealing import Stream, content, seal
from trees import complete, moment

PROGRAM = BUILT / "kdbx_cli"
A, B, MERGED = [WORK / name for name in ("first.kdbx", "second.kdbx", "merged.kdbx")]
FUTURE = 2_100_000_000
BASE = "password Bank"


def fixture(old=None, **limits):
    tree = complete(Stream(b"i" * 64), **limits)
    if old is not None:
        tag = "<LastModificationTime>{}</LastModificationTime>"
        tree = tree.replace(tag.format(moment(2)).encode(), tag.format(stamp(old)).encode())
    A.write_bytes(seal(content(tree, [b"attached"])))


def edit(path, password):
    status, output, error = run(PROGRAM, "edit", "--password", path, "Bank", typed=f"pass\n{password}\n".encode())
    check(f"edit to {password}", (status, error), (0, ""))
    return output


def versions(path):
    vault = opened(path)
    entry = vault.find_entries(title="Bank", first=True)
    return [entry, *entry.history]


def passwords(path):
    return [it.password for it in versions(path)]


def xc(*args, typed=b""):
    status, output, error = saved_by_keepassxc(*args, typed=b"pass\n" + typed)
    if status:
        raise RuntimeError((args, error))
    return output


def both():
    for target, source in [(A, B), (B, A)]:
        shutil.copyfile(target, MERGED)
        xc("merge", "-s", MERGED, source)
        check("same entry after merge", versions(MERGED)[0].uuid, versions(source)[0].uuid)
        yield target


def rollback():
    for slots in (1, 10):
        fixture(FUTURE, max_items=slots)
        shutil.copyfile(A, B)
        output = edit(B, "after")
        check("one second past the old time", versions(B)[0].mtime.timestamp(), FUTURE + 1)
        check("warning on a clock rollback", "ahead" in output, True)
        for target in both():
            check(f"rollback into {target.name} with {slots} slots", passwords(MERGED), ["after", BASE])


def empty():
    fixture(max_items=1)
    edit(A, "current")
    shutil.copyfile(A, B)
    before = set(WORK.glob("*.bak"))
    status, output, error = run(PROGRAM, "edit", "--url", "", B, "Bank", typed=b"pass\n")
    check("absent URL", (status, "nothing was written" in output, error), (0, True, ""))
    check("no new backup", set(WORK.glob("*.bak")), before)
    check("same bytes", B.read_bytes() == A.read_bytes(), True)
    for target in both():
        check(f"empty URL into {target.name}", passwords(MERGED), ["current", BASE])


if shutil.which("keepassxc-cli"):
    rollback()
    empty()
else:
    skip("merge histories", "keepassxc-cli is not here")
report("revisions")
