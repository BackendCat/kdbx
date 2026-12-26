"""Reopen both merge orders. A winning password alone says nothing about the history or its files."""

from copy import deepcopy
import shutil
import time

import tracing
from checking import BUILT, WORK, check, opened, report, run, saved_by_keepassxc, skip
from model import time as stamp
from sealing import Stream, content, seal
from trees import complete, moment

PROGRAM = BUILT / "kdbx_cli"
A, B, MERGED = [WORK / name for name in ("first.kdbx", "second.kdbx", "merged.kdbx")]
FUTURE = 2_100_000_000
BASE = "password Bank"


def fixture(old=None, attachment=None, **limits):
    tree = complete(Stream(b"i" * 64), **limits)
    if old is not None:
        tag = "<LastModificationTime>{}</LastModificationTime>"
        tree = tree.replace(tag.format(moment(2)).encode(), tag.format(stamp(old)).encode())
    binaries = [b"attached"]
    if attachment:
        binaries.append(attachment)
        at = tree.index(b"<AutoType>", tree.index(b">Bank</Value>"))
        tree = tree[:at] + b'<Binary><Key>scan</Key><Value Ref="1"/></Binary>' + tree[at:]
    A.write_bytes(seal(content(tree, binaries)))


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
        edit(B, "after")
        for target in both():
            check(f"rollback into {target.name} with {slots} slots", passwords(MERGED), ["after", BASE])

    fixture(FUTURE + 146097 * 86400)
    check("a full calendar cycle ahead", "after 24360718-132001 UTC" in edit(A, "later"), True)


def ahead():
    """An entry just ahead is waited for, so that no file has a time that is still to come. One years ahead is told."""
    for command, *new in (["edit", "--url", "new"], ["remove"]):
        for seconds in (0, 1):
            old = int(time.time()) + seconds
            fixture(old)
            status, output, error = run(PROGRAM, command, *new, A, "Bank", typed=b"pass\n")
            check(f"{command}, {seconds} ahead", (status, "ahead" in output, error), (0, False, ""))
            changed = versions(A)[0].mtime.timestamp()
            # The clock of a file system can be some milliseconds behind.
            check(f"{command}, {seconds} ahead: later, and written then", (changed > old, A.stat().st_mtime + .02 > changed), (True, True))

        fixture(int(time.time()) + 1)
        other = A.read_bytes() + b"x"
        status = tracing.trace([PROGRAM, command, *new, A, "Bank"], b"pass\n", WORK,
                               lambda _, call, __: call == "nanosleep" and A.write_bytes(other) and None)
        told = (WORK / "error").read_text()
        check(f"{command}: another save during the wait stays", (status, "changed meanwhile" in told, A.read_bytes() == other), (2, True, True))

        fixture(FUTURE)
        status, output, error = run(PROGRAM, command, *new, A, "Bank", typed=b"pass\n")
        check(f"{command}, years ahead", (status, "Wait until after 20360718-132001 UTC.\n" in output, error), (0, True, ""))
        check(f"{command}, years ahead: the time", versions(A)[0].mtime.timestamp(), FUTURE + 1)


def empty():
    fixture(max_items=1)
    edit(A, "current")
    shutil.copyfile(A, B)
    status, output, error = run(PROGRAM, "edit", "--url", "", B, "Bank", typed=b"pass\n")
    check("absent URL", (status, "nothing was written" in output, error), (0, True, ""))
    check("same bytes", B.read_bytes() == A.read_bytes(), True)
    for target in both():
        check(f"empty URL into {target.name}", passwords(MERGED), ["current", BASE])


def attach(path, data, replace=False):
    source = WORK / "scan"
    source.write_bytes(data)
    xc("attachment-import", *(["-f"] if replace else []), path, "Bank", "scan", source)


def scans(path):
    # Each file has its own numbering. Read references in earlier versions too.
    vault = opened(path)
    return [vault.binaries[int(node.find("Value").get("Ref"))] for entry in versions(path)
            for node in entry._element.findall("Binary") if node.findtext("Key") == "scan"]


def later_than(path):
    delay = versions(path)[0].mtime.timestamp() + 1.02 - time.time()
    if 0 < delay < 5:
        time.sleep(delay)


def together(kind):
    for attempt in range(6):
        fixture()
        if time.time() % 1 > .4:
            time.sleep(1.02 - time.time() % 1)
        start = int(time.time())
        if kind == "replace":
            attach(A, b"original")
            shutil.copyfile(A, B)
            attach(B, b"replacement", replace=True)
        else:
            shutil.copyfile(A, B)
            edit(A, "first")
            if kind == "siblings":
                edit(B, "second")
            else:
                attach(B, b"right")
        if int(time.time()) == start:
            check(f"{kind} times", [versions(path)[0].mtime.timestamp() for path in (A, B)], [start, start])
            return
    raise RuntimeError(f"could not fit {kind} into one second")


def one_second():
    """One copy is changed twice in a second, here and then by KeePassXC, and the other copy was made between the two."""
    for attempt in range(8):
        fixture()
        time.sleep(1.02 - time.time() % 1)
        start = int(time.time())
        edit(A, "first")
        shutil.copyfile(A, B)
        xc("edit", "-p", A, "Bank", typed=b"second\n")
        if int(time.time()) == start:
            break
    else:
        raise RuntimeError("could not fit two edits into one second")
    check("two edits in one second have one time", [versions(path)[0].mtime.timestamp() for path in (A, B)], [start, start])
    for target in both():
        print("two edits in one second into", target.name, passwords(MERGED))


def linear():
    fixture()
    edit(A, "first")
    shutil.copyfile(A, B)
    edit(B, "second")
    check("the second is later", versions(B)[0].mtime > versions(A)[0].mtime, True)
    for target in both():
        check(f"two edits into {target.name}", passwords(MERGED), ["second", BASE, "first"])
    later_than(B)
    edit(B, "third")
    for target in both():
        check(f"three edits into {target.name}", passwords(MERGED), ["third", BASE, "first", "second"])


def conflicts():
    # Log omissions by the external editor. A later release may retain both sides.
    for kind in ("siblings", "attachment", "replace"):
        together(kind)
        if kind == "siblings":
            check("unrelated addition", run(PROGRAM, "add", B, "Extra", typed=b"pass\nadded\n")[0], 0)
        if kind == "replace":
            later_than(B)
            edit(B, "third")
            check("two scans before merge", set(scans(B)), {b"original", b"replacement"})
        for target in both():
            if kind == "siblings":
                check("Extra came through", bool(opened(MERGED).find_entries(title="Extra")), True)
            if kind == "replace":
                check("the newer head wins", passwords(MERGED)[0], "third")
            missing = set(passwords(A) + passwords(B)) - set(passwords(MERGED))
            absent = set(scans(A) + scans(B)) - set(scans(MERGED))
            print(kind, "into", target.name, "missing", sorted(missing), sorted(absent),
                  "absent from the pool", sorted(absent - set(opened(MERGED).binaries)))
            before = passwords(MERGED), scans(MERGED)
            status, _, _ = run(PROGRAM, "edit", "--url", "later", MERGED, "Почта", typed=b"pass\n")
            check("unrelated save", status, 0)
            check("same after reopening", (passwords(MERGED), scans(MERGED)), before)


def backup(output):
    path = output.split("the file as it was: ")[1].splitlines()[0]
    return WORK / path


def restored():
    fixture()
    shutil.copyfile(backup(edit(A, "service")), B)
    later_than(A)
    check("edit a restored copy", run(PROGRAM, "edit", "--user-name", "later", B, "Bank", typed=b"pass\n")[0], 0)
    for target in both():
        check("new user name", versions(MERGED)[0].username, "later")
        print("restore into", target.name, passwords(MERGED))


def growth():
    small, large = b"x" * 1024, b"y" * 102400
    fixture(attachment=small, max_size=8192)
    output = edit(A, "small")
    check("kept the predecessor", "earlier versions removed: 0. The version just replaced was kept." in output, True)
    later_than(A)
    attach(A, large, replace=True)
    check("both old scans", list(map(len, scans(A))), [102400, 1024, 1024])
    later_than(A)
    shutil.copyfile(A, B)
    output = edit(B, "big")
    check("lost all three", "earlier versions removed: 3. The version just replaced was removed." in output, True)
    check("named backup", backup(output).read_bytes() == A.read_bytes(), True)
    check("only the new password", passwords(B), ["big"])
    check("large scan", scans(B) == [large], True)
    for target in both():
        check("current password after growth", passwords(MERGED)[0], "big")
        check("current scan after growth", scans(MERGED)[0] == large, True)
        print("growth into", target.name, passwords(MERGED), list(map(len, scans(MERGED))))
    output = edit(B, "again")
    check("no room for one", "earlier versions removed: 1. The version just replaced was removed." in output, True)


def limited():
    fixture(max_items=1)
    edit(A, "first")
    output = edit(A, "second")
    check("lost only the oldest", "earlier versions removed: 1. The version just replaced was kept." in output, True)
    check("one slot", passwords(A), ["second", "first"])
    fixture(FUTURE, max_items=1)
    edit(A, "future")
    shutil.copyfile(A, B)
    xc("edit", "-p", B, "Bank", typed=b"later\n")
    check("other editor went back", versions(B)[0].mtime.timestamp() < FUTURE, True)
    for target in both():
        print("after a future time into", target.name, passwords(MERGED))


def history_warning(status, output, error):
    check("saved with a warning on stderr", (status, "ahead" in output, len(error.splitlines())), (0, False, 2))
    for word in ("20400101-000000 UTC", "still current", "old password", "third file",
                 "lost A B MERGED", "one merge", "both originals", "KeePassXC", "replace all working copies"):
        check(f"warning includes {word}", word in error, True)
    check("no wait for history", "wait" in error.lower(), False)


def history_dates():
    for command, *args in (["edit", "--url", "new"], ["remove"]):
        end = 253_402_300_799  # Last second of 9999
        fixture(end)
        status, output, error = run(PROGRAM, command, *args, A, "Bank", typed=b"pass\n")
        check("five digit year", (status, "10000-01-01 00:00:00 UTC" in output, error), (0, True, ""))

        for old in ("unreadable", "2020-01-01T00:00:00Z", "AAAAAA==", "twice", stamp(100), stamp(end), stamp(2_208_988_800)):
            fixture()
            vault = opened(A)
            bank = vault.find_entries(title="Bank", first=True)
            bank.save_history()
            version = bank.history[0]._element
            if old == "twice":
                version.append(deepcopy(version.find("Times")))
            else:
                version.find("Times/LastModificationTime").text = old
            vault.save()
            result = run(PROGRAM, command, *args, A, "Bank", typed=b"pass\n")
            if old == stamp(2_208_988_800):
                history_warning(*result)
            elif old == stamp(end):
                check("history in year 9999", (result[0], "99991231-235959 UTC" in result[2]), (0, True))
            else:
                check(f"{command} with {old} in history", (result[0], result[2]), (0, ""))
            check(f"{command} dated by the clock", versions(A)[0].mtime.timestamp() <= time.time(), True)

        fixture()
        vault = opened(A)
        bank = vault.find_entries(title="Bank", first=True)
        for date in (stamp(FUTURE), stamp(2_208_988_800), "unreadable"):
            bank.save_history()
            bank.history[-1]._element.find("Times/LastModificationTime").text = date
        vault.save()
        history_warning(*run(PROGRAM, command, *args, A, "Bank", typed=b"pass\n"))
        bank._element.find("Times/LastModificationTime").text = stamp(FUTURE)
        vault.save()
        status, output, error = run(PROGRAM, command, *args, A, "Server", typed=b"pass\n")
        check(f"{command} ignores another entry", (status, error), (0, ""))
        status, output, error = run(PROGRAM, command, *args, A, "Bank", typed=b"pass\n")
        check(f"{command} warns only for the entry", (status, "20360718-132001 UTC" in output, error), (0, True, ""))


def future_history():
    future = 2_208_988_800  # 2040-01-01 UTC
    for slots in (1, 10):
        fixture(future, max_items=slots)
        shutil.copyfile(A, B)
        xc("edit", "-p", B, "Bank", typed=b"later\n")
        current, *history = versions(B)
        check("KeePassXC reset the time", current.mtime.timestamp() < future, True)
        check("the future time remains in history", history[-1].mtime.timestamp(), future)
        synced = B.read_bytes()
        history_warning(*run(PROGRAM, "edit", "--password", B, "Bank", typed=b"pass\nlast\n"))
        check("history did not advance the clock", versions(B)[0].mtime.timestamp() <= time.time(), True)

        # A still has the 2040 version as its current entry.
        for target in both():
            check(f"old password wins into {target.name}, {slots} slots", passwords(MERGED)[0], BASE)
            status, output, error = run(PROGRAM, "lost", A, B, MERGED, typed=b"pass\n" * 3)
            state = "missing from MERGED" if slots == 1 else "only in MERGED history"
            why = "both changed or order unknown (check both)" if slots == 1 else "went back (this copy is probably right)"
            line = f"Copy 2, entry 2, password at field 2: {why}, {state}"
            check("find the displaced password", (status, line in output, error),
                  (5, True, ""))
            original = MERGED.read_bytes()
            output = edit(MERGED, "last")
            check("only the current date warns", "Wait until after 20400101-000001 UTC." in output, True)
            check("recovered", (passwords(MERGED)[0], versions(MERGED)[0].mtime.timestamp()), ("last", future + 1))
            status, output, error = run(PROGRAM, "lost", "--all", A, B, MERGED, typed=b"pass\n" * 3)
            check("now the desired password is current", (status, "Copy 2, entry 2, password at field 2: current" in output, error),
                  (5, True, ""))  # WORK now has a version neither source had.

            # KeePassXC can instead put the entry back on the clock. Replace both working copies.
            MERGED.write_bytes(original)
            xc("edit", "-p", MERGED, "Bank", typed=b"last\n")
            restored = versions(MERGED)[0]
            check("recovered on today's clock", (restored.password, restored.mtime.timestamp() < future), ("last", True))
            left, right = WORK / "left.kdbx", WORK / "right.kdbx"
            for path in (left, right):
                shutil.copyfile(MERGED, path)
            later_than(left)
            xc("edit", "-p", right, "Bank", typed=b"next\n")
            for first, second in [(left, right), (right, left)]:
                shutil.copyfile(first, MERGED)
                xc("merge", "-s", MERGED, second)
                check("next password survives recovery", passwords(MERGED)[0], "next")

        # Both copies now agree. A later change by KeePassXC must survive in either order.
        A.write_bytes(synced)
        B.write_bytes(synced)
        history_warning(*run(PROGRAM, "edit", "--password", A, "Bank", typed=b"pass\nfirst-change\n"))
        shutil.copyfile(A, B)
        later_than(A)
        xc("edit", "-p", B, "Bank", typed=b"latest\n")
        for target in both():
            check(f"after sync into {target.name}, {slots} slots", passwords(MERGED)[0], "latest")


def different_fields():
    for slots in (-1, 0, 1, 2, 10, 20):
        fixture(max_items=slots)
        shutil.copyfile(A, B)
        edit(A, "service")
        later_than(A)
        xc("edit", "--notes", "later", B, "Bank")
        check("different seconds", versions(A)[0].mtime < versions(B)[0].mtime, True)
        for target in both():
            check("later notes", versions(MERGED)[0].notes, "later")
            print("different fields", slots, "into", target.name, passwords(MERGED))


ahead()
history_dates()
if shutil.which("keepassxc-cli"):
    different_fields()
    rollback()
    empty()
    linear()
    conflicts()
    one_second()
    restored()
    growth()
    limited()
    future_history()
else:
    skip("merge histories", "keepassxc-cli is not here")
report("revisions")
