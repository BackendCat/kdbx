"""What a save of the program does to the files: that no moment, no failing call and no full disk harms the old one.

Usage: saving.py
"""

import errno
import fcntl
import os
import re
import resource
import shutil
import signal
import stat
import subprocess

import tracing
from checking import BUILT, ENVIRONMENT, WORK, check, dump, report, run, skip
from sealing import Stream, content, seal
from trees import complete

PROGRAM = BUILT / "kdbx_cli"
FOLDER = WORK / "vault"
FILE = FOLDER / "my vault.kdbx"
BACKUP = FOLDER / "my vault.kdbx.bak"
LOCK = FOLDER / ".my vault.kdbx.lock"
OLD = seal(content(complete(Stream(b"i" * 64)), [b"attached"]))
ADD = ["add", "--user-name", "me", "--url", "https://x.example", FILE, "New one"]
TYPED = b"pass\nsecret of it\n"

CHANGED = re.escape(f". The file as it was: {BACKUP}\n")


def fresh_folder():
    shutil.rmtree(FOLDER, ignore_errors=True)
    FOLDER.mkdir()
    FILE.write_bytes(OLD)


def program(*arguments, typed=TYPED):
    return run(PROGRAM, *arguments, typed=typed)


def names():
    return sorted(path.name for path in FOLDER.iterdir())


def refused(name, arguments, message, typed=TYPED, status=2):
    before = {path.name: path.lstat().st_mtime_ns for path in FOLDER.iterdir()}
    result = program(*arguments, typed=typed)
    check(name, (result[0], result[1], message in result[2]), (status, "", True))
    check(f"{name}: nothing changed", {path.name: path.lstat().st_mtime_ns for path in FOLDER.iterdir()}, before)


def shown(*arguments):
    status, output, _ = program("show", "--reveal", *arguments, typed=b"pass\n")
    return output.splitlines() if status == 0 else None


def commands():
    fresh_folder()
    status, output, error = program(*ADD)
    check("add", (status, bool(re.fullmatch("the entry was added" + CHANGED, output)), error), (0, True, ""))
    check("the added entry", shown(FILE, "New one"),
          ["New one", "  Title: New one", "  UserName: me", "  URL: https://x.example", "  Password: secret of it", "  Notes: "])
    check("the backup is the old file", BACKUP.read_bytes(), OLD)
    check("nothing else is left", names(), [FILE.name, BACKUP.name])

    before = FILE.read_bytes()
    status, output, error = program("edit", "--title", "Newer", "--password", FILE, "New one", typed=b"pass\nanother\n")
    check("edit", (status, bool(re.fullmatch("the entry was changed" + CHANGED, output)), error), (0, True, ""))
    check("the edited entry", shown("--history", FILE, "Newer"), [
        "Newer", "  Title: Newer", "  UserName: me", "  URL: https://x.example", "  Password: another", "  Notes: ",
        "earlier version 1", "  Title: New one", "  UserName: me", "  URL: https://x.example", "  Password: secret of it", "  Notes: "])
    check("one backup, of the last save", (names(), BACKUP.read_bytes()), ([FILE.name, BACKUP.name], before))

    check("in a group", program("add", "--group", "Работа/Deep", "--generate", "--length", "33", FILE, "Deeper", typed=b"pass\n")[0], 0)
    fields = "\n".join(shown(FILE, "Работа/Deep/Deeper"))
    check("a password drawn at random", bool(re.search(r"^  Password: [\w-]{33}$", fields, re.ASCII | re.MULTILINE)), True)
    check("a number", program("edit", "--url", "", "--number", "2", FILE, typed=b"pass\n")[0], 0)
    status, output, error = program("remove", FILE, "Почта", typed=b"pass\n")
    check("remove", (status, bool(re.fullmatch("the entry was moved to the recycle bin" + CHANGED, output)), error), (0, True, ""))
    listed = program("list", FILE, typed=b"pass\n")[1].splitlines()
    check("the list afterwards", [line[3:] for line in listed],
          ["Bank", "Newer", "Работа/Server", "Работа/Deep/Deep one", "Работа/Deep/Deeper", "Recycle Bin/Old one", "Recycle Bin/Почта"])
    if shutil.which("keepassxc-cli"):
        check("KeePassXC opens it", run("keepassxc-cli", "ls", "-R", "-f", FILE, typed=b"pass\n")[0], 0)
    else:
        skip("KeePassXC opens it", "keepassxc-cli is not here")

    refused("no such entry", ["remove", FILE, "Nobody"], "there is no such entry", status=1)
    refused("no such group", ["add", "--group", "Nowhere", FILE, "x"], "there is no such group", status=1)
    refused("in the bin already", ["remove", FILE, "Почта"], "the entry is in the recycle bin already")
    refused("a character", ["add", FILE, "a\x1bb"], "a character that the file can't hold")
    refused("a character in a password", ["add", FILE, "x"], "a character that the file can't hold", typed=b"pass\na\x07\n")
    refused("a wrong password", ["add", FILE, "x"], "is wrong", typed=b"other\nx\n", status=3)
    refused("no new password", ["add", FILE, "x"], "the new password can't be read", typed=b"pass\n")


def generating():
    lines = [program("generate", "--length", "5000" if n == 0 else "1024", typed=b"") for n in range(4)]
    check("too long", lines[0][0], 2)
    drawn = [output.rstrip("\n") for _, output, _ in lines[1:]]
    check("each is another", len(set(drawn)), 3)
    check("all 64 characters come", (len(set("".join(drawn))), {len(it) for it in drawn}), (64, {1024}))
    check("the usual length", len(program("generate", typed=b"")[1]), 21)
    for wrong in [["generate", FILE], ["generate", "--length", "0"], ["generate", "--reveal"], ["edit", FILE, "x"],
                  ["edit", "--password", "--generate", FILE, "x"], ["add", "--password", FILE, "x"], ["add", FILE],
                  ["remove", "--title", "x", FILE, "x"], ["add", "--length", "3", FILE, "x"], ["list", "--generate", FILE]]:
        check(f"wrong arguments {wrong}", program(*wrong)[0:2], (2, ""))


def who_else():
    fresh_folder()
    LOCK.write_bytes(b"")
    refused("KeePassXC has it open", ADD, "KeePassXC has this file open")
    LOCK.unlink()
    LOCK.symlink_to("nothing")
    refused("a lock that is a link", ADD, "KeePassXC has this file open")
    LOCK.unlink()

    # It waits for the second line of its input, and meanwhile somebody else writes the file.
    for name, meanwhile, message in [
        ("changed meanwhile", lambda: FILE.write_bytes(OLD + b"x"), "somebody else changed the file meanwhile"),
        ("opened meanwhile", lambda: LOCK.write_bytes(b""), "KeePassXC has this file open"),
        ("gone meanwhile", FILE.unlink, "No such file"),
    ]:
        fresh_folder()
        with subprocess.Popen([PROGRAM, *ADD], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=ENVIRONMENT) as process:
            process.stdin.write(b"pass\n")
            process.stdin.flush()
            wait_until_it_reads(process.pid)
            meanwhile()
            left = names()
            output, error = process.communicate(b"new\n", timeout=60)
        check(name, (process.returncode, output, message in error.decode()), (2, b"", True))
        check(f"{name}: nothing is left", names(), left)

    fresh_folder()
    folder = os.open(FOLDER, os.O_RDONLY)
    fcntl.flock(folder, fcntl.LOCK_EX)
    refused("another save at the same time", ADD, "another program is saving in this folder")
    os.close(folder)


def wait_until_it_reads(process):
    """Until the process waits for its input. It has read the file by then."""
    while True:
        call = open(f"/proc/{process}/syscall").read().split()
        if call[0] == "0" and call[1] == "0x0":
            return


def kinds_of_files():
    fresh_folder()
    FILE.chmod(0o640)
    old_mask = os.umask(0o077)
    program(*ADD)
    os.umask(old_mask)
    check("the mode stays", [stat.S_IMODE(path.stat().st_mode) for path in (FILE, BACKUP)], [0o640, 0o640])

    fresh_folder()
    link = WORK / "link.kdbx"
    link.unlink(missing_ok=True)
    link.symlink_to(FILE)
    check("through a link", program("add", link, "New one")[0], 0)
    check("the link stays, and its file is changed", (link.is_symlink(), names(), BACKUP.read_bytes()), (True, [FILE.name, BACKUP.name], OLD))

    fresh_folder()
    BACKUP.mkdir()
    refused("a backup that is a folder", ADD, str(BACKUP))
    fresh_folder()
    refused("a folder", ["add", FOLDER, "x"], "only a regular file can be changed")
    FOLDER.chmod(0o500)
    if os.getuid():
        refused("a folder that can't be written", ADD, "Permission denied")
    FOLDER.chmod(0o700)


def what_a_save_could_harm():
    """The old file gets the name of the backup, so nothing else may be known by that name, and the key file least of all."""
    key = b"q" * 32
    locked = seal(content(complete(Stream(b"i" * 64)), [b"attached"]), key=key)
    outside, other_folder = WORK / "outside", WORK / "other folder"
    other_folder.unlink(missing_ok=True)
    other_folder.symlink_to(FOLDER)

    def folder(file=locked):
        fresh_folder()
        FILE.write_bytes(file)
        outside.unlink(missing_ok=True)
        outside.write_bytes(key)

    def is_safe(name, key_path, message, path=FILE):
        before = FILE.read_bytes(), outside.read_bytes()
        refused(name, ["add", "--key-file", key_path, path, "x"], message)
        check(f"{name}: both inputs", (FILE.read_bytes(), outside.read_bytes()), before)

    folder()
    check("a key file elsewhere", program("add", "--key-file", outside, FILE, "x")[0], 0)
    check("a second save over the first backup", program("add", "--key-file", outside, FILE, "y")[0], 0)
    folder()
    BACKUP.write_bytes(key)
    is_safe("the key file has the name of the backup", BACKUP, "the key file is")
    is_safe("the same through a linked folder", other_folder / BACKUP.name, "the key file is")
    link = WORK / "link to a key"
    link.unlink(missing_ok=True)
    link.symlink_to(BACKUP)
    is_safe("the same through a link", link, "the key file is")
    is_safe("a key file at the name of the backup that is not used now", outside, "is no KeePass file")
    folder()
    BACKUP.symlink_to(outside)
    is_safe("a key file through the link that a backup would replace", BACKUP, "is a link or no regular file")
    is_safe("a backup that is a link", outside, "is a link or no regular file")
    folder()
    os.link(outside, BACKUP)
    is_safe("a key file with a second name, the backup's", outside, "the key file is")
    folder()
    BACKUP.write_bytes(OLD)
    os.link(BACKUP, FOLDER / "kept")
    is_safe("a backup with a second name", outside, "is a link or no regular file")
    folder()
    os.link(FILE, FOLDER / "second name")
    is_safe("a database with two names", outside, "has more than one name")
    folder()
    BACKUP.symlink_to(FILE)
    is_safe("a database through the link that a backup would replace", outside, "is a link or no regular file", path=BACKUP)
    folder()
    is_safe("a database as its own key", FILE, "are the same file")


def another_save_at_the_last_moment():
    """Another program puts its file there after the last look, right before the names are exchanged."""
    others = seal(content(complete(Stream(b"j" * 64)), [b"of another program"]))

    def replace():
        path = FOLDER / "of another program"
        path.write_bytes(others)
        path.rename(FILE)

    for name, meanwhile in [("renamed there", replace), ("written in place", lambda: FILE.write_bytes(others))]:
        fresh_folder()
        BACKUP.write_bytes(OLD + b"of before")
        status = tracing.run_with([PROGRAM, *ADD], TYPED, WORK, "renameat2", meanwhile)
        check(f"{name}: refused", (status, "somebody else changed the file meanwhile" in (WORK / "error").read_text()), (2, True))
        check(f"{name}: the other file has the name", FILE.read_bytes() == others, True)
        check(f"{name}: nothing else changed", (names(), BACKUP.read_bytes() == OLD + b"of before"), ([FILE.name, BACKUP.name], True))

    fresh_folder()
    status = tracing.run_with([PROGRAM, *ADD], TYPED, WORK, "renameat2", FILE.unlink)
    check("deleted at the last moment", (status, names()), (2, []))


def full_disk():
    fresh_folder()
    for limit in (0, 1, len(OLD) // 2, len(OLD) - 1):
        for signals in (signal.SIG_IGN, signal.SIG_DFL):
            def before():
                resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
                signal.signal(signal.SIGXFSZ, signals)
            done = subprocess.run([PROGRAM, *ADD], input=TYPED, capture_output=True, env=ENVIRONMENT, preexec_fn=before,
                                  restore_signals=False)
            is_told = signals == signal.SIG_IGN
            check(f"no more than {limit} bytes, {signals.name}", (done.returncode, b"File too large" in done.stderr),
                  (2, True) if is_told else (-signal.SIGXFSZ, False))
            check("the file is the old one", (FILE.read_bytes() == OLD, BACKUP.exists()), (True, False))
            if is_told:
                check("nothing is left", names(), [FILE.name])
            for left in FOLDER.glob(".*"):
                left.unlink()


def every_call():
    """Kills the program before each of its system calls, and lets each fail. `EINVAL` also stands for a file system that can't
    exchange two names."""
    fresh_folder()
    check("it works by itself", program(*ADD)[0], 0)
    new_view = dump(FILE)
    fresh_folder()
    old_view = dump(FILE)
    counts = {"old": 0, "new": 0}
    for error in (None, errno.EIO, errno.ENOSPC, errno.EINVAL):
        place = 0
        while True:
            fresh_folder()
            call, status = tracing.run_to([PROGRAM, *ADD], TYPED, WORK, place, error)
            if call is None:
                check("it ends by itself", status, 0)
                break
            name = f"{'killed before' if error is None else errno.errorcode[error] + ' of'} call {place}, {call}"
            is_old = FILE.read_bytes() == OLD
            check(f"{name}: a whole file", dump(FILE), old_view if is_old else new_view)
            left = [it for it in names() if it not in (FILE.name, BACKUP.name)]
            if BACKUP.exists():
                check(f"{name}: the backup", BACKUP.read_bytes() == OLD, True)
            elif not is_old:
                check(f"{name}: the old file is there", [(FOLDER / it).read_bytes() == OLD for it in left], [True])
            if error is None:
                counts["old" if is_old else "new"] += 1
                check(f"{name}: what is left", [it for it in left if not re.fullmatch(r"\.my vault\.kdbx\.saving-[0-9a-f]{32}", it)], [])
                check(f"{name}: a save afterwards", program(*ADD)[0], 0)
            else:
                told = (WORK / "error").read_text()
                check(f"{name}: nothing is left", left, [])
                is_right = is_old if status else not is_old
                is_said = status == 2 and "the file is changed, but" in told
                check(f"{name}: the status {status} fits, {told!r}", is_right or is_said, True)
            place += 1
    check("kills before and after the new name", counts["old"] > 20 and counts["new"] > 2, True)
    print(f"killed before each of {sum(counts.values())} system calls: {counts['old']} left the old file, {counts['new']} the new one")


commands()
generating()
who_else()
kinds_of_files()
what_a_save_could_harm()
another_save_at_the_last_moment()
full_disk()
every_call()
report("saving")
