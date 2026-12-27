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
import struct
import subprocess
import time
from pathlib import Path

import tracing
from checking import BUILT, ENVIRONMENT, WORK, check, dump, report, run, skip, wait_until_it_has_read
from model import time as stamp
from sealing import Stream, content, seal
from trees import complete, moment

PROGRAM = BUILT / "kdbx_cli"
FOLDER = WORK / "vault"
FILE = FOLDER / "my vault.kdbx"
LOCK = FOLDER / ".my vault.kdbx.lock"
OLD = seal(content(complete(Stream(b"i" * 64)), [b"attached"]))
ADD = ["add", "--user-name", "me", "--url", "https://x.example", FILE, "New one"]
EXCHANGE = 2  # `RENAME_EXCHANGE`
TYPED = b"pass\nsecret of it\n"
MORE = ("the input has more lines than kdbx reads. Nothing was changed. If a program prints notes after a password, "
        "take the first line with `sed -n '1p'` and check that the program succeeded. See `--help` for a Bash example.\n")

BACKUP_NAME = re.escape(FILE.name) + r"\.20\d{6}-\d{6}(-\d+)?\.bak"
HIDDEN_NAME = re.escape(f".{FILE.name}.saving-") + "[0-9a-f]{32}"


def says(what, output):
    """Whether the output has what was done to which entry, and the name of the old file."""
    if what.startswith("the entry was changed"):
        what += "\nearlier versions removed: 0. The version just replaced was kept."
    return bool(re.fullmatch(re.escape(f"{what}\nthe file as it was: {FOLDER}/") + BACKUP_NAME + "\n", output))


def fresh_folder():
    shutil.rmtree(FOLDER, ignore_errors=True)
    FOLDER.mkdir()
    FILE.write_bytes(OLD)


def typed_for(arguments):
    """What this command reads, and nothing more, as it refuses that."""
    has_new = "--password" in arguments if arguments[0] == "edit" else arguments[0] == "add" and "--generate" not in arguments
    return TYPED if has_new else b"pass\n"


def program(*arguments, typed=None):
    return run(PROGRAM, *arguments, typed=typed_for(arguments) if typed is None else typed)


def names():
    return sorted(path.name for path in FOLDER.iterdir())


def backups():
    """What each backup holds, in the order of the saves."""
    def order(path):
        moment, count = re.fullmatch(r".*\.(\d{8}-\d{6})-?(\d*)\.bak", path.name).groups()
        return moment, int(count or 1)
    return [path.read_bytes() for path in sorted((it for it in FOLDER.iterdir() if re.fullmatch(BACKUP_NAME, it.name)), key=order)]


def others():
    """The names that are neither the file nor a backup."""
    return [name for name in names() if name != FILE.name and not re.fullmatch(BACKUP_NAME, name)]


def not_named(told):
    """What a failed save left although it may not, or without a word. It may leave one hidden file."""
    left = others()
    return left if len(left) > 1 else [name for name in left if not re.fullmatch(HIDDEN_NAME, name) or name not in told]


def refused(name, arguments, message, typed=None, status=2):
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
    check("add", (status, says("the entry was added: New one", output), error), (0, True, ""))
    check("the added entry", shown(FILE, "New one"),
          ["New one", "  Title: New one", "  UserName: me", "  URL: https://x.example", "  Password: secret of it", "  Notes: "])
    check("the backup is the old file", backups() == [OLD], True)
    check("nothing else is left", others(), [])

    before = FILE.read_bytes()
    status, output, error = program("edit", "--title", "Newer", "--password", FILE, "New one", typed=b"pass\nanother\n")
    check("edit", (status, says("the entry was changed: New one", output), error), (0, True, ""))
    check("the edited entry", shown("--history", FILE, "Newer"), [
        "Newer", "  Title: Newer", "  UserName: me", "  URL: https://x.example", "  Password: another", "  Notes: ",
        "earlier version 1", "  Title: New one", "  UserName: me", "  URL: https://x.example", "  Password: secret of it", "  Notes: "])
    check("a second backup", (backups() == [OLD, before], others()), (True, []))

    for again in (["edit", "--title", "Newer", FILE, "Newer"], ["edit", "--password", FILE, "Newer"], ["edit", "--user-name", "me", FILE, "Newer"]):
        before = {path.name: path.lstat().st_mtime_ns for path in FOLDER.iterdir()}
        typed = b"pass\nanother\n" if "--password" in again else b"pass\n"
        check(f"nothing new: {again[1]}", program(*again, typed=typed), (0, "already so, so nothing was written: Newer\n", ""))
        check(f"nothing new: {again[1]}: nothing is written", {path.name: path.lstat().st_mtime_ns for path in FOLDER.iterdir()}, before)

    status, output, _ = program("add", "--group", "Работа/Deep", "--generate", "--length", "33", FILE, "Deep\ter", typed=b"pass\n")
    check("in a group", (status, says(r"the entry was added: Работа/Deep/Deep\u{9}er", output)), (0, True))
    status, output, _ = program("edit", "--title", "Deeper", "--number", "6", FILE, r"Deep\u{9}er", typed=b"pass\n")
    check("a number and its title", (status, says(r"the entry was changed: Работа/Deep/Deep\u{9}er", output)), (0, True))
    fields = "\n".join(shown(FILE, "Работа/Deep/Deeper"))
    check("a password drawn at random", bool(re.search(r"^  Password: [\w-]{33}$", fields, re.ASCII | re.MULTILINE)), True)
    check("a number", program("edit", "--url", "", "--number", "2", FILE, typed=b"pass\n")[0], 0)
    status, output, error = program("remove", FILE, "Почта", typed=b"pass\n")
    check("remove", (status, says("the entry was moved to the recycle bin: Почта", output), error), (0, True, ""))
    listed = program("list", FILE, typed=b"pass\n")[1].splitlines()
    check("the list afterwards", [line[3:] for line in listed],
          ["Bank", "Newer", "Работа/Server", "Работа/Deep/Deep one", "Работа/Deep/Deeper", "Recycle Bin/Old one", "Recycle Bin/Почта"])
    if shutil.which("keepassxc-cli"):
        check("KeePassXC opens it", run("keepassxc-cli", "ls", "-R", "-f", FILE, typed=b"pass\n")[0], 0)
    else:
        skip("KeePassXC opens it", "keepassxc-cli is not here")

    refused("no such entry", ["remove", FILE, "Nobody"], "there is no such entry", status=1)
    refused("two group paths", ["add", "--group", "Работа", FILE, "--group", "Работа/Deep", "x"],
            "give `--group` only once", typed=b"pass\nnew\n")
    refused("no such group", ["add", "--group", "Nowhere", FILE, "x"], "there is no such group", status=1)
    refused("in the bin already", ["remove", FILE, "Почта"], "the entry is in the recycle bin already")
    refused("a character", ["add", FILE, "a\x1bb"], "a character that the file can't hold")
    refused("a character in a password", ["add", FILE, "x"], "a character that the file can't hold", typed=b"pass\na\x07\n")
    refused("a wrong password", ["add", FILE, "x"], "is wrong", typed=b"other\nx\n", status=3)
    refused("no new password", ["add", FILE, "x"], "the new password can't be read", typed=b"pass\n")
    for end in (b"\n", b"\r\n"):
        refused("an empty new password", ["add", FILE, "x"], "the new password is empty", typed=b"pass\n" + end)
        refused("an empty password for an entry", ["edit", "--password", FILE, "Bank"], "the new password is empty", typed=b"pass\n" + end)
    refused("a number that is another entry", ["remove", "--number", "1", FILE, "Newer"], "the entry with the number 1 is another one: Bank", status=1)


def password_lines():
    edit = ["edit", "--password", FILE, "Bank"]
    for command in (ADD, edit):
        for partial in (b"", b"pre", b"pre\r"):
            fresh_folder()
            refused(f"{command[0]} without LF, {partial!r}", command, "end the line", typed=b"pass\n" + partial)

    for end in (b"\n", b"\r\n"):
        fresh_folder()
        status, output, error = program(*ADD, typed=b"pass" + end + b"word  " + end)
        check(f"line ending {end!r}", (status, says("the entry was added: New one", output), error), (0, True, ""))
        check("spaces stay", "  Password: word  " in shown(FILE, "New one"), True)

    fresh_folder()
    long_password = "x" * 4095 + "y"
    check("long input by pipe", program(*edit, typed=b"pass\n" + long_password.encode() + b"\n")[0], 0)
    check("the last byte stays", "  Password: " + long_password in shown(FILE, "Bank"), True)
    check("file password alone", program("list", FILE, typed=b"pass"), program("list", FILE, typed=b"pass\n"))
    for command in (["add", "--generate", FILE, "New one"], ["edit", "--generate", FILE, "Bank"]):
        check(f"{command[0]} generates without an input line", program(*command, typed=b"pass")[0], 0)


def input_advice():
    fresh_folder()
    refused("add with both switches", ["add", "--password", "--generate", FILE, "x"],
            "omit `--password` with `add`. It reads the entry password unless you use `--generate`")
    refused("extra input", ADD, MORE, typed=TYPED + b"note\n")
    # Without the option terminator this title requests help and returns success without an edit.
    check("add an option as a title", program("add", "--", FILE, "--help")[0], 0)
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text()
    call = readme.split("| ./kdbx.sh ", 1)[1].splitlines()[0].split()
    check("the script takes a file and an entry", call[-2:], ["FILE", "ENTRY"])
    # Read the entire note so the producer can finish even with pipefail.
    advice = ("file_password=$(set -o pipefail && cat | sed -n '1p') && "
              'printf "%s\\n%s\\n" "$file_password" third | "$0" "$@"')
    lines = b"pass\n" + b"login: me\n" * 200_000
    check("the first line alone", run("bash", "-c", advice, PROGRAM, *call[:-2], FILE, "--help", typed=lines)[0], 0)
    check("the new password is the right one", "  Password: third" in shown("--", FILE, "--help"), True)


def more_input():
    """What is behind the lines that a command reads shows that it took another line for the password than was meant."""
    commands = [ADD, ["add", "--generate", FILE, "x"], ["edit", "--password", FILE, "Bank"], ["edit", "--generate", FILE, "Bank"],
                ["edit", "--user-name", "x", FILE, "Bank"], ["edit", "--title", "Bank", FILE, "Bank"], ["remove", FILE, "Bank"]]
    fresh_folder()
    for command in commands:
        for more in (b"\n", b"\r\n", b" ", b"\0", b"login: me", b"login: me\n" * 20_000):
            refused(f"{command[:2]} with {more[:12]!r} behind its input", command, MORE, typed=typed_for(command) + more)

    # A program that prints a note below the password, as `pass show` does, for the file, for the entry and for both.
    for command in (ADD, ["edit", "--password", FILE, "Bank"]):
        for whose, file_password, new_password in [("the file", "pass\nlogin: me", "third"), ("the entry", "pass", "third\nlogin: me"),
                                                   ("both", "pass\nlogin: me", "third\nlogin: you"), ("the file, and an unset one", "pass\nlogin: me", "")]:
            typed = f"{file_password}\n{new_password}\n".encode()
            refused(f"{command[0]}, two lines for {whose}", command, MORE, typed=typed)
            check(f"{command[0]}, two lines for {whose}: nothing of the input is printed", program(*command, typed=typed)[1:], ("", MORE))
    for look in (["list", FILE], ["find", FILE, "Bank"], ["show", "--reveal", FILE, "Bank"]):
        check(f"{look[0]} takes more input as before", program(*look, typed=b"pass\nlogin: me\n"), program(*look))

    key_file = WORK / "key"
    key_file.write_bytes(b"k" * 32)
    without = ["--no-password", "--key-file", key_file]
    only_key = seal(content(complete(Stream(b"i" * 64)), [b"attached"]), password=None, key=b"k" * 32)
    FILE.write_bytes(only_key)
    refused("a password for a file that has none", ["edit", *without, "--password", FILE, "Bank"], MORE, typed=b"pass\nthird\n")
    for command in ("edit", "--generate"), ("edit", "--url", "x"), ("add", "--generate"), ("remove",):
        FILE.write_bytes(only_key)
        call = [*command, *without, FILE, "Bank"]
        check(f"{command} needs no input", program(*call, typed=b"pass\n")[0], 0)
        FILE.write_bytes(only_key)
        status = subprocess.run([PROGRAM, *call], preexec_fn=lambda: os.close(0), capture_output=True, env=ENVIRONMENT, timeout=30).returncode
        check(f"{command} reads nothing, and the input is closed", status, 0)
        FILE.write_bytes(only_key)
        read, write = os.pipe()
        with os.fdopen(read, "rb") as pipe, os.fdopen(write, "wb"):
            status = subprocess.run([PROGRAM, *call], stdin=pipe, capture_output=True, env=ENVIRONMENT, timeout=10).returncode
            check(f"{command} does not wait for the pipe to close", status, 0)

    FILE.write_bytes(only_key)
    loop = 'while read -r title; do "$0" "$@" "$title" >/dev/null || exit 1; echo "$title"; done'
    check("both lines stay in the loop", run("sh", "-c", loop, PROGRAM, "add", "--generate", *without, FILE,
                                            typed=b"One\nTwo\n"), (0, "One\nTwo\n", ""))

    fresh_folder()
    with subprocess.Popen([PROGRAM, *ADD], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=ENVIRONMENT) as process:
        process.stdin.write(TYPED)
        process.stdin.flush()
        wait_until_it_has_read(process.stdin)
        time.sleep(0.5)
        check("it waits until the input ends", (process.poll(), FILE.read_bytes() == OLD, others()), (None, True, []))
        process.stdin.close()
        check("and then it saves", (process.wait(timeout=30), backups() == [OLD]), (0, True))

    fresh_folder()
    reads = []

    def fails_at_the_end(_, call, about):
        if (call, about) == ("read", 0):
            reads.append(call)
            return errno.EIO if len(reads) == 2 else None

    status = tracing.trace([PROGRAM, *ADD], TYPED, WORK, fails_at_the_end)
    check("the end can't be read", (status, "the end of the input can't be read" in (WORK / "error").read_text(), names()), (2, True, [FILE.name]))


def generating():
    lines = [program("generate", "--length", "5000" if n == 0 else "1024", typed=b"") for n in range(4)]
    check("too long", lines[0][0], 2)
    drawn = [output.rstrip("\n") for _, output, _ in lines[1:]]
    check("each is another", len(set(drawn)), 3)
    check("all 64 characters come", (len(set("".join(drawn))), {len(it) for it in drawn}), (64, {1024}))
    check("the usual length", len(program("generate", typed=b"")[1]), 21)
    # By chance this fails once in more than ten million runs: 6 standard deviations around the mean of 1,600.
    many = "".join(program("generate", "--length", "1024", typed=b"")[1].strip() for _ in range(100))
    counts = [many.count(it) for it in set(many)]
    check("each as often as the others", (len(counts), min(counts) > 1360, max(counts) < 1840), (64, True, True))
    for wrong in [["generate", FILE], ["generate", "--length", "0"], ["generate", "--reveal"], ["edit", FILE, "x"],
                  ["edit", "--password", "--generate", FILE, "x"], ["add", "--password", FILE, "x"], ["add", FILE],
                  ["remove", "--title", "x", FILE, "x"], ["add", "--length", "3", FILE, "x"], ["list", "--generate", FILE]]:
        check(f"wrong arguments {wrong}", program(*wrong)[0:2], (2, ""))


def who_else():
    fresh_folder()
    LOCK.write_bytes(b"")
    refused("KeePassXC has it open", ADD, "KeePassXC or KeePass has this file open")
    LOCK.unlink()
    LOCK.symlink_to("nothing")
    refused("a lock that is a link", ADD, "KeePassXC or KeePass has this file open")
    LOCK.unlink()
    lock_of_keepass = FOLDER / (FILE.name + ".lock")
    lock_of_keepass.write_bytes(b"")
    refused("KeePass has it open", ADD, f"{lock_of_keepass} is there")
    lock_of_keepass.unlink()

    # It waits for the second line of its input, and meanwhile somebody else writes the file.
    for name, meanwhile, message in [
        ("changed meanwhile", lambda: FILE.write_bytes(OLD + b"x"), "meanwhile, so it was left as it is"),
        ("opened meanwhile", lambda: LOCK.write_bytes(b""), "KeePassXC or KeePass has this file open"),
        ("gone meanwhile", FILE.unlink, "No such file"),
    ]:
        fresh_folder()
        with subprocess.Popen([PROGRAM, *ADD], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=ENVIRONMENT) as process:
            process.stdin.write(b"pass\n")
            process.stdin.flush()
            wait_until_it_has_read(process.stdin)
            meanwhile()
            left = names()
            output, error = process.communicate(b"new\n", timeout=60)
        check(name, (process.returncode, output, message in error.decode()), (2, b"", True))
        check(f"{name}: nothing is left", names(), left)

    fresh_folder()
    folder = os.open(FOLDER, os.O_RDONLY)
    fcntl.flock(folder, fcntl.LOCK_EX)
    refused("another save at the same time", ADD, "this folder is locked")
    os.close(folder)


def kinds_of_files():
    fresh_folder()
    FILE.chmod(0o640)
    old_mask = os.umask(0o077)
    program(*ADD)
    os.umask(old_mask)
    check("the mode stays", [stat.S_IMODE(path.stat().st_mode) for path in FOLDER.iterdir()], [0o640, 0o640])

    fresh_folder()
    link = WORK / "link.kdbx"
    link.unlink(missing_ok=True)
    link.symlink_to(FILE)
    check("through a link", program("add", link, "New one")[0], 0)
    check("the link stays, and its file is changed", (link.is_symlink(), backups() == [OLD], others()), (True, True, []))
    lock = WORK / ".link.kdbx.lock"
    lock.touch()
    refused("a lock beside the link", ["add", link, "x"], "KeePassXC or KeePass has this file open")
    lock.unlink()

    fresh_folder()
    FILE.chmod(0o444)
    refused("a read-only file", ADD, "is read-only")
    fresh_folder()
    refused("a folder", ["add", FOLDER, "x"], "only a regular file can be changed")
    FOLDER.chmod(0o500)
    if os.getuid():
        refused("a folder that can't be written", ADD, "Permission denied")
    FOLDER.chmod(0o700)


ACCESS, FOR_NEW_FILES = "system.posix_acl_access", "system.posix_acl_default"
NOBODY = 65534


def access_list(own, group, others, *named, most=7):
    """As Linux keeps it. `named` are other users and what they may do, and `most` is the mask."""
    none = 2**32 - 1
    entries = [(1, own, none), *((2, may, user) for user, may in named), (4, group, none), (16, most, none), (32, others, none)]
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)


def list_of(path):
    try:
        return os.getxattr(path, ACCESS)
    except OSError as error:
        if error.errno not in (errno.ENODATA, errno.EOPNOTSUPP):
            raise


def may(path):
    """What the group, others and each named user may do."""
    mode, own_list = path.stat().st_mode, list_of(path)
    if own_list is None:
        return {"group": mode >> 3 & 7, "others": mode & 7}
    entries = list(struct.iter_unpack("<HHI", own_list[4:]))
    [most] = [may for kind, may, _ in entries if kind == 16]
    of = {4: "group", 32: "others"}
    return {of.get(kind, user): may if kind == 32 else may & most for kind, may, user in entries if kind in (2, 4, 32)}


def lets_in(new, old):
    """Who may do more with the new file than with the old one."""
    return [who for who in {**new, **old} if new.get(who, new["others"]) & ~old.get(who, old["others"])]


def rights():
    """The new file and the backup have the rights that the file had, and nobody has more at any moment."""
    named = access_list(6, 0, 0, (NOBODY, 6), most=6)
    but_nobody = access_list(6, 4, 4, (NOBODY, 0))
    others = (NOBODY - 1, 7)
    fresh_folder()
    try:
        os.setxattr(FILE, ACCESS, named)
    except OSError as error:
        return skip("access lists", f"{FOLDER} is on a file system without them: {error}")
    for name, own_list, mode in [("a user more", named, None), ("a user less", but_nobody, None), ("no list", None, 0o660), ("private", None, 0o600)]:
        for for_new in (None, access_list(7, 7, 7, others)):
            fresh_folder()
            if for_new:
                os.setxattr(FOLDER, FOR_NEW_FILES, for_new)
            if own_list:
                os.setxattr(FILE, ACCESS, own_list)
            else:
                FILE.chmod(mode)
            before = list_of(FILE), FILE.stat().st_mode
            allowed, more = may(FILE), []

            def visit(_, call, __):
                for made in FOLDER.iterdir():
                    if lets_in(may(made), allowed):
                        more.append((call, made.name, may(made)))

            name_here = f"{name}, {'a list for new files' if for_new else 'none for new files'}"
            check(f"{name_here}: saved", tracing.trace([PROGRAM, *ADD], TYPED, WORK, visit), 0)
            check(f"{name_here}: nobody more at any moment", more, [])
            check(f"{name_here}: both files", [(list_of(path), path.stat().st_mode) for path in FOLDER.iterdir()], [before, before])

    for call in ("fgetxattr", "fsetxattr", "fchmod"):
        for error in (errno.EIO, errno.EPERM, errno.EOPNOTSUPP):
            if (call, error) == ("fgetxattr", errno.EOPNOTSUPP):
                continue
            fresh_folder()
            os.setxattr(FILE, ACCESS, named)
            status = tracing.trace([PROGRAM, *ADD], TYPED, WORK, lambda _, it, __: error if it == call else None)
            check(f"{errno.errorcode[error]} of {call}: nothing changed", (status, not_named((WORK / "error").read_text()), FILE.read_bytes() == OLD, list_of(FILE) == named),
                  (2, [], True, True))
    fresh_folder()
    without = lambda _, call, __: errno.EOPNOTSUPP if call in ("fgetxattr", "fremovexattr") else None
    check("a file system without lists", (tracing.trace([PROGRAM, *ADD], TYPED, WORK, without), backups() == [OLD]), (0, True))

    def closed_meanwhile(_, call, __):
        if call == "fsync":
            FILE.chmod(0o600)

    fresh_folder()
    FILE.chmod(0o640)
    status = tracing.trace([PROGRAM, *ADD], TYPED, WORK, closed_meanwhile)
    told = (WORK / "error").read_text()
    check("closed to the group meanwhile", (status, not_named(told), FILE.read_bytes() == OLD, "others may do another thing" in told),
          (2, [], True, True))


def group():
    """The group stays, or the save is refused."""
    mine = [it for it in os.getgroups() if it != os.getgid()]
    if not mine:
        return skip("a file of another group", "this user is in one group only")
    fresh_folder()
    os.chown(FILE, -1, mine[0])
    FILE.chmod(0o660)
    status = tracing.trace([PROGRAM, *ADD], TYPED, WORK, lambda _, call, __: errno.EPERM if call == "fchown" else None)
    left = others()
    check("a group that can't be given", (status, FILE.read_bytes() == OLD, backups(), len(left), not_named((WORK / "error").read_text())),
          (2, True, [], 1, []))
    status, _, told = program(*ADD)
    check("a file of another group", (status, backups() == [OLD]), (0, True))
    check("the retry leaves and names the failed save", (others(), all(name in told for name in left)), (left, True))
    saved = [path for path in FOLDER.iterdir() if path.name not in left]
    check("the group stays", [(path.stat().st_gid, stat.S_IMODE(path.stat().st_mode)) for path in saved], [(mine[0], 0o660)] * 2)


def left_over():
    """A save names the hidden files that earlier ones left, and nothing else."""
    fresh_folder()
    status = tracing.trace([PROGRAM, *ADD], TYPED, WORK, lambda _, call, __: tracing.KILL if call == "renameat2" else None)
    [left] = others()
    check("a save that was cut short", (status, bool(re.fullmatch(HIDDEN_NAME, left))), (None, True))
    for other in (f"{left}0", left[:-1], left[1:], left.replace("my", "your"), left[:-1] + "x"):
        (FOLDER / other).write_bytes(b"")
    before = others()
    edit = ["edit", "--title", "Bank", FILE, "Bank"]
    unchanged = "already so, so nothing was written: Bank\n"
    warning = f"note: an earlier save was cut short and left {FOLDER}/{left}. `--help` says what to do with it\n"
    check("an unchanged entry names it too", program(*edit), (0, unchanged, warning))
    check("no save or backup", (FILE.read_bytes() == OLD, backups(), others()), (True, [], before))

    folder = os.open(FOLDER, os.O_RDONLY)
    fcntl.flock(folder, fcntl.LOCK_EX)
    refused("no inventory during another save", edit, "this folder is locked")
    os.close(folder)

    with open("/dev/full", "wb") as full:
        for command, expected in [(edit, 2), (ADD, 4)]:
            done = subprocess.run([PROGRAM, *command], input=typed_for(command), stdout=subprocess.PIPE, stderr=full, env=ENVIRONMENT, timeout=30)
            check(f"lost warning, {command[0]}", (done.returncode, FILE.read_bytes() == OLD, done.stdout.startswith((b"already so", b"the entry was added"))),
                  (expected, expected == 2, True))

    status, output, error = program("add", FILE, "Other")
    check("the next save names it", (status, says("the entry was added: Other", output), error), (0, True, warning))
    check("and leaves it there", others(), before)
    check("a look does not name it", program("list", FILE, typed=b"pass\n")[2], "")


def retry():
    edit = [PROGRAM, "edit", "--title", "Bank", FILE, "Bank"]
    fresh_folder()
    status = tracing.trace(edit, b"pass\n", WORK, lambda _, call, __: put(THEIRS) if call == "flock" else None)
    check("changed before the no-op", (status, "changed meanwhile" in (WORK / "error").read_text(), FILE.read_bytes() == THEIRS),
          (2, True, True))

    for command in (edit, [PROGRAM, *ADD]):
        fresh_folder()
        status = tracing.trace(command, typed_for(command[1:]), WORK, lambda _, call, __: errno.EIO if call == "getdents64" else None)
        warning = "note: whether an earlier save left a hidden file can't be seen: Input/output error (os error 5)\n"
        check(f"failed scan after {command[1]}", (status, (WORK / "error").read_text()), (0, warning))


def order_for_the_disk():
    """The new file is on the disk before it gets the name, and the names are before the program says that it is done. Nobody can
    see a power cut from here, but without this order one could lose both files."""
    fresh_folder()
    calls = []
    tracing.trace([PROGRAM, *ADD], TYPED, WORK, lambda _, call, about: calls.append((call, about)))
    kinds = [call for call, _ in calls]
    folder = calls[kinds.index("flock")][1]
    [first, second] = [place for place, call in enumerate(kinds) if call == "fsync"]
    new = calls[first][1]
    writes = [place for place, (call, about) in enumerate(calls) if call == "write" and about == new]
    renames = [place for place, call in enumerate(kinds) if call == "renameat2"]
    told = [place for place, (call, about) in enumerate(calls) if call == "write" and about == 1]
    check("written, on the disk, two new names, on the disk, told", (writes and max(writes) < first, first < min(renames), len(renames),
          max(renames) < second, calls[second][1] == folder, second < min(told)), (True, True, 2, True, True, True))


def without_exchange():
    """A failed folder sync can stop the first rename or the second. Open both files left between them."""
    fresh_folder()
    check("add for comparison", program(*ADD)[0], 0)
    expected = dump(FILE)
    for fail in (0, 1, 2, 3):
        fresh_folder()
        folder = None
        steps = []

        def visit(_, call, flags):
            nonlocal folder
            if call == "flock":
                folder = flags
            if call == "renameat2":
                if flags == EXCHANGE:
                    steps.append("no exchange")
                    return errno.EOPNOTSUPP
                steps.append("rename" if flags == 1 else "unsafe")
            if call == "fsync":
                steps.append("folder" if flags == folder else "file")
                if flags == folder and steps.count("folder") == fail:
                    return errno.EIO
            if call == "write" and flags == 1 and "told" not in steps:
                steps.append("told")

        status = tracing.trace([PROGRAM, *ADD], TYPED, WORK, visit)
        if fail == 1:
            check("folder sync unavailable", (status, not_named((WORK / "error").read_text()), FILE.read_bytes() == OLD), (2, [], True))
            continue
        check(f"backup after sync failure {fail}", backups(), [OLD])
        if fail == 2:
            [hidden] = others()
            check("stopped between names", (status, FILE.exists(), dump(FOLDER / hidden)), (4, False, expected))
            message = (WORK / "error").read_text()
            report_is_true("backup sync failed", status, message)
            check("check the hidden copy before retrying",
                  (f"{FOLDER / hidden}: this change" in message, "Keep all copies." in message), (True, True))
        else:
            check(f"new name after sync failure {fail}", (status, dump(FILE)), (4 if fail else 0, expected))
        if not fail:
            check("both names synced in order", steps,
                  ["file", "no exchange", "folder", "rename", "folder", "rename", "folder", "told"])


def what_a_save_could_harm():
    """The old file gets a name that nothing has, so whatever else is in the folder stays, and the key file above all."""
    key = b"q" * 32
    locked = seal(content(complete(Stream(b"i" * 64)), [b"attached"]), key=key)
    fresh_folder()
    FILE.write_bytes(locked)
    now = int(time.time())
    taken = {}
    for second in range(now, now + 60):
        path = FOLDER / (FILE.name + time.strftime(".%Y%m%d-%H%M%S.bak", time.gmtime(second)))
        path.write_bytes(key)
        taken[path] = key
    old_style = FOLDER / (FILE.name + ".bak")
    old_style.write_bytes(b"notes")
    key_path = next(iter(taken))
    for number, title in enumerate("abc"):
        status, output, _ = program("add", "--key-file", key_path, FILE, title)
        check(f"save {title} where names are taken", (status, bool(re.search(r"-\d+\.bak\n$", output))), (0, True))
    check("each of these files is as it was", {path: path.read_bytes() for path in taken} == taken and old_style.read_bytes(), b"notes")
    check("three more files", len(names()), 60 + 1 + 1 + 3)

    fresh_folder()
    os.link(FILE, FOLDER / "second name")
    refused("a database with two names", ADD, "has more than one name")
    fresh_folder()
    refused("a database as its own key", ["add", "--key-file", FILE, FILE, "x"], "are the same file")


def database_of_another_program(title):
    return seal(content(complete(Stream(b"j" * 64)), [title.encode()]))


def put(file):
    path = FOLDER / "of another program"
    path.write_bytes(file)
    path.rename(FILE)


THEIRS, THIRD = database_of_another_program("theirs"), database_of_another_program("third")


def report_is_true(name, status, told):
    """The last lines say of each name what it holds, or that it can't be read, and leave out no file of the folder."""
    known = {OLD: "the file as it was opened", THEIRS: "something else", THIRD: "something else"}
    there = {str(path): known.get(path.read_bytes(), "this change") for path in FOLDER.iterdir()}
    said = dict(line.split(": ", 1) for line in told.splitlines() if line.startswith(f"{FOLDER}/"))
    there |= {path: what for path, what in said.items() if what.startswith("can't be read: ") and path in there}
    check(f"{name}: a status of its own", status, 4)
    check(f"{name}: what each name holds", {path: what for path, what in said.items() if what != "nothing"}, there)
    check(f"{name}: what failed comes first", told.startswith(f"{FOLDER}/"), False)


def another_save_at_any_moment():
    """Another program puts its file there before each system call, on a file system that can exchange two names and on one that
    can't. Whatever comes, its save and the old file are in the folder afterwards, and the status and the text fit."""
    for has_exchange in (True, False):
        place = 0
        while True:
            fresh_folder()
            is_done = False

            def visit(count, call, flags):
                nonlocal is_done
                if count == place:
                    put(THEIRS)
                    is_done = call
                if call == "renameat2" and flags == EXCHANGE and not has_exchange:
                    return errno.EOPNOTSUPP

            status = tracing.trace([PROGRAM, *ADD], TYPED, WORK, visit)
            if not is_done:
                break
            name = f"another save before call {place}, {is_done}{'' if has_exchange else ', no exchange'}"
            told = (WORK / "error").read_text()
            check(f"{name}: it is still there", [path.read_bytes() for path in FOLDER.iterdir()].count(THEIRS), 1)
            if status == 4:
                report_is_true(name, status, told)
            elif status == 0 and backups() == [OLD]:
                check(f"{name}: it came after the last look", (FILE.read_bytes() == THEIRS, told, others()), (True, "", []))
                late = place
            elif status == 0:
                check(f"{name}: the change was made to that file", (backups() == [THEIRS], told, others()), (True, "", []))
            else:
                check(f"{name}: refused", (status, "meanwhile" in told, FILE.exists(), not_named(told)), (2, True, True, []))
            place += 1
        check(f"a save is seen until the end, exchange {has_exchange}", place - late < 8, True)


def writers_in_progress():
    """A program that opened a file of the save goes on writing to it after that, when it has another name or none."""
    for has_exchange in (True, False):
        fresh_folder()
        writer = FILE.open("r+b")
        renamed = 0

        def visit(_, call, flags):
            nonlocal renamed
            if call != "renameat2":
                return
            if flags == EXCHANGE and not has_exchange:
                return errno.EOPNOTSUPP
            renamed += 1
            if renamed == 2:
                writer.write(THEIRS)
                writer.truncate()
                writer.close()

        status = tracing.trace([PROGRAM, *ADD], TYPED, WORK, visit)
        name = f"a writer in progress, exchange {has_exchange}"
        report_is_true(name, status, (WORK / "error").read_text())
        check(f"{name}: both saves are there", (backups() == [THEIRS], shown(FILE, "New one") is not None), (True, True))
        check(f"{name}: a later save keeps them", (program("add", FILE, "y")[0], backups()[0] == THEIRS), (0, True))


def nothing_removed_after_the_first_name():
    """Whatever fails or comes after the first change of a name, no file is removed from then on."""
    def taken():
        FILE.write_bytes(THIRD)

    failures = [("fails", lambda: errno.ENOSPC), ("a third save", lambda: put(THIRD)), ("a taken name", taken)]
    for has_exchange in (True, False):
        for is_theirs in (True, False):
            for what, second in failures:
                fresh_folder()
                calls = []

                def visit(_, call, flags):
                    if call == "renameat2" and flags == EXCHANGE and not has_exchange:
                        return errno.EOPNOTSUPP
                    calls.append(call)
                    if call == "renameat2" and calls.count(call) == 1 and is_theirs:
                        put(THEIRS)
                    if call == "renameat2" and calls.count(call) == 2:
                        return second()

                status = tracing.trace([PROGRAM, *ADD], TYPED, WORK, visit)
                name = f"{what}, theirs {is_theirs}, exchange {has_exchange}"
                report_is_true(name, status, (WORK / "error").read_text())
                later = calls[calls.index("renameat2"):]
                check(f"{name}: nothing is removed", [call for call in later if call in ("unlink", "unlinkat", "rename")], [])
                files = [path.read_bytes() for path in FOLDER.iterdir()]
                check(f"{name}: their save, or the old file", files.count(THEIRS if is_theirs else OLD), 1)


def another_file_at_the_hidden_name():
    """Before any name is changed, a file that takes the hidden name stays, and is named."""
    fresh_folder()
    is_there = False

    def visit(_, call, __):
        nonlocal is_there
        if call == "fsync" and not is_there:
            is_there = True
            [made] = FOLDER.glob(".*.saving-*")
            theirs = FOLDER / "of another program"
            theirs.write_bytes(THEIRS)
            theirs.rename(made)

    status = tracing.trace([PROGRAM, *ADD], TYPED, WORK, visit)
    [made] = others()
    told = (WORK / "error").read_text()
    check("a replaced hidden file stays", (status, (FOLDER / made).read_bytes() == THEIRS, FILE.read_bytes() == OLD, made in told),
          (2, True, True, True))


def nothing_removed_after_a_failure():
    """Between a look at the hidden name and its removal, another program can put its own file there. So nothing is removed."""
    fresh_folder()
    failed = False
    removed = []

    def visit(_, call, __):
        nonlocal failed
        if call == "fsync":
            failed = True
            return errno.EIO
        if failed and call in ("unlink", "unlinkat", "close"):
            failed = False
            [made] = FOLDER.glob(".*.saving-*")
            other = FOLDER / "other"
            other.write_bytes(THEIRS)
            other.rename(made)
        if call in ("unlink", "unlinkat"):
            removed.append(call)

    status = tracing.trace([PROGRAM, *ADD], TYPED, WORK, visit)
    check("a file that takes the hidden name stays",
          (status, FILE.read_bytes() == OLD, [p.read_bytes() == THEIRS for p in FOLDER.glob(".*.saving-*")], removed),
          (2, True, [True], []))


def failed_looks():
    """All errors are told, and a file that can't be read again is no save of another program."""
    fresh_folder()
    synced = 0
    is_failed = False

    def visit(_, call, __):
        nonlocal synced, is_failed
        if call == "fsync":
            synced += 1
            return errno.EIO if synced == 2 else None
        if call == "openat" and synced == 2 and not is_failed:
            is_failed = True
            return errno.EIO

    status = tracing.trace([PROGRAM, *ADD], TYPED, WORK, visit)
    told = (WORK / "error").read_text()
    check("two failures", (status, "waiting for the disk failed" in told, f"{FILE}: can't be read: " in told, told.count("Input/output error")),
          (4, True, True, 2))
    check("the files are there", (backups() == [OLD], shown(FILE, "New one") is not None), (True, True))


def what_status_4_tells():
    """Only the old file has the old password, so whoever has to look learns what left the history, and that the entry is ahead."""
    edit = ["edit", "--password", FILE, "Bank"]
    message = ("the entry was changed: Bank\nearlier versions removed: 1. The version just replaced was removed.\nthe entry is ahead "
               "of the clock. An edit in another program can be lost in a merge. Wait until after 20360718-132001 UTC.\n")
    dated = "<LastModificationTime>{}</LastModificationTime>"
    old = complete(Stream(b"i" * 64), max_items=0).replace(dated.format(moment(2)).encode(), dated.format(stamp(2_100_000_000)).encode())

    def put_old():
        fresh_folder()
        FILE.write_bytes(seal(content(old, [b"attached"])))

    put_old()
    synced = 0

    def visit(_, call, __):
        nonlocal synced
        synced += call == "fsync"
        return errno.EIO if call == "fsync" and synced == 2 else None

    status = tracing.trace([PROGRAM, *edit], TYPED, WORK, visit)
    names_hold, _, told = (WORK / "error").read_text().partition("\nKeep all copies. Check which file holds this change before trying again.\n")
    check("the disk fails after the exchange", (status, f"{FILE}: this change" in names_hold, told), (4, True, message))

    put_old()
    with open("/dev/full", "wb") as full:
        done = subprocess.run([PROGRAM, *edit], input=TYPED, stdout=full, stderr=subprocess.PIPE, env=ENVIRONMENT, timeout=30)
    [backup] = FOLDER.glob("*.bak")
    first, _, told = done.stderr.decode().partition("\n")
    check("full output, the message goes to the other", (done.returncode, first.startswith("the file is changed, but "), told),
          (4, True, f"{message}the file as it was: {backup}\n"))


def no_way_to_be_sure():
    """A file system without either step: nothing is changed."""
    fresh_folder()
    status = tracing.trace([PROGRAM, *ADD], TYPED, WORK, lambda _, call, __: errno.EINVAL if call == "renameat2" else None)
    check("no rename without replacing", (status, "no rename is sure" in (WORK / "error").read_text()), (2, True))
    check("nothing changed there", (not_named((WORK / "error").read_text()), FILE.read_bytes() == OLD), ([], True))


def new_file_after_the_exchange():
    """A competing save can be larger than all the memory left to the reader."""
    fresh_folder()
    size = 96 << 20
    synced = 0

    def visit(_, call, __):
        nonlocal synced
        if call == "fsync":
            synced += 1
            if synced == 2:
                path = FOLDER / "other"
                with path.open("wb") as file:
                    file.truncate(size)
                path.rename(FILE)

    status = tracing.trace([PROGRAM, *ADD], TYPED, WORK, visit, space=320 << 20)
    check("a large file after the exchange", (status, FILE.stat().st_size, backups() == [OLD]), (4, size, True))
    check("reports a large replacement", f"{FILE}: something else" in (WORK / "error").read_text(), True)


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
            check("the file is the old one", (FILE.read_bytes() == OLD, backups()), (True, []))
            if is_told:
                check("what is left is named", not_named(done.stderr.decode()), [])
            for left in FOLDER.glob(".*"):
                left.unlink()


def lost_report():
    """The caller may get only the status, even if the save succeeded."""
    read, write = os.pipe()
    os.close(read)
    with os.fdopen(write, "wb") as closed, open("/dev/full", "wb") as full, open("/dev/null", "rb") as read_only:
        for name, output, error in [
            ("full output", full, subprocess.PIPE), ("both full", full, full),
            ("closed pipe", closed, subprocess.PIPE), ("unwritable descriptor", read_only, subprocess.PIPE),
        ]:
            fresh_folder()
            done = subprocess.run([PROGRAM, "add", "--generate", FILE, "Card"], input=b"pass", stdout=output, stderr=error,
                                  env=ENVIRONMENT, timeout=30)
            check(name, (done.returncode, backups() == [OLD], shown(FILE, "Card") is not None), (4, True, True))
            if done.stderr is not None:
                check(f"{name}: says it was saved", done.stderr.startswith(b"the file is changed, but "), True)


def every_call():
    """Kills the program before each of its system calls, and lets each fail, with and without an exchange of names. `EINVAL`
    at one of them also stands for a file system that has no such step."""
    fresh_folder()
    check("it works by itself", program(*ADD)[0], 0)
    new_view = dump(FILE)
    fresh_folder()
    old_view = dump(FILE)
    for has_exchange in (True, False):
        counts = {"old": 0, "new": 0, "none": 0}
        for error in (tracing.KILL, errno.EIO, errno.ENOSPC, errno.EINVAL):
            place = 0
            while True:
                fresh_folder()
                at = None

                def visit(count, call, flags):
                    nonlocal at
                    if count == place:
                        at = call
                        return error
                    if call == "renameat2" and flags == EXCHANGE and not has_exchange:
                        return errno.EOPNOTSUPP

                status = tracing.trace([PROGRAM, *ADD], TYPED, WORK, visit)
                if at is None:
                    check("it ends by itself", status, 0)
                    break
                is_killed = error == tracing.KILL
                name = f"{'killed before' if is_killed else errno.errorcode[error] + ' of'} call {place}, {at}, exchange {has_exchange}"
                files = [path.read_bytes() for path in FOLDER.iterdir()]
                check(f"{name}: the old file is there", files.count(OLD), 1)
                state = "none" if not FILE.exists() else "old" if FILE.read_bytes() == OLD else "new"
                if state == "none":
                    check(f"{name}: only between two names", (has_exchange, backups() == [OLD], len(others())), (False, True, 1))
                else:
                    check(f"{name}: a whole file", dump(FILE), old_view if state == "old" else new_view)
                if is_killed:
                    counts[state] += 1
                    check(f"{name}: what is left", [it for it in others() if not re.fullmatch(HIDDEN_NAME, it)], [])
                    if state != "none":
                        left = others()
                        status, _, told = program(*ADD)
                        check(f"{name}: a save afterwards", status, 0)
                        check(f"{name}: it names what is left", [it for it in left if it not in told], [])
                else:
                    told = (WORK / "error").read_text()
                    check(f"{name}: what is left is named, {told!r}", [it for it in others() if it not in told], [])
                    if at == "exit_group":
                        # If even exit fails, the runtime aborts. There is no exit status.
                        check(f"{name}: interrupted after the report", (status, state), (None, "new"))
                    elif status == 4 and not told.startswith("the file is changed, but "):
                        report_is_true(name, status, told)
                    else:
                        check(f"{name}: the status {status} fits, {told!r}", (status, state) in [(0, "new"), (2, "old"), (4, "new")], True)
                place += 1
        check(f"kills before and after the new name, exchange {has_exchange}", (counts["old"] > 20, counts["new"] > 2, counts["none"] > 0),
              (True, True, not has_exchange))
        print(f"killed before each of {sum(counts.values())} system calls, exchange {has_exchange}: {counts}")


commands()
password_lines()
input_advice()
more_input()
generating()
who_else()
kinds_of_files()
rights()
group()
left_over()
retry()
order_for_the_disk()
without_exchange()
what_a_save_could_harm()
another_save_at_any_moment()
writers_in_progress()
nothing_removed_after_the_first_name()
another_file_at_the_hidden_name()
nothing_removed_after_a_failure()
failed_looks()
what_status_4_tells()
no_way_to_be_sure()
full_disk()
new_file_after_the_exchange()
lost_report()
every_call()
report("saving")
