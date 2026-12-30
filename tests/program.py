"""The terminal program through its command line: what it prints and with which status it ends.

Usage: program.py
"""

import errno
import fcntl
import os
import pty
import re
import resource
import select
import shutil
import signal
import subprocess
import termios

import sealing
import tracing
from checking import BUILT, ENVIRONMENT, WORK, check, report, run, wait_until_it_has_read
from expected import one, string, title
from trees import identity
from sealing import Stream, content, seal

PROGRAM = BUILT / "kdbx_cli"
WRAPPER = sealing.HERE.parent / "programs/kdbx_cli/kdbx.sh"
FILE = WORK / "program.kdbx"
KEY_FILE = WORK / "--help"
PROTECTED = ' Protected="True"'

DONE, NOT_FOUND, NOT_DONE, WRONG_KEY = 0, 1, 2, 3


def save(document, binaries=(), **more):
    FILE.write_bytes(seal(content(document.encode(), binaries), **more))


def program(*arguments, typed=b"pass\n"):
    return run(PROGRAM, *arguments, typed=typed)


def prints(name, arguments, lines, **more):
    check(name, program(*arguments, **more), (DONE, "".join(line + "\n" for line in lines), ""))


def fails(name, arguments, status, message, **more):
    check(name, program(*arguments, **more), (status, "", message + "\n"))


NO_ENTRY = "there is no such entry"


def entries(*insides):
    return one("</Entry><Entry>".join(insides))


def names():
    save(entries(*(title(name) + string("Notes", note) for name, note in
                   [("Mail", "first"), ("Mail", "second"), ("1", "third"), ("2", "fourth")])))
    prints("list", ["list", FILE], ["1  Mail", "2  Mail", "3  1", "4  2"])
    fails("a title of two entries", ["show", FILE, "Mail"], NOT_FOUND,
          "more than one entry is meant. Take one with `--number N`:\n1  Mail\n2  Mail")
    for number, (name, note) in enumerate([("Mail", "first"), ("Mail", "second"), ("1", "third"), ("2", "fourth")], 1):
        prints(f"the number {number}", ["show", "--number", number, FILE], [name, f"  Title: {name}", f"  Notes: {note}"])
    prints("a number and its title", ["show", "--number", "2", FILE, "Mail"], ["Mail", "  Title: Mail", "  Notes: second"])
    fails("a number and another title", ["show", "--number", "3", FILE, "Mail"], NOT_FOUND, "the entry with the number 3 is another one: 1")
    fails("no number for a title", ["show", "--number", "9", FILE, "Mail"], NOT_FOUND, NO_ENTRY)
    before = FILE.read_bytes()
    fails("two entry numbers", ["edit", FILE, "--number", "1", "--title", "changed", "--number", "2"],
          NOT_DONE, "give `--number` only once. `--help` has all calls")
    check("neither entry changed", FILE.read_bytes() == before, True)
    prints("a title that is a number", ["show", FILE, "1"], ["1", "  Title: 1", "  Notes: third"])
    fails("a number that is no title", ["show", FILE, "3"], NOT_FOUND, NO_ENTRY)
    for number in ("0", "5", "18446744073709551615"):
        fails(f"no entry {number}", ["show", "--number", number, FILE], NOT_FOUND, NO_ENTRY)


def numbered_history():
    save(entries(title("one") + "<History><Entry>" + title("prior") + "</Entry></History>", title("two")))
    prints("only current numbers", ["list", "--numbers", FILE], ["1", "2"])
    status, out, _ = program("edit", "--title", "second", FILE, "--number", "2")
    check("an edit past another history", (status, "changed: two" in out), (DONE, True))
    prints("the new list", ["list", FILE], ["1  one", "2  second"])
    for number, old in [(1, "prior"), (2, "two")]:
        status, shown, _ = program("show", "--history", FILE, "--number", number)
        check(f"history of entry {number}", (status, f"Title: {old}\n" in shown), (DONE, True))
    for args in (["--help"], ["lost", "--help"]):
        check("each merge needs its own originals", "each merge with its own originals" in program(*args)[1], True)


def printed_paths():
    # Each path in the list has to lead back to its own entry, whatever characters are in it.
    odd = ["a&#9;b", r"a\u{9}b", r"a\\u{9}b", "a\\", "&#x202E;abc", "a/b", " ", "", "--help", "-", "ΟΣ", "e\u0301", "é"]
    save(entries(*(title(name) + string("Notes", f"note {number}") for number, name in enumerate(odd))))
    status, listed, _ = program("list", FILE)
    paths = [line[4:] for line in listed.splitlines()]
    check("the list of odd titles", (status, paths), (DONE, [
        r"a\u{9}b", r"a\\u{9}b", r"a\\\\u{9}b", "a\\\\", r"\u{202e}abc", "a/b", " ", "", "--help", "-", "ΟΣ", "e\u0301", "é",
    ]))
    for number, path in enumerate(paths):
        status, shown, _ = program("show", "--", FILE, path)
        check(f"back from {path!r}", (status, shown.splitlines()[-1:]), (DONE, [f"  Notes: note {number}"]))

    group = lambda name, inside: f"<Group><Name>{name}</Name>{inside}</Group>"
    entry = lambda name: f"<Entry>{title(name)}</Entry>"
    inside = group(r"back\slash", entry("x")) + group("a", entry("b/c")) + group("a/b", entry("c"))
    save(f"<KeePassFile><Root>{group('Root', inside)}</Root></KeePassFile>")
    prints("paths", ["list", FILE], [r"1  back\\slash/x", "2  a/b/c", "3  a/b/c"])
    prints("a path", ["show", FILE, r"back\\slash/x"], [r"back\\slash/x", "  Title: x"])
    fails("a path of two entries", ["show", FILE, "a/b/c"], NOT_FOUND,
          "more than one entry is meant. Take one with `--number N`:\n2  a/b/c\n3  a/b/c")
    prints("a title in a group", ["show", FILE, "b/c"], ["a/b/c", "  Title: b/c"])

    # What is left after an entry was removed and added again.
    noted = lambda name, note: f"<Entry>{title(name)}{string('Notes', note)}</Entry>"
    inside = group("Recycle Bin", noted("Mail", "old")) + noted("Mail", "new") + group("x", noted("y", "in a group"))
    save(f"<KeePassFile><Root>{group('Root', inside + noted('x/y', 'by its title'))}</Root></KeePassFile>")
    prints("a path before a title", ["show", FILE, "Mail"], ["Mail", "  Title: Mail", "  Notes: new"])
    prints("the other one by its path", ["show", FILE, "Recycle Bin/Mail"], ["Recycle Bin/Mail", "  Title: Mail", "  Notes: old"])
    fails("a path of two", ["show", FILE, "x/y"], NOT_FOUND,
          "more than one entry is meant. Take one with `--number N`:\n3  x/y\n4  x/y")


def looking():
    """It opens nothing for writing, so it works where nobody can write, and leaves everything as it was."""
    folder = WORK / "only to read"
    folder.mkdir()
    file = folder / "vault.kdbx"
    save(one(title("alpha")))
    file.write_bytes(FILE.read_bytes())
    file.chmod(0o400)
    folder.chmod(0o500)
    before = file.read_bytes(), file.stat().st_mtime_ns, folder.stat().st_mtime_ns
    for arguments in (["list", file], ["find", file, "alp"], ["show", "--reveal", file, "alpha"]):
        calls = []
        status = tracing.trace([PROGRAM, *arguments], b"pass\n", WORK, lambda _, call, about: calls.append((call, about)))
        written = {call for call, about in calls if call in ("rename", "renameat", "renameat2", "unlink", "unlinkat", "fchmod", "fsync")
                   or call == "write" and about not in (1, 2)}
        check(f"{arguments[0]} only looks", (status, written), (DONE, set()))
    check("the file is as it was", (file.read_bytes(), file.stat().st_mtime_ns, folder.stat().st_mtime_ns), before)
    folder.chmod(0o700)


def long_paths():
    """Each path repeats the names of its groups. A file of 94 KB could print 13 GB."""
    refused = "group and entry paths exceed 64 MiB. Use `list --numbers FILE`, then `show FILE --number N`"
    group = "<Group><Name>" + "n" * 99 + "</Name>"
    behind = lambda more: one(title("t")).replace("</Entry></Group>", "</Entry>" + more + "</Group>")
    nested = lambda count: behind((group + "<Entry>" + title("t") + "</Entry>") * count + "</Group>" * count)
    save(nested(800))
    status, printed, _ = program("list", FILE)
    check("paths of 64 MB", (status, printed.count("\n"), len(printed) > 32_000_000), (DONE, 801, True))
    del printed
    save(nested(830))
    before = FILE.read_bytes()
    for arguments in (["list", FILE], ["find", FILE, "t"], ["show", FILE, "t"], ["edit", "--generate", FILE, "t"],
                      ["remove", FILE, "t"], ["add", "--generate", FILE, "new"], ["edit", "--generate", FILE, "--number", "1", "wrong"]):
        fails(f"{arguments[0]}: paths above 64 MiB", arguments, NOT_DONE, refused)
    check("nothing was written", FILE.read_bytes() == before, True)
    prints("all numbers", ["list", "--numbers", FILE], list(map(str, range(1, 832))))
    fails("no entry beyond the end", ["show", FILE, "--number", "832"], NOT_FOUND, NO_ENTRY)
    prints("last entry", ["show", FILE, "--number", "831"], ["entry 831 (paths over 64 MiB omitted)", "  Title: t"])

    # One group and 1023 entries share 65535 escaped bytes including the slash.
    # The titles together add 1024 bytes, then 1025. The root name does not count.
    name = "\\" * 32767
    def wide(extra):
        inside = "".join(f"<Entry><UUID>{identity(i)}</UUID>{title('t' if i < 1023 else 'tt' + extra)}</Entry>"
                         for i in range(1, 1024))
        return (f"<KeePassFile><Meta></Meta><Root><Group><UUID>{identity(2000)}</UUID><Name>root</Name>"
                f"<Group><UUID>{identity(2001)}</UUID><Name>{name}</Name>{inside}</Group></Group></Root></KeePassFile>")
    save(wide(""))
    status, printed, _ = program("list", FILE)
    check("exactly 64 MiB", (status, len(printed)), (DONE, 1023 * (65536 + 7) + 1))
    del printed
    save(wide("t"))
    fails("one byte over, after escaping", ["list", FILE], NOT_DONE, refused)
    fails("ambiguous title cannot expand into a diagnostic", ["show", FILE, "t"], NOT_DONE, refused)
    status, printed, error = program("lost", FILE)
    check("lost uses numbers alone", (status, name in printed + error, len(printed) < 1000), (DONE, False, True))
    merged = WORK / "merged.kdbx"
    merged.write_bytes(FILE.read_bytes())
    status, printed, error = program("lost", "--all", FILE, FILE, merged, typed=b"pass\n" * 3)
    check("a merge uses numbers alone", (status, name in printed + error, "1023" in printed), (1, False, True))
    other = WORK / "other.kdbx"
    other.write_bytes(seal(content(wide("z").encode())))
    status, printed, _ = program("lost", FILE, other, merged, typed=b"pass\n" * 3)
    check("a warning points to a working command", (status, "show FILE --number N" in printed), (5, True))
    prints("check the other copy", ["show", other, "--number", "1023"],
           ["entry 1023 (paths over 64 MiB omitted)", "  Title: ttz"])
    status, printed, _ = program("edit", "--title", "last", FILE, "--number", "1023")
    check("edit by number", (status, "entry 1023 (paths over 64 MiB omitted)" in printed), (DONE, True))
    status, printed, _ = program("show", FILE, "--number", "1023")
    check("read back by number", (status, "  Title: last\n" in printed), (DONE, True))
    status, printed, error = program("remove", FILE, "--number", "1023")
    check("remove by number", (error or status, "entry 1023 (paths over 64 MiB omitted)" in printed), (DONE, True))


def long_entries():
    """Editing entries with many fields or retained versions used to take 9 to 25 seconds."""
    many = 20_000
    meta = "<Meta><HistoryMaxItems>{}</HistoryMaxItems><HistoryMaxSize>{}</HistoryMaxSize></Meta>"
    version = "<Entry>" + title("alpha") + string("Password", "old") + "</Entry>"
    items = "".join(f"<Item><Key>{number}</Key><Value>v</Value></Item>" for number in range(many))
    for name, inside, limits in [
        ("fields", "".join(string(f"field {number}", "v") for number in range(many)), (10, 6 << 20)),
        ("versions", "<History>" + version * many + "</History>", (-1, 1 << 30)),
        ("custom data", "<CustomData>" + items + "</CustomData>", (10, 6 << 20)),
        ("tags", "<Tags>" + ";".join(map(str, range(6 * many))) + "</Tags>", (10, 6 << 20)),
    ]:
        save(one(title("alpha") + string("Password", "old") + inside).replace("<Meta/>", meta.format(*limits)))
        before = resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime
        status, printed, _ = program("edit", "--password", FILE, "alpha", typed=b"pass\nnew\n")
        took = resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime - before
        check(f"an edit with {many} {name}", (status, "removed: 0. The version just replaced was kept." in printed), (DONE, True))
        check(f"an edit with {many} {name} in 3 s", took < 3 or took, True)
        shown = program("show", "--reveal", FILE, "alpha")[1]
        check(f"what an edit with {many} {name} leaves", (shown.count("Password: new"), shown.count("field ")),
              (1, many if name == "fields" else 0))
        check(f"versions after an edit with {many} {name}", f"earlier versions: {many + 1 if name == 'versions' else 1}," in shown, True)


def version_sizes():
    """Which earlier versions stay depends on the size of each. The sum of all is allowed here, and one byte less."""
    usual = len("TitleUserNamePasswordURLNotes")
    now = title("alpha") + string("Password", "old")
    size_now = usual + len("alphaold")
    for name, inside, size in [
        ("a value", string("Notes", "n" * 100), 100),
        ("another field", string("More", "value"), 9),
        ("tags", "<Tags>ab;cde; ab,cde</Tags>", 5),
        ("custom data", "<CustomData><Item><Key>k</Key><Value>1</Value></Item><Item><Key>k</Key><Value>four</Value></Item></CustomData>", 42 + 5),
        ("auto-type", "<AutoType><Association><Window>win</Window><KeystrokeSequence>{TAB}</KeystrokeSequence></Association></AutoType>", 8),
    ]:
        older = f"<Entry>{title('x')}{inside}</Entry><Entry>{title('yy')}</Entry>"
        every = size_now + usual + 1 + size + usual + 2
        for limit, removed in (every, 0), (every - 1, 1), (size_now + usual + 1, 2), (size_now, 2), (size_now - 1, 3):
            meta = f"<Meta><HistoryMaxItems>-1</HistoryMaxItems><HistoryMaxSize>{limit}</HistoryMaxSize></Meta>"
            save(one(now + f"<History>{older}</History>").replace("<Meta/>", meta))
            kept = "removed" if limit < size_now else "kept"
            shown = program("edit", "--password", FILE, "alpha", typed=b"pass\nnew\n")[1]
            check(f"versions with {name} in {limit} of {every} bytes", f"removed: {removed}. The version just replaced was {kept}." in shown or shown, True)


def finding():
    stream = Stream(b"i" * 64)
    save(entries(title("Почта") + string("Password", stream.protect(b"needle"), PROTECTED) + string("Own needle", "x"),
                 title("Bank") + string("URL", "https://NEEDLE.example"),
                 title("File") + '<Binary><Key>needle.txt</Key><Value Ref="0"/></Binary>',
                 title("ΟΣ")), [b"12345"])
    prints("find", ["find", FILE, "needle"], ["1  Почта", "2  Bank", "3  File"])
    prints("find in a title", ["find", FILE, "ПОЧ"], ["1  Почта"])
    prints("find sigma", ["find", FILE, "οσ"], ["4  ΟΣ"])
    fails("not a final sigma", ["find", FILE, "ος"], NOT_FOUND, NO_ENTRY)
    fails("not the name of a usual field", ["find", FILE, "password"], NOT_FOUND, NO_ENTRY)
    prints("an attachment", ["show", FILE, "File"], ["File", "  Title: File", "  attachment: needle.txt, 5 bytes"])


def values():
    stream = Stream(b"i" * 64)
    secret = lambda text: string("Password", stream.protect(text), PROTECTED)
    now = title("now") + secret(b"a\\b") + string("Notes", "one\ntwo") + string("Tab", "a\\&#9;b\n-")
    history = f"<History><Entry>{title('old')}{secret(b'was')}<History><Entry>{title('older')}</Entry></History></Entry>"
    history += f"<Entry>{title('young')}</Entry></History>"
    save(entries(now + history, title("empty") + f"<String><Key>Password</Key><Value{PROTECTED}/></String>",
                 title("bytes") + secret(b"\xff\xfe")))
    hidden = "  Password: (hidden, `--reveal` prints it)"
    plain = ["  Notes: one", "    two", r"  Tab, escaped: a\\\u{9}b", "    -"]
    prints("hidden", ["show", FILE, "now"],
           ["now", "  Title: now", hidden, *plain, "earlier versions: 3, which `--history` prints"])
    prints("all versions, revealed", ["show", "--history", "--reveal", FILE, "now"], [
        "now", "  Title: now", "  Password: a\\b", *plain,
        "earlier version 1", "  Title: old", "  Password: was",
        "earlier version 2, of version 1", "  Title: older",
        "earlier version 3", "  Title: young",
    ])
    prints("an empty protected value", ["show", FILE, "empty"], ["empty", "  Title: empty", "  Password: (empty)"])
    prints("bytes that are no text", ["show", "--reveal", FILE, "bytes"],
           ["bytes", "  Title: bytes", "  Password: (no UTF-8 text, 2 bytes)"])
    fails("a version is no entry", ["show", FILE, "old"], NOT_FOUND, NO_ENTRY)

    long = "x" * 16370 + "\u00e9" * 9000
    save(entries(title("long") + string("Notes", "a\\" + long + "\nend&#9;")))
    prints("a final tab requires escaping even before the first output chunk", ["show", FILE, "long"],
           ["long", "  Title: long", "  Notes, escaped: a\\\\" + long, r"    end\u{9}"])


def what_is_hidden():
    """A password is hidden whatever its flag says, and a protected title is nowhere printed or found."""
    stream = Stream(b"i" * 64)
    save(entries(title("open") + string("Password", "needle-1"),
                 string("Title", stream.protect(b"needle-2"), PROTECTED) + string("Notes", "of the second"),
                 title("(protected)") + string("password", "in small letters"),
                 title("needle-3") + title("needle-4") + string("Password", "") + string("Password", "needle-5")))
    prints("the list", ["list", FILE], ["1  open", "2  (protected)", "3  (protected)", "4  (more than one title)"])
    hidden = "(hidden, `--reveal` prints it)"
    prints("a password without its flag", ["show", FILE, "open"], ["open", "  Title: open", f"  Password: {hidden}"])
    prints("the same revealed", ["show", "--reveal", FILE, "open"], ["open", "  Title: open", "  Password: needle-1"])
    prints("a protected title by its number", ["show", "--number", "2", FILE], ["(protected)", f"  Title: {hidden}", "  Notes: of the second"])
    prints("a title that reads like the mark", ["show", "--number", "3", FILE], ["(protected)", "  Title: (protected)", "  password: in small letters"])
    for number in 1, 2, 5:
        fails(f"finding the hidden text {number}", ["find", FILE, f"needle-{number}"], NOT_FOUND, NO_ENTRY)
    prints("finding one of two titles", ["find", FILE, "needle-4"], ["4  (more than one title)"])
    prints("finding the mark", ["find", FILE, "(protected)"], ["3  (protected)"])
    for name in "(protected)", "(more than one title)", "Nowhere/(protected)":
        fails(f"the mark {name} selects nothing", ["show", FILE, name], NOT_FOUND, "this stands for a title that is not printed. Take the entry with `--number N`")
    for name in "needle-2", "needle-3", "needle-4":
        fails(f"no entry by {name}", ["show", FILE, name], NOT_FOUND, NO_ENTRY)
    prints("two titles by number", ["show", "--number", "4", FILE], [
        "(more than one title)", "  Title: needle-3", "  Title: needle-4", "  Password: (empty)", f"  Password: {hidden}",
    ])
    version = f"<History><Entry>{title('old')}{string('Password', 'needle-6')}</Entry></History>"
    save(entries(title("now") + version))
    prints("an old password", ["show", "--history", FILE, "now"], ["now", "  Title: now", "earlier version 1", "  Title: old", f"  Password: {hidden}"])


def references():
    """A value that stands for another one is no password. Whoever reads the output gets it as it is, and a person is told."""
    stream = Stream(b"i" * 64)
    save(entries(title("mail") + string("UserName", "{ref:u@t:other} me") + string("Password", stream.protect(b"{REF:P@I:46C9B1FF}"), PROTECTED)
                 + string("Notes", "{REF:}, {REF:X@I:1}, {TITLE}, REF:P@I:1") + f"<History><Entry>{string('Password', '{REF:P@T:x}')}</Entry></History>",
                 title("plain") + string("Password", "{REFUSED}")))
    says = lambda what: f"note: {what} is no value of its own: it refers to another entry by {{REF:...}}, which is not looked up here\n"
    both = says("UserName") + says("Password")
    lines = ["mail", "  Title: mail", "  UserName: {ref:u@t:other} me", "  Password: {REF:P@I:46C9B1FF}", "  Notes: {REF:}, {REF:X@I:1}, {TITLE}, REF:P@I:1",
             "earlier versions: 1, which `--history` prints"]
    check("references", program("show", "--reveal", FILE, "mail"), (DONE, "".join(line + "\n" for line in lines), both))
    check("a hidden reference", program("show", FILE, "mail")[2], both)
    check("one of an earlier version", program("show", "--history", FILE, "mail")[2], both + says("earlier version 1: Password"))
    check("no reference", program("show", FILE, "plain")[2], "")
    with open("/dev/null", "rb") as read_only:
        done = subprocess.run([PROGRAM, "show", FILE, "mail"], input=b"pass\n", stdout=subprocess.PIPE,
                              stderr=read_only, env=ENVIRONMENT, timeout=30)
        check("undelivered reference notice", done.returncode, NOT_DONE)
    for fragment in ("{REF:U@T:", "{REF:U@T:}", "{REF:U@T:other"):
        save(one(title("mail") + string("Notes", fragment)))
        check("unfinished reference", program("show", FILE, "mail")[2], "")


def no_core_file():
    """The kernel keeps what belongs to a process from its own user if it writes no core file of it."""
    save(one(title("alpha")))
    with subprocess.Popen([PROGRAM, "list", FILE], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=ENVIRONMENT) as process:
        process.stdin.write(b"pa")
        process.stdin.flush()
        wait_until_it_has_read(process.stdin)
        try:
            is_kept = not open(f"/proc/{process.pid}/environ", "rb").read()
        except PermissionError:
            is_kept = True
        check("the memory of the program is its own", is_kept or os.getuid() == 0, True)
        check("and it works", (process.communicate(b"ss\n")[0], process.returncode), (b"1  alpha\n", DONE))

    calls = []
    status = tracing.trace([PROGRAM, "list", FILE], b"pass\n", WORK, lambda _, call, about: calls.append((call, about)))
    first = calls.index(("prctl", 4)) if ("prctl", 4) in calls else len(calls)  # `PR_SET_DUMPABLE`
    check("before it opens or reads anything", (status, {call for call, _ in calls[:first]} & {"openat", "read"}), (DONE, set()))
    status = tracing.trace([PROGRAM, "list", FILE], b"pass\n", WORK, lambda _, call, about: errno.EPERM if (call, about) == ("prctl", 4) else None)
    check("if it can't, it says so and goes on", (status, (WORK / "output").read_text(), "could write passwords to the disk" in (WORK / "error").read_text()),
          (DONE, "1  alpha\n", True))


def arguments():
    save(one(title("alpha")))
    usage = program("--help")[1]
    check("help", (program("--help")[0], usage.startswith("usage: kdbx_cli list")), (DONE, True))
    for advice in ("`add` needs an existing file. Create a new one in KeePassXC and choose KDBX 4.",
                   "For `2  Work/Mail` use `show FILE Work/Mail` or `show FILE --number 2`.",
                   "4  names changed and the save or its report failed, so check FILE and its copies before retrying",
                   "Even with `--reveal`, a value outside UTF-8 shows only its byte count.",
                   "End it with LF or CRLF", "A path cannot tell you whether an entry is in the recycle bin"):
        check(f"help: {advice}", advice in usage, True)
    check("help behind other options", program("list", "--reveal", "--help"), (DONE, usage, ""))
    for wrong in [
        [], ["list"], ["list", FILE, "x"], ["list", "--history", FILE], ["list", "--number", "1", FILE], ["show", "--numbers", FILE, "x"], ["find", FILE],
        ["find", "--reveal", FILE, "x"], ["show", FILE], ["show", "--number", "x", FILE],
        ["show", "--number", "-1", FILE], ["show", "--number"], ["--key-file"], ["list", "--no-password", FILE],
        ["list", "--unknown", FILE], ["other", FILE], ["show", FILE, "a", "b"], ["list", "--", "--help"],
    ]:
        if wrong[-1:] != ["--help"]:
            status, output, error = program(*wrong)
            check(f"wrong arguments {wrong[:-1]}", (status, output, error.count("\n"), error.endswith(". `--help` has all calls\n")), (NOT_DONE, "", 1, True))
    for wrong, reason in [
        ([], "the command is missing"),
        (["create", FILE], "to create a file, use KeePassXC and choose KDBX 4. `add` puts an entry in an existing file"),
        (["lst", FILE], "there is no command `lst`"),
        (["list", "--histroy\x1b", FILE], "there is no option `--histroy\\u{1b}`. If it is a file or a title, put `--` before it"),
        (["list", "--history", FILE], "`list` doesn't take `--history` here"),
        (["list", FILE, "x"], "`list` takes only FILE"),
        (["list", "--no-password", FILE], "`--no-password` needs `--key-file`"),
        (["show", FILE], "ENTRY is missing"),
        (["show", "--number", "x", FILE], "`--number` needs a number"),
        (["edit", FILE, "alpha"], "`edit` needs what to change: `--title`, `--user-name`, `--url`, `--password` or `--generate`"),
        (["edit", "--password", "secret", FILE, "alpha"], "there are too many words. One with spaces needs quotes"),
        (["edit", "--password", "--generate", FILE, "alpha"], "only one of `--password` and `--generate` can be given"),
        (["add", FILE, "x", "--url"], "`--url` needs a value behind it"),
        (["add", "--length", "9", FILE, "x"], "`add` doesn't take `--length` here"),
        (["generate", "--length", "0"], "`--length` goes from 1 to 1024"),
    ]:
        fails(f"the reason: {reason}", wrong, NOT_DONE, f"{reason}. `--help` has all calls")

    module = (sealing.HERE.parent / "MODULE.bazel").read_text()
    prints("the version is that of the module", ["--version"], ["kdbx " + re.search(r'^    version = "(.*)",$', module, re.MULTILINE)[1]], typed=b"")
    fails("add needs an existing file", ["add", "absent.kdbx", "Mail"], NOT_DONE,
          "absent.kdbx: No such file or directory (os error 2). Check the path. To start a new file, use KeePassXC and choose KDBX 4.")
    fails("a file that is called as an option", ["list", "--", "--missing"], NOT_DONE, "--missing: No such file or directory (os error 2)")

    KEY_FILE.write_bytes(b"k" * 32)
    save(one(title("alpha")), key=b"k" * 32)
    prints("a key file that is called as an option", ["list", "--key-file", KEY_FILE.name, FILE], ["1  alpha"])
    save(one(title("alpha")), key=b"k" * 32, password=None)
    prints("no password", ["list", "--key-file", KEY_FILE, "--no-password", FILE], ["1  alpha"], typed=b"")
    save(one(title("alpha")), password=b"")
    prints("an empty password", ["list", FILE], ["1  alpha"], typed=b"\n")
    fails("no input", ["list", FILE], NOT_DONE, "the password can't be read: the input is empty", typed=b"")


def key_file_marker():
    raw = b"a" * 12 + b"<KeyFile" + b"b" * 12
    KEY_FILE.write_bytes(raw)
    save(one(title("alpha")), key=raw)
    fails("ambiguous key file", ["list", "--key-file", KEY_FILE, FILE], NOT_DONE,
          "the key file contains <KeyFile when zero bytes are ignored. It could not be read as a KeePass XML key file")


def messages():
    whole = content(one(title("alpha")).encode())
    argon2 = sealing.argon2_items(sealing.ARGON2D)
    flags = lambda number, more=b"": lambda text: (lambda member: member[:3] + bytes([number]) + member[4:10] + more + member[10:])(
        sealing.gzip.compress(text, mtime=0))
    unread = "this file can't be read: "
    damaged = "the file is damaged, so nothing of it is shown: "
    fields = damaged + "the fields of the content don't fit together"
    argon2_message = unread + "it uses Argon2 of another version than 0x13, or with a secret or associated data"
    gzip_message = unread + "its gzip header has flags or names a compression method other than deflate"
    for name, payload, more, message in [
        ("associated data", whole, {"items": argon2 + [(0x42, b"A", b"")]}, argon2_message),
        ("a gzip member with a name", whole, {"pack": flags(8, b"payload\0")}, gzip_message),
        ("a gzip member that says it is text", whole, {"pack": flags(1)}, gzip_message),
        ("another gzip method without flags", whole,
         {"pack": lambda text: b"\x1f\x8b\x09\x00" + sealing.gzip.compress(text, mtime=0)[4:]}, gzip_message),
        ("no stream", whole[9:], {}, fields),
        ("a stream twice", sealing.field(1, b"\3\0\0\0") + whole, {}, fields),
        ("no key of the stream", whole[:9] + whole[78:], {}, fields),
        ("another dictionary", whole, {"version": b"\0\2"},
         unread + "the parameters of its key are in a dictionary of another version than 1"),
        ("a header field twice", whole, {"extra": [(2, sealing.AES256)]},
         damaged + "its header is malformed, or not what was written"),
    ]:
        FILE.write_bytes(seal(payload, **more))
        fails(name, ["list", FILE], NOT_DONE, message)
    FILE.write_bytes(seal(whole) + bytes(37))
    fails("too many zeros behind the end", ["list", FILE], NOT_DONE,
          damaged + "there is something behind its end. Keep a copy of this file. If KeePassXC opens it, saving a change there drops the extra bytes")
    for name, shown in [(b"\xfe", r"\x{fe}"), (b"\xff", r"\x{ff}"), (b"\x80", r"\x{80}"), (b"\xc2\x80", r"\u{80}"), (rb"\x{80}", r"\\x{80}")]:
        fails(f"a file named {name}", ["list", os.fsdecode(name)], NOT_DONE, f"{shown}: No such file or directory (os error 2)")
    save(one(title("alpha")))
    fails("a wrong password", ["list", FILE], WRONG_KEY,
          "the password or the key file is wrong, or the file needs a hardware key too, which can't be used here. (Or somebody changed the start of the file so that it looks whole.)", typed=b"Pass\n")


    for major, minor, way in [(3, 1, ". KeePassXC can save it as KDBX 4: in its database settings, under encryption"), (4, 2, ""), (5, 0, "")]:
        save(one(title("alpha")), major=major, minor=minor)
        fails(f"version {major}.{minor}", ["list", FILE], NOT_DONE, f"this is a KeePass file of version {major}.{minor}. Only 4.0 and 4.1 can be read{way}")


def wrapper():
    """It finds the program beside itself, also if it is called by a link from another folder."""
    save(one(title("alpha")))
    folder, others = WORK / "a program", WORK / "bin"
    folder.mkdir()
    others.mkdir()
    shutil.copy(PROGRAM, folder / "kdbx_cli")
    shutil.copy(WRAPPER, folder / "kdbx.sh")
    (others / "kdbx").symlink_to("../a program/kdbx.sh")
    for name, way in [("itself", folder / "kdbx.sh"), ("a link", others / "kdbx")]:
        check(f"the wrapper by {name}", run(way, "list", FILE, typed=b"pass\n"), (DONE, "1  alpha\n", ""))
        check(f"numbered entry by {name}", run(way, "show", FILE, "--number", "1", typed=b"pass\n"),
              (DONE, "alpha\n  Title: alpha\n", ""))
        check(f"missing entry by {name}", run(way, "show", FILE, "missing", typed=b"pass\n"),
              (NOT_FOUND, "", NO_ENTRY + "\n"))


def output():
    save(one(title("alpha")))
    with open("/dev/null", "rb") as read_only:
        for command in (["generate"], ["--help"], ["list", FILE], ["find", FILE, "alpha"], ["show", FILE, "alpha"]):
            done = subprocess.run([PROGRAM, *command], input=b"pass\n", stdout=read_only, stderr=subprocess.PIPE,
                                  env=ENVIRONMENT, timeout=30)
            check(f"{command[0]} cannot deliver its output",
                  (done.returncode, done.stderr.startswith(b"the output can't be written")), (NOT_DONE, True))


def terminal_setup():
    # If the terminal settings cannot be saved or echo cannot be turned off, do not read a password.
    stty = WORK / "stty"
    stty.write_text("""#!/bin/sh
case "$1:$FAIL" in
    -g:empty) exit 0 ;;
    -g:-g|-echo:-echo) exit 1 ;;
    -g:*|-echo:*) ;;
    *:restore) exit 1 ;;
esac
exec /usr/bin/stty "$@"
""")
    stty.chmod(0o700)
    for fail in ("-g", "-echo", "empty", "restore"):
        master, slave = pty.openpty()
        try:
            before = termios.tcgetattr(slave)
            env = ENVIRONMENT | {"PATH": f"{WORK}:/usr/bin:/bin", "FAIL": fail, "KDBX_CLI": "/bin/true"}
            done = subprocess.run([WRAPPER], stdin=slave, capture_output=True, env=env, timeout=5)
            if fail == "restore":
                check("failed restore preserves status and warns", (done.returncode, b"stty sane" in done.stderr), (DONE, True))
            else:
                check(f"failed stty {fail}", (done.returncode, termios.tcgetattr(slave) == before), (NOT_DONE, True))
        finally:
            os.close(slave)
            os.close(master)


def stopped_in_a_terminal():
    """Ctrl+C must stop a calling Bash script even without set -e."""
    script = WORK / "caller.sh"
    script.write_text('"$1" list "$2"\necho continued >&2\n')
    # Keep list writing to a small pipe until the terminal sends the interrupt.
    save(one(title("a" * 16384)))
    caller = ["bash", script, WRAPPER, FILE]
    for name, command, key, status, later in [
        ("Ctrl+C at the password", caller, b"\x03", -signal.SIGINT, False),
        ("Ctrl+C during output", caller, b"\x03", -signal.SIGINT, True),
        ("Ctrl+\\ at the password", [WRAPPER, "list", FILE], b"\x1c", 130, False),
    ]:
        master, slave = pty.openpty()
        before = termios.tcgetattr(slave)

        def take_terminal():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

        with subprocess.Popen(command, stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE, pipesize=4096,
                              env=ENVIRONMENT | {"KDBX_CLI": str(PROGRAM)}, preexec_fn=take_terminal) as process:
            try:
                assert select.select([process.stderr], [], [], 30)[0]
                assert process.stderr.read(len(b"password: ")) == b"password: "
                is_hidden = not termios.tcgetattr(slave)[3] & termios.ECHO
                if later:
                    os.write(master, b"pass\n")
                    assert select.select([process.stdout], [], [], 30)[0]
                    assert os.read(process.stdout.fileno(), 3) == b"1  "
                os.write(master, key)
                process.wait(timeout=30)
                error = process.stderr.read()
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
        check(name, (is_hidden, process.returncode, b"continued" in error, termios.tcgetattr(slave) == before),
              (True, status, False, True))
        os.close(master)
        os.close(slave)


def terminal():
    save(one(title("alpha")))
    for start, status, shown, had_echo in [
        ([PROGRAM], NOT_DONE, "the terminal would show it", True),
        ([WRAPPER], DONE, "password: ", False),
    ]:
        master, slave = pty.openpty()
        before = termios.tcgetattr(slave)
        with subprocess.Popen([*start, "list", FILE], stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=ENVIRONMENT | {"KDBX_CLI": str(PROGRAM)}) as process:
            select.select([process.stderr], [], [], 30)
            prompt = os.read(process.stderr.fileno(), 4096).decode()
            echoes = bool(termios.tcgetattr(slave)[3] & termios.ECHO)
            os.write(master, b"pass\n")
            output, _ = process.communicate(timeout=60)
        name = start[0].name
        check(f"{name} in a terminal", (process.returncode, shown in prompt, echoes, output),
              (status, True, had_echo, b"1  alpha\n" if status == DONE else b""))
        check(f"{name} leaves the terminal as it was", termios.tcgetattr(slave), before)
        os.close(master)
        os.close(slave)


def new_password_in_a_terminal():
    asked = [(b"password: ", b"pass\n"), (b"new password for the entry: ", b"new\n"), (b"the same again: ", b"new\n")]
    another = [*asked[:2], (b"the same again: ", b"other\n")]
    empty = [asked[0], (b"new password for the entry: ", b"\n")]
    # A later newline must not complete an earlier partial read from a canonical terminal.
    cut = b"the new password can't be read: press Enter to end the line. Nothing was changed\n"
    # Linux keeps the newline even when it drops everything after the first 4095 bytes.
    fits = b"x" * 4094 + b"\n"
    full = b"x" * 4095
    too_long = b"the new password can't be read: the terminal may have cut the line short. Use a pipe. Nothing was changed\n"
    for name, answers, status, message in [
        ("just below the limit", [asked[0], (asked[1][0], fits), (asked[2][0], fits)], DONE, b""),
        ("full line", [asked[0], (asked[1][0], full + b"\n" + full + b"\n")], NOT_DONE, too_long),
        ("different endings cut off", [asked[0], (asked[1][0], full + b"1\n" + full + b"2\n")], NOT_DONE, too_long),
        ("full confirmation", [*asked[:2], (asked[2][0], full + b"1\n")], NOT_DONE, too_long),
        ("Ctrl+D mid-line", [asked[0], (asked[1][0], b"new\x04\nnew\n")], NOT_DONE, cut),
        ("Ctrl+D at confirmation", [*asked[:2], (asked[2][0], b"new\x04\n")], NOT_DONE, cut),
        ("the same twice", asked, DONE, b""),
        ("two different ones", another, NOT_DONE, b"these two are not the same. Nothing was changed\n"),
        ("an empty one", empty, NOT_DONE, b"the new password is empty. Nothing was changed\n"),
    ]:
        save(one(title("alpha")))
        before = FILE.read_bytes()
        master, slave = pty.openpty()
        with subprocess.Popen([WRAPPER, "edit", "--password", FILE, "alpha"], stdin=slave, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=ENVIRONMENT | {"KDBX_CLI": str(PROGRAM)}) as process:
            for prompt, answer in answers:
                shown = b""
                while not shown.endswith(prompt):
                    shown += os.read(process.stderr.fileno(), 1)
                os.write(master, answer)
            _, error = process.communicate(timeout=60)
        check(f"a new password, {name}", (process.returncode, error.lstrip(b"\n")), (status, message))
        check(f"saved only with two complete matching lines, {name}", FILE.read_bytes() != before, status == DONE)
        os.close(master)
        os.close(slave)
    save(one(title("alpha")))


names()
numbered_history()
printed_paths()
looking()
long_paths()
long_entries()
version_sizes()
finding()
values()
what_is_hidden()
references()
no_core_file()
arguments()
messages()
key_file_marker()
wrapper()
output()
terminal_setup()
stopped_in_a_terminal()
terminal()
new_password_in_a_terminal()
report("the program")
