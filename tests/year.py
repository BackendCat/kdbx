"""A year of saves, retries and conflict copies. Run separately with keepassxc-cli installed."""

import random
import shutil
import subprocess
from datetime import datetime, timezone

from checking import BUILT, ENVIRONMENT, WORK, check, opened, report, run, saved_by_keepassxc, skip
from sealing import Stream, content, seal
from trees import complete

PROGRAM = BUILT / "kdbx_cli"
FILE = WORK / "A.kdbx"
PEER = WORK / "B.kdbx"
MERGED = WORK / "merged.kdbx"
KEY = b"pass\n"
AHEAD = datetime(2040, 1, 1, tzinfo=timezone.utc)
UNFINISHED = ("the new password can't be read: missing newline. Nothing was changed. "
              "To end the line use printf '%s\\n' \"$new_password\"\n")
WRONG_KEY = ("the password or the key file is wrong, or the file needs a hardware key too, which can't be used here. "
             "(Or somebody changed the start of the file so that it looks whole.)\n")


def bank(path):
    return opened(path).find_entries(title="Bank", first=True)


def compare(day, path):
    """Check every displayed field against that copy, including history in file order."""
    tree = opened(path).tree
    entries = tree.findall("Root/Group/Entry")
    [bank] = [entry for entry in entries if entry.findtext("String[Key='Title']/Value") == "Bank"]
    lines = ["Bank"]
    for number, entry in enumerate([bank, *bank.findall("History/Entry")]):
        if number:
            lines.append(f"earlier version {number}")
        for field in entry.findall("String"):
            lines.append(f"  {field.findtext('Key')}: {field.findtext('Value')}")
    shown = run(PROGRAM, "show", "--history", "--reveal", path, "Bank", typed=KEY)
    check(f"{day} {path.name} history", shown, (0, "\n".join(lines) + "\n", ""))
    current = run("keepassxc-cli", "show", "-q", "-s", "-a", "Password", path, "Bank", typed=KEY)
    # Some KeePassXC builds report each unknown element in the fixture, even with -q.
    # After KeePassXC writes the file, these elements are gone.
    skipped = "".join(f'KdbxXmlReader::skipCurrentElement: skip element "{node.tag}"\n'
                      for node in tree.iter() if node.tag in ("UnknownOfFile", "UnknownOfGroup", "Unknown"))
    check(f"{day} {path.name} current", current, (0, bank.findtext("String[Key='Password']/Value") + "\n", skipped if current[2] else ""))


def fork(day):
    PEER.write_bytes(FILE.read_bytes())
    for path in FILE, PEER:
        password = f"{day}-{path.stem}"
        status, _, error = saved_by_keepassxc("edit", "-p", path, "Bank", typed=KEY + password.encode() + b"\n")
        check(f"{day} edit {path.name}: {error}", (status, bank(path).password), (0, password))

    MERGED.write_bytes(FILE.read_bytes())
    status, _, error = saved_by_keepassxc("merge", "-s", MERGED, PEER, typed=KEY)
    check(f"{day} merge: {error}", status, 0)
    for path in PEER, MERGED:
        compare(day, path)


def edited_twice(day):
    """Within one second, or after a day with a clock years ahead, each change is later and nothing gets lost."""
    for password in (f"{day}-1", f"{day}-2"):
        entry = bank(FILE)
        old = entry.mtime
        history = old < AHEAD and any(version.mtime >= AHEAD for version in entry.history)
        status, output, error = run(PROGRAM, "edit", "--password", FILE, "Bank", typed=KEY + password.encode() + b"\n")
        check(f"{day} edit to {password}", (status, "ahead of the clock" in output), (0, old >= AHEAD))
        check(f"{day} history warning", error.startswith("note: history is ahead") if history else error == "", True)
        check(f"{day} later", bank(FILE).mtime > old, True)
    check(f"{day} both", [bank(FILE).history[-1].password, bank(FILE).password], [f"{day}-1", f"{day}-2"])


def clock_ahead():
    vault = opened(FILE)
    vault.find_entries(title="Bank", first=True).mtime = AHEAD
    vault.save()


def year():
    rng = random.Random(2612)
    FILE.write_bytes(seal(content(complete(Stream(b"i" * 64)), [b"attached"])))
    edit = ["edit", "--password", FILE, "Bank"]
    for day in range(1, 366):
        if day % 30 == 0:
            fork(day)
        if day == 100:
            clock_ahead()
        if day % 7 == 0:
            edited_twice(day)
        before = FILE.read_bytes()
        backups = set(WORK.glob("*.bak"))
        password = bank(FILE).password.encode()
        command, typed, expected = rng.choice([
            (edit, KEY + password + b"\r\n", (0, "already so, so nothing was written: Bank\n", "")),
            (edit, KEY + b"part", (2, "", UNFINISHED)),
            (edit, KEY + b"\n", (2, "", "the new password is empty. Nothing was changed\n")),
            (["show", FILE, "Absent"], KEY, (1, "", "there is no such entry\n")),
            (["list", FILE], b"wrong\n", (3, "", WRONG_KEY)),
            (["add", "--generate", FILE, f"Card-{day}"], KEY, None),
        ])
        if expected is None:
            add(day, command, before, backups)
        else:
            check(f"{day} reply", run(PROGRAM, *command, typed=typed), expected)
            check(f"{day} unchanged", (FILE.read_bytes() == before, set(WORK.glob("*.bak"))), (True, backups))
        compare(day, FILE)


def add(day, command, before, backups):
    title = command[-1]
    with open("/dev/full", "wb") as full:
        output = full if day % 2 else subprocess.PIPE
        done = subprocess.run([PROGRAM, *command], input=KEY, stdout=output, stderr=output, env=ENVIRONMENT, timeout=30)

    [backup] = set(WORK.glob("*.bak")) - backups
    check(f"{day} predecessor", backup.read_bytes() == before, True)
    check(f"{day} saved once", len(opened(FILE).find_entries(title=title)), 1)
    if output == subprocess.PIPE:
        receipt = f"the entry was added: {title}\nthe file as it was: {backup}\n"
        check(f"{day} receipt", (done.returncode, done.stdout.decode(), done.stderr), (0, receipt, b""))
    else:
        check(f"{day} lost report", done.returncode, 4)


if shutil.which("keepassxc-cli"):
    year()
else:
    skip("a year with KeePassXC", "keepassxc-cli is not here")
report("365 days, seed 2612")
