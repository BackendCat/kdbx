"""Check lost against made-up histories of two or three copies of a database.

python3 tests/histories.py /path/to/kdbx /path/to/keepassxc-cli --rounds 20000 --jobs 4
Use --start N --rounds 1 to repeat case N. Case numbers start at zero.
"""

import argparse
import base64
import random
import shutil
import subprocess
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path

from pykeepass import PyKeePass

from sealing import Stream, aes_items, content, seal
from trees import document, identity, moment, string, times


STANDARD = {"Title": "title", "UserName": "user name", "URL": "address",
            "Password": "password", "Notes": "notes"}


@dataclass(frozen=True)
class Version:
    second: int
    strings: tuple
    files: tuple

    def state(self):
        fields = list(self.strings)
        for name in STANDARD:
            if not any(key == name for key, value in fields):
                fields.append((name, ""))
        return sorted(fields), sorted(self.files)

    def slots(self):
        for i, (name, value) in enumerate(self.strings, 1):
            kind = STANDARD[name] + " at field" if name in STANDARD else "custom field"
            yield f"{kind} {i}", ("string", name, value)
        for i, (name, value) in enumerate(self.files, 1):
            yield f"attachment {i}", ("file", name, value)


@dataclass
class Book:
    # Each tuple runs from the first saved history item to the current page.
    entries: dict
    groups: dict
    deleted: set


def oracle(copies, merged):
    """Direct searches for the matches promised in lost.md and guarantees.md.

    There is no bin, empty secret, return to an old value or suspect clock.
    Each displaced current value is either missing, replaced along a common
    timeline, or the loser of two edits to that value in the same second.
    """
    status = 0
    combinations = []
    values = {}
    for uid, versions in merged.entries.items():
        originals = [v for book in copies for v in book.entries.get(uid, ())]
        for page in versions:
            if not any(v.second == page.second and v.state() == page.state()
                       for v in originals):
                status = 5
        if uid in merged.deleted:
            status = 5  # Nobody both deletes and keeps an entry in a source.

    for copy, book in enumerate(copies, 1):
        for row, (uid, versions) in enumerate(book.entries.items(), 1):
            where = f"Copy {copy}, entry {row}"
            result = merged.entries.get(uid, ())
            seen_states = []
            # Current values have their own report in whichever source holds them.
            seen_values = [item for source in copies if uid in source.entries
                           for _, item in source.entries[uid][-1].slots()]
            for i, page in [(0, versions[-1]), *enumerate(versions[:-1], 1)]:
                place = f"{where}, earlier version {i}" if i else where
                if (page.state() not in seen_states and
                        not any(v.state() == page.state() for v in result)):
                    what = "combination" if i else "current combination"
                    combinations.append(f"{place}: {what} missing from MERGED and its history.")
                    status = max(status, 1 if i else 5)
                seen_states.append(page.state())

                for label, item in page.slots():
                    if i and item in seen_values:
                        continue
                    seen_values.append(item)
                    matches = [any(other == item for _, other in v.slots()) for v in result]
                    if not any(matches):
                        verdict = "missing from MERGED and its history"
                        status = max(status, 1 if i else 5)
                    elif i:
                        continue
                    elif matches[-1]:
                        verdict = "current"
                    else:
                        verdict = "only in MERGED history"
                        if result[-1].second == page.second:
                            status = max(status, 1)
                    values[f"{place}, {label}"] = verdict
    return status, combinations, values


def check(program, paths, copies, merged):
    expected, combinations, values = oracle(copies, merged)
    call = subprocess.run([program, "lost", "--all", *paths],
                          input=b"pass\n" * len(paths), capture_output=True, timeout=10)
    output = (call.stdout + b"\n" + call.stderr).decode()
    actual = []
    unseen = values.copy()
    for line in output.splitlines():
        if "combination missing" in line:
            actual.append(line)
        elif line.startswith("Copy "):
            prefix, _, message = line.partition(": ")
            prefix = prefix.removesuffix(" (empty)")
            if prefix in unseen:
                if unseen[prefix] not in message:
                    raise AssertionError((prefix, unseen[prefix], output))
                del unseen[prefix]
            elif prefix in values or "missing from MERGED and its history" in message:
                raise AssertionError(("extra value", line, output))
    if call.returncode != expected or sorted(combinations) != sorted(actual) or unseen:
        raise AssertionError((f"expected status {expected}, got {call.returncode}",
                              combinations, unseen, output))
    return expected


def write(path, book, rng):
    stream = Stream(b"i" * 64)
    binaries = []

    def entry(uid, sequence):
        page = sequence[-1]
        body = f"<Entry><UUID>{identity(uid)}</UUID>" + times(page.second)
        for key, text in page.strings:
            protected = key == "Password" and rng.randrange(2)
            body += string(key, text, stream if protected else None)
        for key, data in page.files:
            body += f'<Binary><Key>{key}</Key><Value Ref="{len(binaries)}"/></Binary>'
            binaries.append(data)
        if len(sequence) > 1:
            history = "".join(entry(uid, (v,)) for v in sequence[:-1])
            body += f"<History>{history}</History>"
        return body + "</Entry>"

    body = f"<Group><UUID>{identity(100)}</UUID><Name>Root</Name>" + times(1)
    for group in (101, 102):
        body += f"<Group><UUID>{identity(group)}</UUID><Name>Group{group}</Name>" + times(2)
        body += "".join(entry(u, seq) for u, seq in book.entries.items() if book.groups[u] == group)
        body += "</Group>"
    body += "</Group><DeletedObjects>"
    for uid in sorted(book.deleted):
        body += (f"<DeletedObject><UUID>{identity(uid)}</UUID>"
                 f"<DeletionTime>{moment(999)}</DeletionTime></DeletedObject>")
    data = content(document(body + "</DeletedObjects>"), binaries)
    path.write_bytes(seal(data, items=aes_items(rounds=20), is_packed=False))


def read(path):
    db = PyKeePass(str(path), password="pass")
    binaries = db.binaries

    def uuid(node):
        return int.from_bytes(base64.b64decode(node.findtext("UUID")), "big")

    def version(node):
        stamp = base64.b64decode(node.findtext("Times/LastModificationTime"))
        strings = tuple((s.findtext("Key"), s.findtext("Value") or "")
                        for s in node.findall("String"))
        files = tuple((b.findtext("Key"), binaries[int(b.find("Value").get("Ref"))])
                      for b in node.findall("Binary"))
        return Version(int.from_bytes(stamp, "little") - 63_000_000_000, strings, files)

    entries = {}
    for node in db.tree.findall("Root//Group/Entry"):
        entries[uuid(node)] = tuple(map(version, node.findall("History/Entry") + [node]))
    deleted = {uuid(node) for node in db.tree.findall("Root/DeletedObjects/DeletedObject")}
    return Book(entries, {}, deleted)


def shuffled(items, rng):
    return tuple(rng.sample(items, len(items)))


def edit(page, slot, rng):
    # Change exactly one named value, never reusing an old one.
    second = page.second + 1
    if slot < len(page.strings):
        fields = list(page.strings)
        fields[slot] = (fields[slot][0], f"value-{second}-{rng.getrandbits(48)}")
        return replace(page, second=second, strings=tuple(fields))
    files = list(page.files)
    index = slot - len(page.strings)
    files[index] = (files[index][0], b"\0" + rng.randbytes(8))
    return replace(page, second=second, files=tuple(files))


def branches(mode, rng):
    books = [Book({}, {}, set()) for _ in range(rng.choice((2, 3)))]
    # Entry 1 is shared. Each device also edits an entry of its own so
    # none of the inputs alone contains the entire result.
    for uid in range(1, len(books) + 2):
        fields = [("Title", f"Item {uid}"), ("Password", "first"), ("Code", "start"),
                  ("UserName", "user"), ("URL", "")]
        if mode != "fill" or uid != 1:
            fields.append(("Notes", ""))
        files = [("key.bin", b"\x00\xff"), ("other", b"start")][:rng.randint(1, 2)]
        page = Version(10, shuffled(fields, rng), shuffled(files, rng))
        n = len(fields) + len(files)
        base = (page,)
        if uid == 1:
            for _ in range(rng.randrange(4)):
                base += (edit(base[-1], rng.randrange(n), rng),)
            if mode.startswith("split"):
                # X,Y -> X,Z -> W,Z. Losing the middle version leaves
                # every value accounted for. Repeat it with a new date.
                first, last = rng.sample(range(n), 2)
                middle = edit(base[-1], first, rng)
                base += (middle, replace(middle, second=middle.second + 1))
                base += (edit(base[-1], last, rng),)
            if mode == "prune":
                # A common cutoff keeps the start of each run unambiguous.
                base = base[rng.randrange(len(base)):]
        writer = rng.randrange(len(books))
        slot = rng.randrange(n)
        for index, book in enumerate(books):
            sequence = base
            if uid != 1:
                if index == uid - 2:
                    sequence += (edit(base[-1], slot, rng),)
            elif mode == "delete" and index == writer:
                book.deleted.add(uid)
                continue
            elif mode == "split-current" and index == writer:
                sequence = base[:-1]
            elif mode == "race":
                sequence += (edit(base[-1], slot, rng),)
            elif mode in ("linear", "prune") and index == writer:
                for _ in range(rng.randint(1, 4)):
                    sequence += (edit(sequence[-1], rng.randrange(n), rng),)
            book.entries[uid] = sequence
            book.groups[uid] = rng.choice((101, 102))
    for book in books:
        # The entry numbers in diagnostics follow group order in the XML.
        order = sorted(book.entries, key=book.groups.get)
        book.entries = {u: book.entries[u] for u in order}
    return books


def merge(copies, mode, rng):
    """Take the union by UUID, with the last device winning a time tie."""
    result = Book({}, {}, set.union(*(book.deleted for book in copies)))
    for uid in sorted(set().union(*(book.entries for book in copies)) - result.deleted):
        pages = []
        for book in copies:
            for page in book.entries[uid]:
                if page not in pages:
                    pages.append(page)
        pages.sort(key=lambda v: v.second)
        if uid == 1:
            if mode.startswith("split"):
                del pages[-3:-1]
            elif mode == "prune":
                pages = pages[rng.randrange(len(pages)):]
            elif mode == "retime":
                i = rng.randrange(len(pages))
                pages[i] = replace(pages[i], second=pages[i].second + 100)
            elif mode == "fill":
                pages = [replace(p, strings=p.strings + (("Notes", ""),)) for p in pages]
        result.entries[uid] = tuple(replace(p, strings=shuffled(p.strings, rng),
                                            files=shuffled(p.files, rng)) for p in pages)
        result.groups[uid] = rng.choice((101, 102))
    return result


def run(number, program, xc):
    rng = random.Random(number)
    real = number % 10 == 0
    common = ("linear", "race", "delete", "prune")
    mode = rng.choice(common if real else common + ("split-old", "split-current", "retime", "fill"))
    copies = branches(mode, rng)
    with tempfile.TemporaryDirectory() as folder:
        paths = [Path(folder) / f"{i}.kdbx" for i in range(len(copies) + 1)]
        merged = None
        try:
            for path, book in zip(paths, copies):
                write(path, book, rng)
            if real:
                shutil.copyfile(paths[0], paths[-1])
                for path in paths[1:-1]:
                    before = paths[-1].read_bytes()
                    for _ in range(5):
                        call = subprocess.run([xc, "merge", "-s", paths[-1], path],
                                              input=b"pass\n", capture_output=True, timeout=10)
                        # Same occasional failure before saving as in checking.py.
                        if (b"Cannot process 0 length data" not in call.stderr
                                or paths[-1].read_bytes() != before):
                            break
                    if call.returncode:
                        raise AssertionError((call.returncode, call.stdout, call.stderr))
                merged = read(paths[-1])
            else:
                merged = merge(copies, mode, rng)
                write(paths[-1], merged, rng)
            return real, check(program, paths, copies, merged)
        except Exception as error:
            raise AssertionError(f"--start {number} --rounds 1 ({mode}, XC={real})\n"
                                 f"copies={copies}\nmerged={merged}") from error


def absolute(value):
    path = Path(value)
    if not path.is_absolute() or not path.is_file():
        raise argparse.ArgumentTypeError("give the absolute path of an executable file")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", type=absolute)
    parser.add_argument("xc", type=absolute)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--rounds", type=int, default=20)
    parser.add_argument("--jobs", type=int, choices=range(1, 5), default=1)
    args = parser.parse_args()
    if args.start < 0 or args.rounds < 1:
        parser.error("start must be nonnegative and rounds positive")
    one = partial(run, program=args.program, xc=args.xc)
    cases = range(args.start, args.start + args.rounds)
    with ProcessPoolExecutor(args.jobs) as workers:
        counts = Counter(workers.map(one, cases, chunksize=10))
    for real in (False, True):
        print("KeePassXC" if real else "Python", {s: counts[real, s] for s in (0, 1, 5)})


if __name__ == "__main__":
    main()
