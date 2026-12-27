"""Independent reader for made-up KeePassXC merges. Run with Python assertions enabled."""
import argparse
from collections import Counter
from dataclasses import dataclass, replace
from pathlib import Path
import os
import pty
import random
import select
import subprocess
import tempfile
import termios
import time

from pykeepass import PyKeePass

import tracing
from sealing import Stream, content, seal
from trees import document, identity, moment, string, times


@dataclass(frozen=True)
class Version:
    time: int = 100
    password: str = "hidden-password"
    code: str = "hidden-code"
    data: bytes = b"\x00hidden-data"
    name: str = "hidden-file"
    field: str = "hidden-key"
    notes: str = ""


def database(entries, limit=10, *, deleted=(), bin_group=False, plain=False, spare=(), **unlock):
    stream = Stream(b"i" * 64)
    pool = list(spare)

    def entry(uid, versions):
        item = versions[-1]
        if item.data not in pool:
            pool.append(item.data)
        parts = [f"<Entry><UUID>{identity(uid)}</UUID><IconID>0</IconID>", times(item.time),
                 string("Title", f"hidden-title-{uid}"),
                 string("Password", item.password, None if plain else stream),
                 string(item.field, item.code, stream),
                 f'<Binary><Key>{item.name}</Key><Value Ref="{pool.index(item.data)}"/></Binary>']
        if item.notes:
            parts.append(string("Notes", item.notes))
        if len(versions) > 1:
            parts.append("<History>" + "".join(entry(uid, [v]) for v in versions[:-1]) + "</History>")
        return "".join(parts) + "</Entry>"

    def group(uid, body):
        return f"<Group><UUID>{identity(uid)}</UUID><Name>Group</Name><IconID>48</IconID>{times(1)}{body}</Group>"

    body = "".join(entry(uid, versions) for uid, versions in entries)
    if bin_group:
        body = group(30, group(31, body))
    markers = "".join(f"<DeletedObject><UUID>{identity(uid)}</UUID><DeletionTime>{moment(999)}</DeletionTime></DeletedObject>"
                      for uid in deleted)
    meta = (f"<Generator>fixture</Generator><HistoryMaxItems>{limit}</HistoryMaxItems><HistoryMaxSize>6291456</HistoryMaxSize>"
            f"<RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>{identity(30 if bin_group else 0)}</RecycleBinUUID>")
    xml = (f'<?xml version="1.0" encoding="utf-8"?><KeePassFile><Meta>{meta}</Meta><Root>{group(10, body)}'
           f'<DeletedObjects>{markers}</DeletedObjects></Root></KeePassFile>')
    return seal(content(xml.encode(), pool), **unlock)


def run(*args, password=b"pass\n", output=subprocess.PIPE):
    return subprocess.run(args, input=password, stdout=output, stderr=subprocess.PIPE, timeout=45)


ACTION = "Keep the copies. Use show FILE --number N for each reported entry. Recover into a separate copy of MERGED if needed."


def quiet(count):
    if not count:
        return []
    values, them = ("other value appears", "it") if count == 1 else ("other values appear", "them")
    return [f"{count} {values} to have been replaced. An earlier merge can look like a later edit. Use --all to check {them} in MERGED history."]


def repeated_source(i):
    return f"Copies 1 and {i} are the same file. Check that you supplied both originals."


def resealed(i):
    return (f"Copy {i} has every entry version in MERGED. It may already hold the merge, "
            "or the merge added nothing new. Check for a backup from before the merge.")


def lost(program, *args, covered=(), password=b"pass\n" * 3, status=0, output=subprocess.PIPE, error=None, single=False, combinations=None):
    if covered:
        assert status in (1, 5)
    before = {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in Path.cwd().iterdir() if p.is_file()}
    names = set(Path.cwd().iterdir())
    result = run(program, "lost", *args, password=password, output=output)
    assert set(Path.cwd().iterdir()) == names
    assert all((p.stat().st_mtime_ns, p.read_bytes()) == saved for p, saved in before.items())
    text = result.stdout or b""
    assert b"hidden-" not in text + result.stderr
    assert result.returncode == status, (args, result.returncode, text, result.stderr)
    warning = ONE_FILE if single else WARNING
    if status in (2, 3):
        assert not text and result.stderr.decode().splitlines()[-1] == warning
        if error:
            assert b"Check incomplete" in result.stderr and error in result.stderr, result.stderr
        return []
    assert not result.stderr, result.stderr
    lines = text.decode().splitlines()
    assert lines.pop() == warning
    missing = [line for line in lines if "combination missing" in line]
    if combinations is not None:
        assert missing == combinations, (missing, combinations)
    # The remaining assertions compare the separate per-value report.
    lines = [line for line in lines if "combination missing" not in line]
    earlier = sum(", earlier version " in line for line in lines)
    if earlier:
        assert lines.pop() == f"Missing values from earlier versions, counted once per copy and entry: {earlier}. Keep the originals."
    if status == 5 and "Short or pruned" not in lines[-1]:
        assert lines[-2] == ACTION
    if ACTION in lines:
        lines.remove(ACTION)
    if any("same file." in line or "same bytes as MERGED" in line or "has every entry version" in line for line in lines):
        assert lines.pop(-2) == "This check may be empty. Verify that you have both originals."
    for i in covered:
        assert resealed(i) in lines, lines
        lines.remove(resealed(i))
    return lines


def read(path, earlier=None, protected=None):
    db = PyKeePass(path, password="pass")
    binaries = db.binaries

    def values(node):
        uid = node.findtext("UUID")
        for index, pair in enumerate(node.findall("String"), 1):
            name = pair.findtext("Key")
            value = pair.find("Value")
            kind = {"Password": "password at field", "Notes": "notes at field", "Title": "title at field",
                    "URL": "address at field", "UserName": "user name at field"}.get(name)
            if not kind:
                kind = "protected field" if value.get("Protected") == "True" else "custom field"
            yield f"{kind} {index}", (uid, "string", name, (value.text or "").encode())
        for index, pair in enumerate(node.findall("Binary"), 1):
            ref = int(pair.find("Value").get("Ref"))
            yield f"attachment {index}", (uid, "binary", pair.findtext("Key"), binaries[ref])

    current, older, rows, inputs = set(), set(), {}, []
    for row, entry in enumerate(db.entries, 1):
        node = entry._element
        rows[node.findtext("UUID")] = row
        if protected is not None:
            for slot, pair in enumerate(node.findall("String"), 1):
                if pair.findtext("Key") == "Password" or any(it.get("Protected") == "True" for it in pair):
                    protected.add((row, slot))
        for label, key in values(node):
            current.add(key)
            inputs.append((row, label, key))
        for n, old in enumerate(node.findall("History/Entry"), 1):
            for label, key in values(old):
                key = (node.findtext("UUID"), *key[1:])
                older.add(key)
                if earlier is not None:
                    earlier.append((row, n, label, key))
    return current, older, rows, inputs


def timeline(path):
    # Each list is in document order, with the current version last.
    db = PyKeePass(path, password="pass")
    pool = db.binaries
    result = {}
    for entry in db.entries:
        versions = []
        for version in [*entry.history, entry]:
            node = version._element
            fields = {("string", pair.findtext("Key")): (pair.findtext("Value") or "").encode()
                      for pair in node.findall("String")}
            fields.update({("binary", pair.findtext("Key")): pool[int(pair.find("Value").get("Ref"))]
                           for pair in node.findall("Binary")})
            versions.append((version.mtime, fields))
        result[entry._element.findtext("UUID")] = versions
    return result


ONE_FILE = "Use a private terminal. `show --history --reveal FILE ENTRY` prints passwords on the screen. If the old password is missing, check the dated .bak from before the edit."
WARNING = "This covers this merge only. If A or B was merged before, even by autosave, a value can be gone already."
BACK = "went back (check both)"
WRONG = "appears to have been replaced at a date that cannot be right"
OLDER = "an older edit won by date (check both)"
LATER = "the later edit won by date (check both)"
UNCLEAR = "the files cannot tell which edit is newer (check both)"


def since(track):
    # The date of the last run, and whether an earlier value before it is left.
    dates = [date for date, _ in track]
    if dates != sorted(set(dates)):
        return None
    values = [value for _, value in track]
    others = [i for i, value in enumerate(values) if value != values[-1]]
    return (dates[others[-1] + 1], True) if others else (dates[0], False)


def reason(key, live, own, other):
    uid, kind, name, value = key
    result = next((k[3] for k in live if k[:3] == key[:3]), None)
    if result is None:
        return UNCLEAR

    def track(db):
        return [(date, fields.get((kind, name))) for date, fields in db.get(uid, [])]

    left, right = track(own), track(other)
    if result in [v for _, v in left]:
        return BACK
    if not right or right[-1][1] != result:
        return UNCLEAR
    lost_since, won_since = since(left), since(right)
    if not lost_since or not won_since:
        return UNCLEAR
    seen = dict(left)
    if all(seen.get(t, v) == v for t, v in right) and (lost_since[0], value) in right[:-1]:
        return won_since[0]
    if lost_since[1] and won_since[0] < lost_since[0]:
        return OLDER
    if won_since[1] and won_since[0] > lost_since[0]:
        return LATER
    return UNCLEAR


def judge(program, sources, timelines, counts, changed):
    live, older, rows, merged = read("M")
    result = timeline("M")
    expected, urgent, absent, routine = [], [], [], []
    totals = Counter()
    replaced = 0
    for copy, source in enumerate(sources, 1):
        protected = set()
        read("AB"[copy - 1], protected=protected)
        for row, label, key in source:
            state = "current" if key in live else "in history" if key in older else "missing"
            number = rows.get(key[0])
            is_quiet = False
            place = f"merged entry {number}" if number else "entry UUID absent"
            shown = {"current": "current", "in history": "only in MERGED history",
                     "missing": "missing from MERGED and its history"}[state]
            if state == "in history":
                past = [n for n, (_, fields) in enumerate(result[key[0]][:-1], 1) if fields.get(key[1:3]) == key[3]]
                shown += f", version {past[-1]}"
            why = ""
            if state != "current":
                why = reason(key, live, timelines[copy - 1], timelines[2 - copy])
                if why not in (BACK, OLDER, LATER, UNCLEAR):
                    # Ground truth from the unpruned event log, independent of both readers.
                    assert (copy, key[1:3]) not in changed, (copy, label, changed)
                    winner = list(timelines[2 - copy]).index(key[0]) + 1
                    where = f"copy {3 - copy}, entry {winner}, {why:%Y-%m-%d %H:%M:%S} UTC)"
                    saved = min(time.time(), Path("AB"[2 - copy]).stat().st_mtime)
                    if why.timestamp() > saved + 2:
                        why = f"{WRONG} (check both, {where}"
                    else:
                        why = f"appears to have been replaced ({where}"
                        replaced += state == "in history"
                        private = key[1] == "string" and (row, int(label.split()[-1])) in protected
                        is_quiet = state == "in history" and not private
                shown = f"{why}, {shown}"
            lines = absent if state == "missing" else expected
            if state == "current" or is_quiet:
                routine.append(len(expected))
            if why in (BACK, OLDER):
                lines = urgent
            empty = "" if key[3] else " (empty)"
            lines.append(f"Copy {copy}, entry {row}, {label}{empty}: {shown} ({place})")
            totals[state] += 1
            counts[label.split()[0], {BACK: "went back", OLDER: "older", LATER: "later", UNCLEAR: state}.get(why, "dated" if why else state)] += 1
    missing, history = totals["missing"], totals["in history"]
    warnings = []
    signs, known = [], []
    for row, label, (uid, kind, name, value) in merged:
        seen = [fields[kind, name] for _, fields in result[uid][:-1] if (kind, name) in fields]
        if value in seen and any(v != value for v in seen[seen.index(value):]):
            def shows(source):
                track = [fields.get((kind, name)) for _, fields in source.get(uid, [])]
                past = [v for v in track[:-1] if v is not None]
                return track and track[-1] == value and value in past and any(v != value for v in past[past.index(value):])

            if all(map(shows, timelines)):
                known.append(f"MERGED entry {row}, {label}: an older value was current again in every copy before this merge. Check the history once.")
            else:
                signs.append(f"MERGED entry {row}, {label}: an older value is current again. Check the history.")

    def normalized(version):
        date, fields = version
        return date, {**{("string", k): b"" for k in ("Title", "Password", "Notes", "URL", "UserName")}, **fields}

    def has(source, uid, version):
        return normalized(version) in map(normalized, source.get(uid, []))

    for uid, versions in result.items():
        if any(not any(has(source, uid, v) for source in timelines) for v in versions):
            signs.append(f"MERGED entry {rows[uid]} has a version no source has. Check the originals and any later edits.")
    for i, source in enumerate(timelines, 1):
        if Path(("A", "B")[i - 1]).read_bytes() == Path("M").read_bytes():
            warnings.append(f"Copy {i} has the same bytes as MERGED. Check for a backup from before the merge.")
        elif all(
                has(source, uid, version) for uid, versions in result.items() for version in versions):
            warnings.append(resealed(i))
    current_states, earlier_states = [], []
    for copy, source in enumerate(timelines, 1):
        for row, (uid, versions) in enumerate(source.items(), 1):
            present = [normalized(v)[1] for v in result.get(uid, [])]
            for n, page in enumerate([versions[-1], *versions[:-1]]):
                state = normalized(page)[1]
                if state not in present:
                    present.append(state)
                    label = f"Copy {copy}, entry {row}"
                    if n:
                        earlier_states.append(f"{label}, earlier version {n}: combination missing from MERGED and its history.")
                    else:
                        current_states.append(f"{label}: current combination missing from MERGED and its history.")
    combinations = current_states + earlier_states
    accounted = live | older | {key for source in sources for _, _, key in source}
    for copy, path in enumerate(("A", "B"), 1):
        seen = accounted.copy()
        earlier = []
        read(path, earlier)
        for row, n, label, key in earlier:
            if key not in seen:
                known.append(f"Copy {copy}, entry {row}, earlier version {n}, {label}: missing from MERGED and its history")
                seen.add(key)
    unclear = missing + history - replaced - len(urgent)
    status = 5 if missing or urgent or signs or current_states else 1 if unclear or warnings or known or earlier_states else 0
    counts["status", status] += 1
    summary = f"{totals['current']} current, {len(urgent)} older again, {replaced} replaced, {unclear} unclear."
    if urgent or unclear:
        summary += f" Of those needing a check, {missing} missing, {history - replaced} only in history."
    got = lost(program, "--all", "A", "B", "M", status=status, combinations=combinations)
    want = urgent + absent + signs + known + warnings + expected + [summary]
    assert want == got, (want, got)
    # Without --all the same lines, less what is current and routine.
    named = [line for i, line in enumerate(expected) if i not in routine]
    want = urgent + absent + signs + known + warnings + named + quiet(len(routine) - totals["current"]) + [summary]
    got = lost(program, "A", "B", "M", status=status, combinations=combinations)
    assert want == got, (want, got)


def merge(left, right, target):
    for attempt in range(5):
        Path(target).write_bytes(Path(left).read_bytes())
        result = run("keepassxc-cli", "merge", "-s", target, right)
        if b"Cannot process 0 length data" not in result.stderr:
            break
        print("retrying KeePassXC save", left, attempt + 1)
    assert result.returncode == 0, (result.stderr, result.stdout)


def both_ways(program, counts, changed=()):
    sources = [read(path)[3] for path in ("A", "B")]
    timelines = [timeline(path) for path in ("A", "B")]
    for left, right in (("A", "B"), ("B", "A")):
        merge(left, right, "M")
        judge(program, sources, timelines, counts, changed)


def prior_merge(program, source, latest, counts):
    # M already merged the two branches. Compare the slow branch with M
    # again. Its last change may have entered M's history in the first merge.
    merge(source, "M", "N")
    live = read("N")[0]
    result = run(program, "lost", "--all", source, "M", "N", password=b"pass\n" * 3)
    assert result.returncode in (0, 1, 5) and not result.stderr
    lines = result.stdout.decode().splitlines()
    counts["merges"] += 1
    for copy, path in enumerate((source, "M"), 1):
        for row, label, key in read(path)[3]:
            empty = "" if key[3] else " (empty)"
            prefix = f"Copy {copy}, entry {row}, {label}{empty}: "
            line, = [line for line in lines if line.startswith(prefix)]
            counts["values"] += 1
            if key in live:
                assert line.startswith(prefix + "current")
                continue
            assert WARNING in lines[-1]
            is_quiet = "appears to have been replaced (copy" in line and "only in MERGED history" in line
            assert result.returncode or is_quiet
            wanted = latest.get(key[1:3])
            if wanted == key[3]:
                counts["latest displaced"] += 1
                counts[f"latest displaced, status {result.returncode}"] += 1
            elif (*key[:3], wanted) in live:
                counts["latest kept, warned"] += 1
            else:
                counts["neither latest"] += 1
            if is_quiet:
                counts["dated"] += 1
                if wanted == key[3]:
                    counts["dated latest displaced"] += 1


def autosave(program):
    # Simulate opening A, merging B with autosave on, then using Save As.
    old = Version()
    for slots in (1, 10):
        Path("before").write_bytes(database([(1, [old, Version(200, "hidden-new")])], slots))
        Path("B").write_bytes(database([(1, [old, Version(300, notes="hidden-later")])], slots))
        merge("before", "B", "A")
        PyKeePass("A", password="pass").save("M")
        assert Path("A").read_bytes() != Path("M").read_bytes()
        assert timeline("A") == timeline("M")
        assert resealed(1) in lost(program, "A", "B", "M", status=5 if slots == 10 else 1)
        lines = lost(program, "before", "B", "M", status=5)
        assert ("missing" if slots == 1 else "only in MERGED history") in lines[0]
    # A separate change breaks containment, but the version is new.
    Path("A").write_bytes(database([(1, [old])]))
    Path("B").write_bytes(database([(1, [old])], plain=True))
    for changed in (replace(old, time=101), replace(old, notes="hidden-note")):
        Path("M").write_bytes(database([(1, [changed])]))
        assert "version no source has" in lost(program, "A", "B", "M", status=5)[0]
    print("autosave and Save As checked")


def signs(program):
    def write(path, uid, versions):
        def entry(version, history=""):
            date, fields = version
            return (f"<Entry><UUID>{identity(uid)}</UUID>{times(date)}"
                    + "".join(string(k, v) for k, v in fields.items()) + history + "</Entry>")

        earlier = "".join(entry(v) for v in versions[:-1])
        body = entry(versions[-1], f"<History>{earlier}</History>")
        doc = document(f"<Group><UUID>{identity(10)}</UUID><Name>Root</Name>{body}</Group>")
        Path(path).write_bytes(seal(content(doc)))

    def alone(status):
        lines = lost(program, "M", single=True, password=b"pass\n", status=status)
        assert lines.pop() == "Only one file was checked. Short or pruned history can hide a loss."
        return lines

    base = (100, {"Title": "hidden-title"})
    # One result version per original. KeePassXC fills out the standard fields on save.
    full = (100, dict(base[1], Notes="", Password="", URL="", UserName=""))
    newer = (110, dict(full[1], Notes="hidden-notes"))
    write("A", 1, [base])
    write("B", 1, [newer])
    write("M", 1, [full, newer])
    assert alone(0) == ["No return to an older value found."]
    assert lost(program, "A", "B", "M") == [CLEAN.replace("8 current", "6 current")]
    # A missing custom field differs from an empty one. Only history is unexplained.
    write("M", 1, [(100, dict(full[1], custom="")), newer])
    assert "version no source has" in lost(program, "A", "B", "M", status=5)[0]
    alone(0)
    write("M", 1, [full, newer, (120, newer[1])])
    assert "version no source has" in lost(program, "A", "B", "M", status=5)[0]
    alone(0)

    for name, kind in (("Title", "title"), ("UserName", "user name"), ("URL", "address"),
                       ("Notes", "notes"), ("Password", "password"), ("hidden-key", "custom")):
        old = (100, {name: "hidden-old"})
        fresh = (110, {name: "hidden-new"})
        kept = (120, dict(fresh[1], unrelated="hidden-change"))
        write("A", 1, [old, fresh, kept])
        write("B", 1, [old])
        write("M", 1, [old, fresh, kept])
        lines = lost(program, "A", "B", "M", status=1, covered=(1,))
        label = kind + (" at" if kind != "custom" else "") + " field 1"
        line = f"Copy 2, entry 1, {label}: appears to have been replaced (copy 1, entry 1, 1997-05-23 16:01:50 UTC), only in MERGED history, version 1 (merged entry 1)"
        assert lines[0] == (line if name == "Password" else quiet(1)[0]) and len(lines) == 2, lines
        assert "0 older again, 1 replaced, 0 unclear." in lines[1] and line in lost(program, "--all", "A", "B", "M", status=1, covered=(1,))
        write("M", 1, [old, fresh, (120, old[1]), (130, old[1])])
        assert alone(5) == [f"Entry 1, {label}: an older value is current again. Check the history."]
        write("B", 1, [old, fresh, (120, old[1]), (130, old[1])])
        write("A", 1, [old])
        assert "older value is current" in lost(program, "A", "B", "M", status=5)[0]
        # After a repair or a deliberate return is on every device, the next merges are quiet again.
        write("A", 1, [old, fresh, (120, old[1])])
        lines = lost(program, "A", "B", "M", status=1, covered=(2,))
        assert lines[0] == (f"MERGED entry 1, {label}: an older value was current again in every copy before this merge."
                            " Check the history once."), lines
        # Another change that lost against it is still urgent.
        write("A", 1, [old, fresh, (120, old[1]), (125, fresh[1])])
        assert any(BACK in s for s in lost(program, "A", "B", "M", status=5, covered=(2,)))
        # One original without it is enough for 5.
        write("A", 1, [fresh, (120, old[1]), (130, old[1])])
        assert "older value is current again" in lost(program, "A", "B", "M", status=5, covered=(2,))[0]
        write("M", 1, [fresh, (120, old[1])])
        alone(0)
        # The lost value is only in history. Neither new sign applies.
        write("A", 1, [old, fresh])
        write("B", 1, [(120, old[1])])
        assert "went back" in lost(program, "A", "B", "M", status=5)[0]
        write("A", 1, [fresh])
        assert UNCLEAR in lost(program, "A", "B", "M", status=1)[0]

    for name in ("Password", "otp", "TOTP Seed", "TimeOtp-Secret-Base32", "HmacOtp-Secret-Hex"):
        write("M", 1, [(100, {name: "hidden-secret"}), (110, {})])
        assert "now empty or absent" in alone(5)[0]
        write("M", 1, [(100, {name: ""}), (110, {})])
        alone(0)

    old = Version()
    changed = replace(old, time=110, code="hidden-code2", data=b"hidden-bytes")
    Path("M").write_bytes(database([(1, [old, changed, replace(old, time=120)])]))
    lines = alone(5)
    assert len(lines) == 2 and "protected field" in lines[0] and "attachment" in lines[1]
    lost(program, "M", single=True, password=b"wrong\n", status=3, error=b"FILE")
    lost(program, "M", single=True, password=b"pass\nextra", status=2, error=b"extra input")
    lost(program, status=2)
    print("one file, dated replacements, all field kinds and unexplained versions checked")


def known_limit(program):
    # Ten slots let the first merge import A's version into history.
    # This looks like a deliberate replacement in the second comparison.
    for path, version in (("B", Version(1400000000, "hidden-first")), ("A", Version(110, "hidden-last"))):
        Path(path).write_bytes(database([(1, [Version(), version])]))
    merge("A", "B", "M")
    assert LATER in lost(program, "A", "B", "M", status=1)[0]
    counts = Counter()
    prior_merge(program, "A", {("string", "Password"): b"hidden-last"}, counts)
    assert counts["dated latest displaced"] == 0
    assert WRONG in lost(program, "A", "M", "N", status=1, covered=(2,))[0]
    # Ten minutes ahead cannot be told from the truth. The password is still named, and the second merge brings news.
    for path, versions in (("B", [Version(), Version(710, "hidden-first")]), ("A", [Version(), Version(110, "hidden-last")])):
        Path(path).write_bytes(database([(1, versions)]))
    merge("A", "B", "M")
    assert LATER in lost(program, "A", "B", "M", status=1)[0]
    Path("A").write_bytes(database([(1, versions), (2, [Version()])]))
    merge("A", "M", "N")
    lines = lost(program, "A", "M", "N")
    assert len(lines) == 2 and "password at field" in lines[0] and "appears to have been replaced (copy 2" in lines[0], lines


def ordered_merges(program, rounds, seed):
    # Interleave saves in true order. One device dates its changes decades ahead.
    rng = random.Random(seed)
    counts = Counter()
    prior = Counter()
    for trial in range(rounds):
        limit = (1, 10)[trial % 2]
        fast = rng.randrange(2)
        histories = [[Version()], [Version()]]
        changed = set()
        latest = {("string", "Password"): Version().password.encode(), ("string", Version().field): Version().code.encode(),
                  ("binary", Version().name): Version().data, ("string", "Notes"): b""}
        for step in range(1, rng.randint(3, 15)):
            side = rng.randrange(2)
            versions = histories[side]
            date = 100 + step + (1400000000 if side == fast else 0)
            current = replace(versions[-1], time=date)
            field = rng.choice(("password", "code", "data", "notes"))
            if field != "notes":
                value = rng.choice([getattr(Version(), field), "hidden-again", f"hidden-{step}"])
                if field == "data" and isinstance(value, str):
                    value = value.encode()
                if value != getattr(current, field):
                    kind = {"password": ("string", "Password"), "code": ("string", current.field),
                            "data": ("binary", current.name)}[field]
                    changed.add((side + 1, kind))
                    latest[kind] = value if isinstance(value, bytes) else value.encode()
                current = replace(current, **{field: value})
            else:
                current = replace(current, notes=f"hidden-note-{step}")
                changed.add((side + 1, ("string", "Notes")))
                latest["string", "Notes"] = current.notes.encode()
            versions.append(current)
        for path, versions in zip(("A", "B"), histories):
            Path(path).write_bytes(database([(1, versions[-limit - 1:])], limit))
        try:
            both_ways(program, counts, changed)
            prior_merge(program, ("B", "A")[fast], latest, prior)
        except Exception:
            print("ordered seed", seed, "trial", trial, "limit", limit, "fast", fast)
            raise
    print("with a prior merge", sorted(prior.items()))
    print(2 * rounds, "ordered merges", sum(counts.values()), "values", sorted(counts.items()))


def device(rng, side, limit):
    versions = [Version()]
    for step in range(rng.randint(1, 6)):
        change = rng.choice(["password", "code", "data", "name", "field"])
        new = rng.choice(["hidden-repeat", f"hidden-{side}-{step}", f"hidden-{step}"])
        value = (new.encode() + b"\0") if change == "data" else new
        versions.append(replace(versions[-1], time=versions[-1].time + rng.randint(1, 3), **{change: value}))
    entries = [(1, versions if limit < 0 else versions[-(limit + 1):])]
    if rng.randrange(3) == 0:
        entries.insert(0, (side, [Version()]))
    known = []
    for uid, history in entries:
        v = history[-1]
        known.extend([(identity(uid), "string", "Title", f"hidden-title-{uid}".encode()),
                      (identity(uid), "string", "Password", v.password.encode()),
                      (identity(uid), "string", v.field, v.code.encode()),
                      (identity(uid), "binary", v.name, v.data)])
    return database(entries, limit, spare=[b"unused"] if rng.randrange(2) else []), known


def random_merges(program, rounds, seed):
    counts = Counter()
    rng = random.Random(seed)
    for i in range(rounds):
        limit = rng.choice([-1, 0, 1, 2, 10])
        try:
            for side, path in enumerate(("A", "B"), 2):
                data, known = device(rng, side, limit)
                Path(path).write_bytes(data)
                assert [key for _, _, key in read(path)[3]] == known
            both_ways(program, counts)
        except Exception:
            print("seed", seed, "round", i, "limit", limit)
            raise
        if (i + 1) % 100 == 0:
            print(i + 1, "pairs checked")
    print(2 * rounds, "merges", sum(counts.values()), "values", sorted(counts.items()))


def terminal(program):
    wrapper = Path(__file__).resolve().parents[1] / "programs/kdbx_cli/kdbx.sh"
    master, slave = pty.openpty()
    before = termios.tcgetattr(slave)
    try:
        with subprocess.Popen([wrapper, "lost", "A", "B", "M"], env=os.environ | {"KDBX_CLI": str(program)},
                              stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                for label in ("Copy 1 (A)", "Copy 2 (B)", "MERGED"):
                    prompt = b""
                    while not prompt.endswith(b"password: "):
                        assert select.select([process.stderr], [], [], 10)[0]
                        byte = os.read(process.stderr.fileno(), 1)
                        assert byte
                        prompt += byte
                    assert prompt.strip() == f"{label} password:".encode()
                    assert not termios.tcgetattr(slave)[3] & termios.ECHO
                    os.write(master, b"pass\n")
                text, error = process.communicate(timeout=30)
                assert not error.strip() and process.returncode == 0 and text.decode().splitlines() == [CLEAN, WARNING]
            finally:
                if process.poll() is None:
                    os.close(master)
                    master = None
        assert termios.tcgetattr(slave) == before
    finally:
        if master is not None:
            os.close(master)
        os.close(slave)


CLEAN = "8 current, 0 older again, 0 replaced, 0 unclear."


def examples(program):
    a, b, merged = Path("A"), Path("B"), Path("M")
    base = Version()
    changed = Version(101, "changed", "changed", b"changed")
    one = [(1, [base])]
    a.write_bytes(database(one, plain=True))
    b.write_bytes(database(one, spare=[b"unrelated"]))
    b.write_bytes(database([(2, [base])]))
    merged.write_bytes(database([(1, [base]), (2, [base])]))
    terminal(program)
    assert lost(program, a, b, merged) == [CLEAN]
    lines = lost(program, "--all", a, b, a, merged, password=b"pass\n" * 4, status=1)
    assert len(lines) == 14 and lines[0] == repeated_source(3)
    os.link(b, "other-name")
    b.write_bytes(database(one, spare=[b"unrelated"]))
    merged.write_bytes(database(one))
    assert lost(program, b, "other-name", merged, status=1, covered=(1, 2)) == [repeated_source(2), CLEAN]

    merged.write_bytes(database([(2, [base]), (1, [base, changed])]))
    lines = lost(program, a, b, merged, status=5)
    assert sum("no source has" in s for s in lines) == 2
    lines = [s for s in lines if "no source has" not in s]
    assert len(lines) == 7 and all("only in MERGED history, version 1 (merged entry 2)" in s for s in lines[:-1])
    merged.write_bytes(database([(1, [changed]), (2, [base])]))
    lines = lost(program, a, b, merged, status=5)
    lines = [s for s in lines if "no source has" not in s]
    assert len(lines) == 7 and all("missing from MERGED and its history (merged entry 1)" in s for s in lines[:-1])

    merged.write_bytes(database([(1, [replace(base, name="other", field="other")])]))
    lines = lost(program, a, b, merged, status=5)
    assert len(lines) == 6 and all("password" not in s for s in lines)
    merged.write_bytes(database([(2, [base])]))
    lines = lost(program, a, b, merged, status=5)
    assert sum("shares no entry IDs" in s for s in lines) == 2
    assert sum("(entry UUID absent)" in s for s in lines) == 8
    merged.write_bytes(database([], deleted=[1]))
    lines = lost(program, a, b, merged, status=5, covered=(1, 2))
    assert len(lines) == 9 and all("missing from MERGED and its history (deletion recorded)" in s for s in lines[:-1])
    merged.write_bytes(database(one, deleted=[1]))
    lines = lost(program, a, b, merged, status=5, covered=(1, 2))
    assert len(lines) == 2 and "MERGED entry 1 also has a deletion record" in lines[0]
    merged.write_bytes(database(one, bin_group=True))
    lines = lost(program, a, b, merged, status=1, covered=(1, 2))
    assert len(lines) == 4 and all("moved to the recycle bin" in s for s in lines[:2])
    assert lines[-2] == "Check the recycle bin before emptying it."
    a.write_bytes(database(one, bin_group=True))
    lines = lost(program, "--all", a, a, merged, status=1, covered=(1, 2))
    assert sum("still in the recycle bin" in s for s in lines) == 2

    # Neither Unicode normalization nor newline trimming. Empty values count.
    one = [(1, [Version(password="\u00e9", code="hidden-code\n", data=b"")])]
    a.write_bytes(database(one))
    merged.write_bytes(database([(1, [Version(password="e\u0301", data=b"")])]))
    lines = lost(program, a, a, merged, status=5)
    assert len(lines) == 7 and repeated_source(2) in lines and "password" in lines[0] and "protected field" in lines[1]
    empty = database([(1, [Version(password="", code="", data=b"")])])
    a.write_bytes(empty)
    merged.write_bytes(database([(1, [Version(password="", code="", data=b"")])]))
    assert lost(program, a, a, merged, status=1) == [repeated_source(2), resealed(1), resealed(2), CLEAN]
    assert sum("(empty)" in line for line in lost(program, "--all", a, a, merged, status=1, covered=(1, 2))) == 6
    for link in ("hidden-link", "hidden-hard"):
        (os.symlink if link == "hidden-link" else os.link)(merged, link)
    for same in (merged, "./M", "hidden-link", "hidden-hard"):
        lost(program, same, a, merged, status=2, error=b"backup from before the merge")
    b.write_bytes(empty)
    assert "same bytes" in lost(program, merged, a, b, status=1, covered=(1,))[0]
    a.write_bytes(database([]))
    assert lost(program, a, a, merged, status=5)[-1].startswith("No current")
    assert lost(program, a, b, merged, status=1, covered=(2,))[0].startswith("Copy 1 has no current")
    plain = document(f"<Group><UUID>{identity(10)}</UUID><Name>Root</Name>"
                     f"<Entry><UUID>{identity(1)}</UUID>{string('custom', 'hidden-plain')}</Entry></Group>")
    a.write_bytes(seal(content(plain)))
    lines = lost(program, a, b, merged, status=5, covered=(2,))
    assert "custom field 1" in lines[0] and "missing" in lines[0]
    a.write_bytes(database(one + one))
    lost(program, b, a, merged, status=2, error=b"entries 1 and 2")
    for bad in (database([(0, [base])]), b"broken"):
        a.write_bytes(bad)
        lost(program, b, a, merged, status=2)
    lost(program, b, "hidden-absent", merged, status=2, error=b"Copy 2 (B)")
    lost(program, b, b, "hidden-absent", status=2, error=b"MERGED")
    lost(program, b, merged, status=2)
    lost(program, "--no-password", b, b, merged, status=2)
    lost(program, b, b, merged, password=b"pass\npass\n", status=2)
    lost(program, b, b, merged, password=b"pass\nwrong\npass\n", status=3)
    with open("/dev/full", "wb") as full:
        lost(program, b, b, merged, output=full, status=2, error=b"Discard partial output")

    key1, key2 = Path("K1"), Path("K2")
    key1.write_bytes(b"x" * 32)
    key2.write_bytes(b"y" * 32)
    a.write_bytes(database(one, password=b"hidden-a"))
    b.write_bytes(database(one, key=key1.read_bytes(), password=None))
    merged.write_bytes(database(one, key=key2.read_bytes(), password=b"hidden-m"))
    args = [a, "--key-file", key1, "--no-password", b, "--key-file", key2, merged]
    assert len(lost(program, *args, status=1, covered=(1, 2), password=b"hidden-a\nhidden-m\n")) == 1
    lost(program, *args, password=b"hidden-a\nhidden-m\nextra", status=2, error=b"extra input")
    third = Path("third")
    third.write_bytes(database(one, key=key1.read_bytes(), password=None))
    keys = ["--no-password", "--key-file", key1, b] * 3
    keys[-1] = third
    with tempfile.TemporaryFile() as spare:
        spare.write(b"untouched")
        spare.seek(0)
        result = subprocess.run([program, "lost", *keys], stdin=spare, capture_output=True, timeout=45)
        assert result.returncode == 1 and result.stdout.decode().splitlines() == [repeated_source(2), resealed(1), resealed(2), "This check may be empty. Verify that you have both originals.", CLEAN, WARNING]
        assert spare.read() == b"untouched"
    args[2] = key2
    lost(program, *args, password=b"hidden-a\nhidden-m\n", status=3)
    passwords = [b"hidden-a", b"hidden-b", b"hidden-m"]
    for path, password in zip((a, b, merged), passwords):
        path.write_bytes(database(one, password=password))
    assert lost(program, a, b, merged, status=1, covered=(1, 2), password=b"\r\n".join(passwords)) == [CLEAN]
    for i, label in enumerate((b"Copy 1 (A)", b"Copy 2 (B)", b"MERGED")):
        wrong = passwords.copy()
        wrong[i] = b"wrong"
        lost(program, a, b, merged, password=b"\n".join(wrong), status=3, error=label)
    for extra in (b"x", b"\n", b"another\n"):
        lost(program, a, b, merged, password=b"\n".join(passwords) + b"\n" + extra, status=2, error=b"extra input")
    print("directed checks passed")


def duplicate_versions(program):
    def version(date, values, extra=""):
        fields = "".join(string("Code", v) for v in values)
        return f"<Entry><UUID>{identity(1)}</UUID>{times(date)}{fields}{extra}</Entry>"

    for middle, status in [(("blue",), 5), (("blue", "blue"), 5), (("green", "blue"), 5),
                           (("red", "blue"), 0), (("blue", "red"), 0), ((), 0)]:
        history = version(100, ["red"]) + version(110, middle)
        now = version(120, ["red"], f"<History>{history}</History>")
        doc = document(f"<Group><UUID>{identity(10)}</UUID>{now}</Group>")
        Path("M").write_bytes(seal(content(doc)))
        lines = lost(program, "M", single=True, password=b"pass\n", status=status)
        assert ("an older value is current again" in lines[0]) == (status == 5)

    history = version(100, ["red"]) + version(110, ["blue", "blue"])
    for current, status in [(["red"], 1), (["red", "red"], 1), (["red", "green"], 5)]:
        now = version(120, current, f"<History>{history}</History>")
        for name, extras in [("A", [2]), ("B", [3]), ("M", [2, 3])]:
            body = now + "".join(version(130, ["unique"]).replace(identity(1), identity(i)) for i in extras)
            doc = document(f"<Group><UUID>{identity(10)}</UUID>{body}</Group>")
            Path(name).write_bytes(seal(content(doc)))
        lost(program, "A", "B", "M", status=status)


def protected_replacement(program):
    def save(path, updated, extra):
        stream = Stream(b"i" * 64)
        def entry(date, value, past=False):
            fields = string("Notes", value, stream)
            old = "<History>" + entry(100, "hidden-red") + "</History>" if past else ""
            return f"<Entry><UUID>{identity(1)}</UUID>{times(date)}{fields}{old}</Entry>"
        body = entry(110, "hidden-blue", True) if updated else entry(100, "hidden-red")
        if extra:
            body += f"<Entry><UUID>{identity(2)}</UUID>{times(100)}{string('Title', 'Other')}</Entry>"
        doc = document(f"<Group><UUID>{identity(10)}</UUID>{body}</Group>")
        Path(path).write_bytes(seal(content(doc)))

    save("A", False, True)
    save("B", True, False)
    save("M", True, True)
    lines = lost(program, "A", "B", "M")
    assert lines[0].startswith("Copy 1, entry 1, notes at field 1: appears to have been replaced"), lines


def source_order(program):
    old = Version()
    new = replace(old, time=200, password="hidden-new")
    Path("A").write_bytes(database([(1, [old]), (2, [old])]))
    Path("B").write_bytes(database([(1, [old, new])]))
    Path("M").write_bytes(database([(1, [old, new]), (2, [old])]))
    for why in (None, WRONG, UNCLEAR):
        earlier = replace(new, time=300) if why == UNCLEAR else old
        Path("C").write_bytes(database([(1, [earlier, new])], spare=[b"unused"]))
        if why == WRONG:
            os.utime("C", (1, 1))
        for left, right in (("B", "C"), ("C", "B")):
            lines = lost(program, "A", left, right, "M", password=b"pass\n" * 4, status=1 if why else 0)
            assert (why or "appears to have been replaced (copy") in lines[0], lines


def competing_dates(program):
    red = Version()
    green = replace(red, time=90, password="hidden-green")
    blue = replace(red, time=200, password="hidden-blue")
    second = (2, [red])
    Path("A").write_bytes(database([(1, [green, red]), second]))
    Path("B").write_bytes(database([(1, [red, blue])]))
    Path("M").write_bytes(database([(1, [green, red, blue]), second]))
    for date, status, reason in [(95, 5, OLDER), (100, 1, UNCLEAR), (150, 0, "appears to have been replaced")]:
        Path("C").write_bytes(database([(1, [replace(blue, time=date), blue])]))
        for first, last in [("B", "C"), ("C", "B")]:
            lines = lost(program, "A", first, last, "M", password=b"pass\n" * 4, status=status)
            assert reason in lines[0], lines

    # C already had blue before A changed to red. A fourth copy with
    # scrambled dates or a bad clock cannot undo that evidence.
    Path("C").write_bytes(database([(1, [replace(blue, time=95), blue])]))
    Path("D").write_bytes(database([(1, [replace(blue, time=300), blue])]))
    os.utime("B", (1, 1))
    for other in ("D", "B"):
        for first, last in [(other, "C"), ("C", other)]:
            lines = lost(program, "A", first, last, "M", password=b"pass\n" * 4, status=5)
            assert OLDER in lines[0] and (WRONG in lines[0]) == (other == "B"), lines


def changes(program):
    old = Version()
    fresh = Version(110, "hidden-first", "hidden-first", b"hidden-first")
    second = Version(120, "hidden-second", "hidden-second", b"hidden-second")

    def save(path, versions, limit=10):
        Path(path).write_bytes(database([(1, versions[-limit - 1:])], limit))

    save("A", [old, fresh])
    save("B", [old])
    save("M", [fresh])  # All three old values were pruned.
    lines = lost(program, "A", "B", "M", status=5, covered=(1,))
    assert lines[-1] == "5 current, 0 older again, 0 replaced, 3 unclear. Of those needing a check, 3 missing, 0 only in history."
    assert len(lines) == 4 and all("copy 1, entry 1, 1997-05-23 16:01:50 UTC" in s for s in lines[:3])
    lines = lost(program, "--all", "A", "B", "M", status=5)
    assert sum(": appears to have been replaced" in s and "missing" in s for s in lines) == 3
    save("M", [old])
    lines = lost(program, "--all", "B", "A", "M", status=5)
    assert all(s.startswith("Copy 2, entry 1") and BACK in s and "missing" in s for s in lines[:3])
    save("M", [fresh, old])
    lines = lost(program, "A", "B", "M", status=5, covered=(1,))
    assert len(lines) == 4 and all(BACK in s and "only in MERGED history" in s for s in lines[:3])
    # Both signs, a missing witness, and clocks that do not increase.
    for versions in ([fresh, replace(old, time=111)], [old], [replace(old, time=150), old],
                     [old, replace(old, time=100)], [old, replace(old, time=fresh.time)]):
        save("B", versions)
        save("M", [old, fresh])
        if versions == [old]:
            save("A", [fresh])
        else:
            save("A", [old, fresh])
        # B remembers the current value as an older one, or the dates prove nothing.
        status = 5 if versions[0] == fresh else 1
        lines = lost(program, "A", "B", "M", status=status, covered=() if versions == [old] else (1,))
        why = BACK if status == 5 else LATER if versions[-1].time == fresh.time else UNCLEAR
        assert len(lines) == 4 and all(why in s for s in lines[:3])
    # The last source can supply the evidence for earlier copies.
    save("A", [old])
    save("B", [old, fresh])
    lines = lost(program, "A", "A", "B", "M", password=b"pass\n" * 4, status=1, covered=(3,))
    assert lines[0] == repeated_source(2) and lines[-2:] == [*quiet(2), "6 current, 0 older again, 6 replaced, 0 unclear."]
    assert len(lines) == 7 and all("password" in s or "protected" in s for s in lines[1:5])
    lines = lost(program, "--all", "A", "A", "B", "M", password=b"pass\n" * 4, status=1, covered=(3,))
    assert sum("copy 3, entry 1," in s for s in lines) == 6
    # A change dated after its file was saved, or after now, proves no order.
    dated = Path("B").stat()
    for change in (Version(1400000000, "hidden-new"), fresh):
        save("B", [old, change])
        save("M", [old, change])
        if change == fresh:
            os.utime("B", (dated.st_atime, 864403300))
        lines = lost(program, "A", "B", "M", status=1, covered=(2,))
        assert WRONG in lines[0] and "unclear. Of those" in lines[-1] and " 0 replaced" in lines[-1], lines

    for limit in (1, 10):
        # Real order is B's two changes, then A's two changes. A reuses
        # the bytes in B's history. B's clock is decades ahead.
        save("A", [old, second, replace(fresh, time=130)], limit)
        save("B", [old, replace(fresh, time=1400000000), Version(1400000001, "hidden-third", "hidden-third", b"hidden-third")], limit)
        counts = Counter()
        both_ways(program, counts)
        assert not any(state == "dated" for _, state in counts)
        for date in (105, 115):
            save("A", [old, fresh], limit)
            save("B", [old, replace(old, time=date, notes="hidden-note")], limit)
            counts = Counter()
            both_ways(program, counts)
            assert counts["password", "went back" if date > fresh.time else "dated"] == 2
    print("replacement, rollback and reuse checks passed")


def check_warnings(program):
    old = Version(field="otp")
    new = replace(old, time=110)
    a, b, result = map(Path, "ABM")

    known = "Every original already shows this."

    def check(versions, expected, deleted=()):
        # No original contains the entire result. Entry 1 changes position in A.
        a.write_bytes(database([(2, [old]), (1, [old])]))
        b.write_bytes(database([(1, versions), (3, [old])], deleted=deleted))
        result.write_bytes(database([(1, versions), (2, [old]), (3, [old])], deleted=deleted))
        status = 5 if expected else 0
        single = lost(program, result, single=True, password=b"pass\n", status=status)
        mixed = lost(program, a, b, result, status=status)
        if not expected:
            return
        assert sum(expected in line for line in single) == 1
        warning = "MERGED " + expected[:1].lower() + expected[1:]
        assert sum(warning in line for line in mixed) == 1
        assert all(known not in line for line in single + mixed)

        c = Path("C")
        c.write_bytes(a.read_bytes())
        a.write_bytes(database([(2, [old]), (1, versions)], deleted=deleted, spare=[b"spare"]))
        repeated = lost(program, a, b, result, status=1)
        assert len(repeated) == 2 and warning in repeated[0] and known in repeated[0], repeated
        # A clean third original still calls for a check.
        lines = lost(program, a, b, c, result, password=b"pass\n" * 4, status=5)
        assert warning in lines[0] and known not in lines[0], lines

    check([old], None, (99,))
    check([old], "Entry 1 also has a deletion record", (1, 1))
    check([old], "Group 1 also has a deletion record", (10,))
    check([old, replace(new, data=b"")], "Entry 1, attachment 1 is now empty. Check earlier version 1")
    check([old, replace(new, password="")], "Entry 1, password is now empty or absent. Check earlier version 1, field 2")
    check([old, replace(new, code="")], "Entry 1, one-time code secret is now empty or absent. Check earlier version 1, field 3")
    check([old, replace(new, password="hidden-other", code="hidden-new", data=b"other")], None)

    # Same row, different UUID. A deletion record without a live entry is not a conflict.
    a.write_bytes(database([(2, [old])], deleted=[1, 2]))
    b.write_bytes(database([(1, [old]), (3, [old])], deleted=[1]))
    result.write_bytes(database([(1, [old]), (2, [old]), (3, [old])], deleted=[1]))
    assert "entry 1 also has a deletion record" in lost(program, a, b, result, status=5)[0]

    # The same slot and kind can refer to different names on the same entry.
    for other, current in ((dict(name="hidden-other"), dict(data=b"")),
                           (dict(field="TOTP Seed"), dict(code=""))):
        left = [replace(old, **other), replace(new, **other, **current)]
        right = [old, replace(new, **current)]
        a.write_bytes(database([(1, left), (2, [old])]))
        b.write_bytes(database([(1, right), (3, [old])]))
        result.write_bytes(database([(1, left + right), (2, [old]), (3, [old])]))
        lines = lost(program, a, b, result, status=5)
        assert "is now empty" in lines[0] and known not in lines[0], lines

    # All three empties remain current, but A no longer has the history to show a change.
    empty = replace(new, data=b"", password="", code="")
    a.write_bytes(database([(1, [empty]), (2, [old])], deleted=[1]))
    b.write_bytes(database([(1, [old, empty]), (3, [old])], deleted=[1]))
    result.write_bytes(database([(1, [old, empty]), (2, [old]), (3, [old])], deleted=[1]))
    lines = lost(program, a, b, result, status=5)
    assert sum("is now empty" in line and known not in line for line in lines) == 3
    assert any("deletion record" in line and known in line for line in lines)

    empty = replace(old, data=b"", password="", code="")
    result.write_bytes(database([(1, [empty, replace(empty, time=110)])]))
    lost(program, result, single=True, password=b"pass\n")
    print("deletion records, attachments and empty credentials checked")


def metadata(program):
    def save(path, body, setting="", deleted=""):
        group = f"<Group><UUID>{identity(10)}</UUID><Name>Root</Name>{body}</Group>"
        doc = document(group + deleted).replace(b"</Meta>", setting.encode() + b"</Meta>")
        Path(path).write_bytes(seal(content(doc)))

    def entry(uid, value, date, history=""):
        return (f"<Entry><UUID>{identity(uid)}</UUID>{date}{string('Password', value)}"
                f"{history}</Entry>")

    old = entry(1, "hidden-old", times(100))
    save("A", old)
    for date in (times(100), "", "<Times><LastModificationTime>?</LastModificationTime></Times>"):
        hist = "<History>" + entry(77, "hidden-old", date) + "</History>"
        changed = entry(1, "hidden-new", times(200), hist)
        save("B", changed)
        save("M", changed)
        if date == times(100):
            assert "1 replaced" in lost(program, "A", "B", "M", status=1, covered=(2,))[-1]
        else:
            assert UNCLEAR in lost(program, "A", "B", "M", status=1, covered=(2,))[0]
    save("B", old, "<RecycleBinEnabled>yes</RecycleBinEnabled>")
    lost(program, "A", "B", "M", status=2, error=b"RecycleBinEnabled")
    save("B", old, deleted="<DeletedObjects><DeletedObject><UUID/></DeletedObject></DeletedObjects>")
    lost(program, "A", "B", "M", status=2, error=b"deletion record")
    # A numeric reference means A. Escaping its ampersand makes it literal.
    for prefix, status in (("&#65;", 5), ("&amp;#65;", 2)):
        uid = prefix + identity(1)[1:]
        save("B", old, deleted=f"<DeletedObjects><DeletedObject><UUID>{uid}</UUID></DeletedObject></DeletedObjects>")
        lines = lost(program, "B", single=True, password=b"pass\n", status=status, error=b"deletion record")
        if status == 5:
            assert "Entry 1 also has a deletion record" in lines[0]

    def group(uid, body):
        return f"<Group><UUID>{identity(uid)}</UUID><Name>Bin</Name>{body}</Group>"

    def bin_id(uid):
        return f"<RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>{identity(uid)}</RecycleBinUUID>"

    save("A", old + group(20, ""), bin_id(20))
    moved = group(21, group(22, old))
    save("B", moved, bin_id(21))
    save("M", group(20, "") + moved, bin_id(20))
    assert "Copy 1, entry 1 moved to the recycle bin" in lost(program, "A", "B", "M", status=1, covered=(1, 2))[0]
    print("history UUID, clock, bin and deletion checks passed")


def restore(program):
    a, b, merged, work = map(Path, ("A", "B", "M", "work"))
    a.write_bytes(database([(1, [Version(password="hidden-recovered")])]))
    b.write_bytes(database([(1, [Version()])]))
    merged.write_bytes(database([(1, [Version()])]))
    work.write_bytes(merged.read_bytes())
    lines = lost(program, a, b, work, status=5, covered=(2,))
    assert len(lines) == 2 and "password" in lines[0]
    result = run(program, "edit", "--password", work, "--number", "1", password=b"pass\nhidden-recovered\n")
    assert result.returncode == 0, result.stderr
    assert b"hidden-recovered" not in result.stdout + result.stderr
    entry = PyKeePass(str(work), password="pass").entries[0]
    assert entry.password == "hidden-recovered" and entry.history[-1].password == Version().password
    lines = lost(program, a, b, work, status=5)
    assert "version no source has" in lines[0] and "Copy 2" in lines[1] and "only in MERGED history" in lines[1]
    a.write_bytes(database([(1, [Version(), Version(101, "hidden-recovered")])]))
    assert "1 replaced" in lost(program, a, b, work, status=5)[-1]
    print("password edit reopened and checked")


def edited(program):
    # Exercise two real saves in different seconds on the same starting entry.
    for limit in (-1, 1, 2, 10):
        start = database([(1, [Version()])], limit)
        Path("A").write_bytes(start)
        Path("B").write_bytes(start)
        result = run("keepassxc-cli", "edit", "-p", "A", "hidden-title-1", password=b"pass\nhidden-fresh\n")
        assert result.returncode == 0, result.stderr
        time.sleep(1.1)
        result = run("keepassxc-cli", "edit", "--notes", "changed", "B", "hidden-title-1")
        assert result.returncode == 0, result.stderr
        left, right = (PyKeePass(path, password="pass").entries[0] for path in ("A", "B"))
        assert left.password == "hidden-fresh" and right.notes == "changed" and left.mtime < right.mtime
        counts = Counter()
        both_ways(program, counts)
        print("XC edits, history limit", limit, sorted((s, n) for (k, s), n in counts.items() if k == "password"))


def repeated(program):
    def save(path, refs, values, history, *, same_name=False):
        def entry(numbers, old=""):
            files = "".join(f'<Binary><Key>hidden-{0 if same_name else i}</Key><Value Ref="{ref}"/></Binary>' for i, ref in enumerate(numbers))
            return f"<Entry><UUID>{identity(1)}</UUID>{files}{old}</Entry>"

        sub = f"<History>{entry(history)}</History>" if history else ""
        doc = document(f"<Group><UUID>{identity(10)}</UUID><Name>Root</Name>{entry(refs, sub)}</Group>")
        Path(path).write_bytes(seal(content(doc, values)))

    # Three names point to one blob. The merged pool also has an unlinked copy.
    save("A", [0, 0, 0], [b"same"], [])
    save("M", [1, 0, 0], [b"different", b"same", b"same"], [1, 1])
    save("B", [1, 0, 0], [b"different", b"same"], [1, 1])
    lines = lost(program, "--all", "A", "B", "M", status=5, covered=(2,))
    assert len(lines) == 7
    assert "attachment 1: current" in lines[1]
    assert "attachment 2: " + UNCLEAR + ", only in MERGED history" in lines[2]
    assert "attachment 3: " + UNCLEAR + ", missing" in lines[0]

    # A nonempty match can be first or last among repeated names.
    for refs, status in (([0, 0], 0), ([0, 1], 5), ([1, 0], 5), ([1, 1], 5)):
        save("M", [0], [b"", b"map"], refs, same_name=True)
        lines = lost(program, "M", single=True, password=b"pass\n", status=status)
        if refs == [1, 1]:
            assert "attachment 1 is now empty" in lines[0]
        elif status == 5:
            assert "attachment 1 is empty. Check earlier version 1 for data under the same name." in lines[0]

    # Both attachments survive. A name alone cannot say which one changed.
    for refs, slot in (([0, 1], 1), ([1, 0], 2)):
        save("M", refs, [b"", b"map"], [0, 1], same_name=True)
        lines = lost(program, "M", single=True, password=b"pass\n", status=5)
        assert lines[0] == f"Entry 1, attachment {slot} is empty. Check earlier version 1 for data under the same name.", lines

    def dated(path, versions):
        def entry(time, refs, old=""):
            files = "".join(f'<Binary><Key>hidden-map</Key><Value Ref="{i}"/></Binary>' for i in refs)
            return f"<Entry><UUID>{identity(1)}</UUID>{times(time)}{files}{old}</Entry>"

        history = "".join(entry(*v) for v in versions[:-1])
        body = entry(*versions[-1], f"<History>{history}</History>")
        doc = document(f"<Group><UUID>{identity(10)}</UUID><Name>Root</Name>{body}</Group>")
        Path(path).write_bytes(seal(content(doc, [b"x", b"y", b"z", b"old", b"new"])))

    # The copies must agree at second 100. Neither absence nor another repeated name suffices.
    first, old, new = (90, [0, 1]), (200, [3]), (300, [4])
    dated("A", [first, (100, [0, 1]), old])
    for refs, status in (([1, 0], 0), ([1, 2], 1), ([0, 1, 1], 1), ([], 1)):
        shared = (100, refs)
        dated("B", [shared, old, new])
        dated("M", [first, shared, old, new])
        lines = lost(program, "--all", "A", "B", "M", status=status)
        assert ("appears to have been replaced" in lines[0]) == (status == 0)


def malformed(program):
    def entry(uid, inside):
        return f"<Entry><UUID>{identity(uid)}</UUID>{inside}</Entry>"

    path = Path("broken")
    for bad in ("<Entry/>", entry(1, f"<UUID>{identity(1)}</UUID>"), entry(1, f"<UUID>{identity(2)}</UUID>"),
                entry(1, '<Binary><Key>hidden-key</Key><Value Ref="7"/></Binary>')):
        doc = document(f"<Group><UUID>{identity(10)}</UUID><Name>Root</Name>{bad}</Group>")
        path.write_bytes(seal(content(doc)))
        lost(program, "A", path, "B", status=2)
    # Distinct byte sequences can have the same lossy UTF-8 rendering.
    for target, data in (("A", b"\xff"), ("B", b"\xfe")):
        value = Stream(b"i" * 64).protect(data)
        field = f'<String><Key>Password</Key><Value Protected="True">{value}</Value></String>'
        doc = document(f"<Group><UUID>{identity(10)}</UUID><Name>Root</Name>{entry(1, field)}</Group>")
        Path(target).write_bytes(seal(content(doc)))
    Path("M").write_bytes(seal(content(doc)))
    assert len(lost(program, "A", "B", "M", status=5, covered=(2,))) == 2
    print("UUID, reference and byte checks passed")


def no_writes(program):
    folder = Path.cwd()
    calls = []
    status = tracing.trace([program, "lost", "A", "B", "M"], b"pass\n" * 3, folder,
                           lambda _, call, about: calls.append((call, about)))
    assert status == 5
    assert not any(call in ("rename", "renameat", "renameat2", "unlink", "unlinkat", "fchmod", "fsync")
                   or call == "write" and about not in (1, 2) for call, about in calls)
    print("file write checks passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", type=Path)
    parser.add_argument("--rounds", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=2612)
    options = parser.parse_args()
    program = options.program.resolve()
    if not __debug__:
        raise RuntimeError("enable assertions")
    with tempfile.TemporaryDirectory() as folder:
        os.chdir(folder)
        os.environ["HOME"] = folder
        version = run("keepassxc-cli", "--version")
        assert any(v in version.stdout + version.stderr for v in (b"2.7.", b"2.8."))
        print((version.stdout + version.stderr).decode().strip())
        examples(program)
        duplicate_versions(program)
        protected_replacement(program)
        source_order(program)
        competing_dates(program)
        changes(program)
        signs(program)
        check_warnings(program)
        metadata(program)
        autosave(program)
        known_limit(program)
        restore(program)
        repeated(program)
        malformed(program)
        no_writes(program)
        edited(program)
        ordered_merges(program, options.rounds, options.seed)
        random_merges(program, options.rounds, options.seed)


if __name__ == "__main__":
    main()
