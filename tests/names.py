"""Name and value protection are independent, including in history and diagnostics."""
from checking import BUILT, WORK, check, report, run
from sealing import Stream, content, seal
from trees import document, identity, string, times

PROGRAM = BUILT / "kdbx_cli"
FILE = WORK / "made"
stream = Stream(b"i" * 64)


def hidden(name, tag="Key"):
    return f'<{tag} Protected="True">{stream.protect(name.encode())}</{tag}>'


def field(name, value):
    return f"<String>{hidden(name)}<Value>{value}</Value></String>"


def attachment(name):
    return f'<Binary>{hidden(name)}<Value Ref="0"/></Binary>'


def call(*args, status=0, reveal=False, typed=b"pass\n"):
    code, out, err = run(PROGRAM, *args, typed=typed)
    check(str(args), (code, "private-" in err, "private-" in out), (status, False, reveal))
    return out, err


group = hidden("private-group", "Name")
body = (string("Title", "visible") + field("demo-private-label", "sample") +
        field("private-ref", "{REF:P@T:x}") + attachment("private-file") +
        field("Password", "private-password"))
past = (field("private-old", "{REF:P@T:y}") + attachment("private-old-file") +
        f"<History><Entry><UUID>{identity(1)}</UUID>" + field("private-nested", "ok") + "</Entry></History>")
entry = (f"<Entry><UUID>{identity(1)}</UUID>{times(10)}{body}"
         f"<History><Entry><UUID>{identity(1)}</UUID>{times(3)}{past}</Entry></History></Entry>")
second = f"<Entry><UUID>{identity(2)}</UUID>{times(10)}{string('Title', 'visible')}</Entry>"
xml = document(f"<Group><UUID>{identity(8)}</UUID><Group><UUID>{identity(7)}</UUID>{group}{entry}{second}</Group></Group>")
FILE.write_bytes(seal(content(xml, [b"file"])))
out, _ = call("show", FILE, "--number", 1)
check("the unprotected value", "  (protected field 2): sample\n" in out, True)
check("the attachment by position", "(protected attachment 1)" in out, True)
_, notes = call("show", "--history", FILE, "--number", 1)
check("two reference warnings", notes.count("is no value of its own"), 2)
out, _ = call("show", "--history", "--reveal", FILE, "--number", 1, reveal=True)
for word in ("group", "label", "ref", "file", "old-file", "old", "nested", "password"):
    check("revealed " + word, "private-" + word in out, True)
for word in ("private-group", "demo-private-label", "private-ref", "private-file", "(protected)"):
    call("find", FILE, word, status=1)
call("find", FILE, "sample")
call("list", FILE)
call("show", FILE, "visible", status=1)
call("show", "--reveal", FILE, "--number", 1, "wrong", status=1)
call("show", FILE, "private-group/visible", status=1)
call("edit", "--title", "visible", FILE, "--number", 1)
other = WORK / "other"
other.write_bytes(seal(content(document(f"<Group><UUID>{identity(8)}</UUID>{second}</Group>"))))
merged = WORK / "merged"
merged.write_bytes(other.read_bytes())
out, _ = call("lost", "--all", FILE, other, merged, typed=b"pass\n" * 3, status=5)
check("lost uses the position for a protected standard key", "protected field 4" in out, True)
check("no standard name", "password at field" in out, False)
# Write a change to an editable entry (without nested history).
stream = Stream(b"i" * 64)
group = hidden("private-group", "Name")
body = string("Title", "visible") + field("demo-private-label", "sample")
entry = f"<Entry><UUID>{identity(1)}</UUID>{times(10)}{body}</Entry>"
xml = document(f"<Group><UUID>{identity(8)}</UUID><Group><UUID>{identity(7)}</UUID>{group}{entry}</Group></Group>")
FILE.write_bytes(seal(content(xml)))
call("edit", "--title", "changed", FILE, "--number", 1)
out, _ = call("show", "--history", FILE, "--number", 1)
check("both copies retain protection", out.count("(protected field 2): sample"), 2)
out, _ = call("show", "--history", "--reveal", FILE, "--number", 1, reveal=True)
check("both copies retain the key", out.count("demo-private-label"), 2)

# Repeated names carry their own marks. A protected standard key in
# history must not be identified by the warning about its disappearance.
stream = Stream(b"i" * 64)
body = string("Code", "one") + field("Code", "two")
past = field("Password", "private-earlier")
xml = document(f"<Group><UUID>{identity(8)}</UUID><Entry><UUID>{identity(1)}</UUID>{times(10)}{body}"
               f"<History><Entry><UUID>{identity(1)}</UUID>{times(3)}{past}</Entry></History></Entry></Group>")
FILE.write_bytes(seal(content(xml)))
out, _ = call("show", FILE, "--number", 1)
check("first occurrence is public", "  Code: one" in out, True)
check("only the second label is protected", "  (protected field 2): two" in out, True)
out, _ = call("lost", FILE, status=5)
check("earlier key in a warning", "protected field is now empty or absent" in out, True)
check("no standard label in the warning", "password is now empty" in out, False)

# A protected name can be read, but the writer cannot replace its value.
stream = Stream(b"i" * 64)
before = seal(content(document(f"<Group><Entry>{field('Title', 'one')}</Entry></Group>")))
FILE.write_bytes(before)
call("edit", FILE, "--number", 1, "--title", "one")
_, error = call("edit", FILE, "--number", 1, "--title", "changed", status=2)
check("protected name", "protected name" in error and "bug" not in error, True)
check("neither edit changed the entry", FILE.read_bytes() == before, True)

# A protected Key can name the same field, even for a would-be no-op.
for reverse in (False, True):
    stream = Stream(b"i" * 64)
    fields = [string("Title", "one"), field("Title", "two")]
    body = "".join(reversed(fields) if reverse else fields)
    before = seal(content(document(f"<Group><Entry>{body}</Entry></Group>")))
    for wanted in ("one", "changed"):
        FILE.write_bytes(before)
        _, error = call("edit", FILE, "--number", 1, "--title", wanted, status=2)
        check("ambiguous title", "two fields" in error, True)
        check("neither title changed", FILE.read_bytes() == before, True)

# A foreign setting must not decide whether the previous title survives.
xml = document(f"<Group><Entry>{string('Title', 'one')}</Entry></Group>")
for setting in ('<HistoryMaxItems xmlns="urn:kept">0</HistoryMaxItems>',
                '<MemoryProtection xmlns="urn:kept"><ProtectUserName>True</ProtectUserName></MemoryProtection>'):
    before = seal(content(xml.replace(b"</Meta>", setting.encode() + b"</Meta>")))
    FILE.write_bytes(before)
    _, error = call("edit", FILE, "--number", 1, "--title", "new", "--user-name", "me", status=2)
    check("foreign setting", "namespace" in error, True)
    check("history intact", FILE.read_bytes() == before, True)

foreign = xml.replace(b"</Meta>", b'<RecycleBinUUID xmlns="urn:kept"/></Meta>')
before = seal(content(foreign), minor=0)
FILE.write_bytes(before)
_, error = call("remove", FILE, "--number", 1, status=2)
check("foreign bin", "namespace" in error, True)
check("no bin created", FILE.read_bytes() == before, True)

# A missing Meta stops removal even when the entry has no history.
without_meta = xml.replace(b"<Meta><Generator>made up</Generator></Meta>", b"")
assert without_meta != xml
before = seal(content(without_meta), minor=0)
FILE.write_bytes(before)
_, error = call("remove", FILE, "--number", 1, status=2)
check("missing settings", "missing element" in error and "Meta" in error, True)
check("no change without settings", FILE.read_bytes() == before, True)

# A saved path that is now hidden must not pick another entry by title.
stream = Stream(b"i" * 64)
group = hidden("Work", "Name")
xml = document(f"<Group><Group>{group}<Entry>{string('Title', 'Mail')}</Entry></Group>"
               f"<Group><Name>Other</Name><Entry>{string('Title', 'Work/Mail')}</Entry></Group></Group>")
before = seal(content(xml))
FILE.write_bytes(before)
call("edit", "--title", "wrong", FILE, "Work/Mail", status=1)
check("no edit through an old path", FILE.read_bytes() == before, True)
call("show", FILE, "Other/Work/Mail")
call("show", FILE, "--number", 2)
call("show", FILE, "(protected)/Mail")
report("protected names")
