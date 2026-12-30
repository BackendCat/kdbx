"""Edits files, and compares each with what it has to be: the old tree of pykeepass, edited by hand. KeePassXC reads
them too.

Usage: edits.py
"""

import random
import shutil
from unittest.mock import patch

from checking import BUILT, WORK, check, dump, exported, opened, report, run, saved_by_keepassxc, skip
from model import Model, difference, text_of, time
from sealing import ARGON2D, CHACHA20, Stream, argon2_items, content, seal
from trees import moment, complete, document, everything, identity, string, times

NOW = 1_800_000_000
NEW_ID = bytes(range(16))


def written(edit):
    """The edit as the driver reads it."""
    def fields(those):
        return [name.encode().hex() + ("*" if is_protected else "=") + value.encode().hex() for name, value, is_protected in those]
    kind, *parts = edit
    if kind == "set":
        words = [parts[0], NOW, *fields(parts[1])]
    elif kind == "add":
        words = [parts[0], NEW_ID.hex(), NOW, *fields(parts[1])]
    elif kind == "move":
        words = [*parts, NOW]
    elif kind == "recycle":
        words = [parts[0], NEW_ID.hex(), NOW]
    elif kind == "rename":
        words = [parts[0], parts[1].encode().hex(), NOW]
    else:
        words = [parts[0], parts[1].encode().hex(), NEW_ID.hex(), NOW]
    return " ".join(str(word) for word in [kind, *words])


def edit(path, *edits):
    path.with_name(path.name + ".edits").write_text("".join(written(it) + "\n" for it in edits))
    return run(BUILT / "driver", "save", path, b"pass".hex(), "-")


def edited(name, payload, *edits, by_keepassxc=True, minor=1):
    path = WORK / "edited.kdbx"
    path.write_bytes(seal(payload, cipher=CHACHA20, items=argon2_items(ARGON2D), minor=minor))
    if not check_done(name, edit(path, *edits)):
        return None
    new_path = path.with_name(path.name + ".new")
    expected, found = Model(path, NOW, NEW_ID), Model(new_path)
    for kind, *parts in edits:
        getattr(expected, {"group": "add_group"}.get(kind, kind))(*parts)
    check(f"{name}: the tree", difference(text_of(found.tree), text_of(expected.tree)), None)
    check(f"{name}: the attachments", found.attached, expected.attached)
    if by_keepassxc and shutil.which("keepassxc-cli"):
        # KeePassXC can write what pykeepass made of the same edit, so it has to read both as the same.
        by_hand = WORK / "by-hand.kdbx"
        vault = opened(path)
        vault.kdbx.body.payload.xml = expected.tree
        vault.save(str(by_hand))
        check(f"{name}: KeePassXC", difference(exported(new_path, b"pass", None), exported(by_hand, b"pass", None)), None)
    return new_path


def check_done(name, result):
    check(f"{name}: done", result, (0, "", ""))
    return result[0] == 0


def refused(name, payload, error, *edits):
    path = WORK / "refused.kdbx"
    path.write_bytes(seal(payload, cipher=CHACHA20, items=argon2_items(ARGON2D)))
    new_path = path.with_name(path.name + ".new")
    new_path.unlink(missing_ok=True)
    check(name, edit(path, *edits), (1, f"error {error}\n", ""))
    check(f"{name}: no file", new_path.exists(), False)


def sealed_at(payload):
    path = WORK / "model.kdbx"
    path.write_bytes(seal(payload))
    return path


def made_up(**options):
    return content(complete(Stream(b"i" * 64), **options), [b"attached"])


# Entries of `complete`: 0 with the versions 1 and 2, 3 and 4 beside it, 5 in a deeper group, 6 in the bin.
# Its groups: 0 the root, 1 with 2 inside, 3 the bin.
def exported_lines():
    def lines(separator):
        xml = f"<Value>a{separator}b</Value>"
        with patch("checking.run", return_value=(0, xml, "")):
            return exported("example", b"pass", None)

    for character in ("\u0085", "\u2028", "\u2029"):
        check(f"export keeps U+{ord(character):04X}", lines(character) == lines("\n"), False)


def every_edit():
    new_values = [("Password", "нов & <ый>", True), ("Title", "T", False), ("Own", "", False), ("More", " x\n\ty ", False), ("Pin", "1", True)]
    edited("fields", made_up(), ("set", 0, new_values))
    edited("a first version", made_up(), ("set", 3, new_values))
    for separator in ("\u0085", "\u2028"):
        edited(f"line break {ascii(separator)}", made_up(), ("set", 3, [("Notes", "a\nb", False)]),
               ("set", 3, [("Notes", f"a{separator}b", False)]), by_keepassxc=False)
    edited("an empty history", made_up(), ("set", 4, new_values))
    edited("no field at all", made_up(), ("set", 0, []))
    edited("an absent empty field stays absent", made_up(), ("set", 3, [("URL", "", True), ("Title", "new", False)]))
    edited("three times", made_up(), *[("set", 0, [("Password", str(n), True)]) for n in range(3)])
    for most in (0, 1, 2, 3, -1):
        edited(f"{most} versions", made_up(max_items=most), ("set", 0, new_values), ("set", 0, new_values[:1]))
    for size in (0, 60, 90, 130, 200, 400, 600, 800, 1000, -1):
        edited(f"versions of {size} bytes", made_up(max_size=size), ("set", 0, new_values))
    for group in range(4):
        edited(f"an entry in group {group}", made_up(), ("add", group, new_values))
        for entry in (0, 3, 4, 5, 6):
            edited(f"entry {entry} to group {group}", made_up(), ("move", entry, group))
        edited(f"group {group} renamed", made_up(), ("rename", group, "Имя & <x>"))
        edited(f"a group in group {group}", made_up(), ("group", group, "Имя & <x>"))
    for entry in (0, 5):
        edited(f"entry {entry} moved in a file of version 4.0", made_up(), ("move", entry, 2), minor=0)
        edited(f"entry {entry} recycled in a file of version 4.0", made_up(has_bin=False), ("recycle", entry), minor=0)
    for entry in (0, 3, 4, 5):
        edited(f"entry {entry} recycled", made_up(), ("recycle", entry))
        edited(f"entry {entry} into a new bin", made_up(has_bin=False), ("recycle", entry))
    edited("several", made_up(), ("add", 1, new_values), ("recycle", 0), ("rename", 2, ""), ("set", 1, new_values), ("group", 0, "g"))


def clocks():
    def dated(tag, old):
        return f"<{tag}>{time(old)}</{tag}>".encode()

    def fixture(tag, old):
        whole = complete(Stream(b"i" * 64), has_bin=False)
        start = whole.index(f"<{tag}>".encode(), whole.index(b"<Root>") if tag == "LastModificationTime" else 0)
        end = whole.index(f"</{tag}>".encode(), start) + len(tag) + 3
        return content(whole[:start] + dated(tag, old) + whole[end:], [b"attached"])

    edited("a rename after a clock rollback", fixture("LastModificationTime", NOW + 10), ("rename", 0, "Home"))
    edited("a bin after a clock rollback", fixture("RecycleBinChanged", NOW + 20), ("recycle", 3))
    edited("an edit and two moves in one second", made_up(), ("set", 3, [("Title", "new", False)]),
           ("move", 3, 0), ("recycle", 3))

    last = 2**64 - 1 - 62_135_596_800
    def history(old):
        whole = complete(Stream(b"i" * 64), max_items=1)
        start = whole.index(b"<History>")
        first = b"<LastModificationTime>" + moment(1).encode() + b"</LastModificationTime>"
        return content(whole[:start] + whole[start:].replace(first, dated("LastModificationTime", old), 1), [b"attached"])

    change = ("set", 0, [("Title", "new", False)])
    for operation in [change, ("move", 0, 1), ("recycle", 0)]:
        edited("future time in the first version", history(NOW + 50), operation)
        edited("last second in history", history(last), operation, by_keepassxc=False)
    edited("a different entry has a future version", history(NOW + 50), ("set", 3, change[2]))
    for tag, operation in [("LastModificationTime", ("rename", 0, "Home")), ("RecycleBinChanged", ("recycle", 3))]:
        refused(f"last second of {tag}", fixture(tag, last), "unwritable", operation)
    for tag, operation in [("LastModificationTime", ("set", 0, [("Title", "new", False)])), ("LocationChanged", ("move", 0, 0))]:
        def entry_at(old):
            entry = f"<Entry><Times>{dated(tag, old).decode()}</Times></Entry>"
            return content(document(f"<Group><UUID>{identity(10)}</UUID>{entry}</Group>"), [])
        edited(f"future {tag}", entry_at(NOW + 50), operation, by_keepassxc=False)
        edited(f"before 1970 {tag}", entry_at(-1), operation, by_keepassxc=False)
        refused(f"last second of {tag}", entry_at(last), "unwritable", operation)


def every_refusal():
    refused("no such entry", made_up(), "not-there", ("set", 7, []))
    refused("an earlier version changed", made_up(), "not-there", ("set", 1, []))
    refused("an earlier version moved", made_up(), "not-there", ("move", 1, 0))
    refused("an earlier version recycled", made_up(), "not-there", ("recycle", 1))
    refused("an earlier version into a new bin", made_up(has_bin=False), "not-there", ("recycle", 1))
    refused("no such group", made_up(), "not-there", ("add", 4, []))
    refused("a move to no group", made_up(), "not-there", ("move", 0, 4))
    refused("no such group to rename", made_up(), "not-there", ("rename", 4, "x"))
    refused("already in the bin", made_up(), "unsupported-in-bin", ("recycle", 6))
    refused("no bin wanted", made_up(has_bin=False, wants_bin=False), "unsupported-no-bin", ("recycle", 0))
    for character in "\x00\x01\x1b\ufffe":
        refused(f"the character {ord(character)}", made_up(), "character", ("set", 0, [("Password", character, True)]))
    as_text = f"<Group><Name>g</Name><Entry><Times><LastModificationTime>2020-01-01T00:00:00Z</LastModificationTime></Times>{string('Title', 't')}</Entry></Group>"
    refused("a time as text with no fields", content(document(as_text), []), "unsupported-text-time", ("set", 0, []))
    refused("a time as text", content(document(as_text), []), "unsupported-text-time", ("set", 0, [("Title", "changed", False)]))


def encodings():
    """What is not in UTF-8 is not read, since its texts would be shown wrongly. US-ASCII is read, and not changed."""
    def declared(declaration):
        document = complete(Stream(b"i" * 64))
        start = document.index(b"?>") + 2
        assert document.startswith(b"<?xml ")
        return content(declaration + document[start:], [b"attached"])

    every = [("add", 0, []), ("set", 0, []), ("move", 0, 1), ("recycle", 0), ("rename", 0, "x"), ("group", 0, "x")]
    for quote in "'", '"':
        for name in "utf-8", "UTF-8", "Utf8":
            payload = declared(f"<?xml version={quote}1.0{quote} encoding={quote}{name}{quote}?>".encode())
            edited(f"declared as {quote}{name}{quote}", payload, *every[:1])
        for name in "ISO-8859-1", "windows-1252", "utf-16", "UTF-7", "", "latin1":
            payload = declared(f"<?xml version={quote}1.0{quote} encoding = {quote}{name}{quote} standalone='yes' ?>".encode())
            refused(f"declared as {quote}{name}{quote}", payload, "unsupported-encoding", *every[:1])
        for name in "US-ASCII", "us-ascii", "ascii":
            payload = declared(f"<?xml version={quote}1.0{quote} encoding={quote}{name}{quote}?>".encode())
            path = WORK / "ascii.kdbx"
            path.write_bytes(seal(payload))
            check(f"declared as {quote}{name}{quote}: read", dump(path)[0], 0)
            for edit in every:
                refused(f"declared as {quote}{name}{quote}: {edit[0]}", payload, "unsupported-encoding", edit)
    edited("nothing declared", declared(b""), *every[:1])
    edited("no encoding declared", declared(b"<?xml version='1.0'?>"), *every[:1])
    edited("another instruction", declared(b"<?xml-style encoding='latin1'?>"), *every[:1])
    for name, declaration in [
        ("two encodings", b"<?xml version='1.0' encoding='utf-8' encoding='latin1'?>"),
        ("no quotes", b"<?xml version='1.0' encoding=latin1?>"),
        ("an attribute of another name", b"<?xml version='1.0' ENCODING='latin1'?>"),
    ]:
        refused(name, declared(declaration), "damaged-document", *every[:1])


def namespaces():
    """A prefix means what an element around it says, so nothing that has one goes elsewhere."""
    whole = complete(Stream(b"i" * 64))
    top, group = b"<KeePassFile>", b"<Group><UUID>" + identity(20).encode()
    assert whole.count(top) == 1 and whole.count(group) == 1
    at_top = [(it, whole.replace(top, top[:-1] + it + b">")) for it in (b' xmlns="urn:kept"', b" xmlns:kept='urn:kept'")]
    every = [("set", 0, []), ("add", 1, []), ("move", 0, 1), ("recycle", 0), ("rename", 1, "x"), ("group", 1, "x")]
    for declaration, document in at_top:
        for edit in every:
            refused(f"{declaration} at the top: {edit[0]}", content(document, [b"attached"]), "unsupported-namespace", edit)

    limit = whole.replace(b"<HistoryMaxItems>", b'<HistoryMaxItems xmlns="urn:kept">')
    refused("a foreign history limit", content(limit, [b"attached"]), "unsupported-namespace",
            ("set", 0, [("Title", "new", False)]))

    for group_id in (10, 30):
        start = b"<Group><UUID>" + identity(group_id).encode()
        foreign = whole.replace(start, start.replace(b"<UUID>", b'<UUID xmlns="urn:kept">'))
        assert foreign != whole
        refused(f"a foreign UUID in group {group_id}", content(foreign, [b"attached"]), "unsupported-namespace",
                ("recycle", 0))

    # There is another Name in a custom icon before the first group.
    for start, edit in [(b"<Name>Root", ("rename", 0, "new")), (b"<Times>", ("rename", 0, "new")),
                        (b"<RecycleBinUUID>", ("recycle", 0))]:
        foreign = whole.replace(start, start.replace(b">", b' xmlns="urn:kept">'), 1)
        assert foreign != whole
        refused(f"a foreign {start}", content(foreign, [b"attached"]), "unsupported-namespace", edit)

    in_group = content(whole.replace(group, group.replace(b"<Group>", b'<Group xmlns:kept="urn:kept">')), [b"attached"])
    model = Model(sealed_at(in_group))
    inside = next(i for i, it in enumerate(model.entries()) if it.getparent() is model.group(1))
    for edit in [("set", inside, []), ("add", 1, []), ("move", inside, 0), ("move", 0, 1), ("recycle", inside), ("rename", 1, "x"), ("group", 1, "x")]:
        refused(f"a namespace of a group: {edit}", in_group, "unsupported-namespace", edit)
    edited("a namespace of another group", in_group, ("set", 0, [("Title", "x", False)]), ("add", 0, []))

    for name, odd in [("a prefixed element", b"<kept:Odd/>"), ("a prefixed attribute", b"<Odd kept:is='1'/>"), ("a declaration inside", b"<Odd xmlns='urn:kept'/>")]:
        document = whole.replace(b"<Entry>", b"<Entry>" + odd, 1)
        for edit in [("set", 0, []), ("move", 0, 1), ("recycle", 0)]:
            refused(f"{name}: {edit[0]}", content(document, [b"attached"]), "unsupported-namespace", edit)
        if b"kept:" not in odd:
            edited(f"{name}, beside the edit", content(document, [b"attached"]), ("add", 0, []))
    spaced = whole.replace(b"<Entry>", b"<Entry><Odd xml:space='preserve'> </Odd>", 1)
    edited("the prefix of XML itself", content(spaced, [b"attached"]), ("set", 0, [("Title", "x", False)]), ("move", 0, 1))


def two_fields_of_one_name():
    whole = complete(Stream(b"i" * 64))
    twice = whole.replace(b"<Entry>", b"<Entry>" + string("Same", "1").encode() + string("Same", "2").encode(), 1)
    payload = content(twice, [b"attached"])
    refused("one of two fields of a name", payload, "unsupported-two-fields", ("set", 0, [("Same", "x", False)]))
    refused("the first of two matches", payload, "unsupported-two-fields", ("set", 0, [("Same", "1", False)]))
    edited("beside two fields of a name", payload, ("set", 0, [("Title", "x", False)]), by_keepassxc=False)


def bare_elements():
    """Elements that are missing or empty. KeePassXC would fill them in, so it is not asked."""
    bare = "<Group><Entry><UUID/></Entry><Entry><String><Key>Title</Key><Value/></String><String><Key>P</Key><Value Protected='True'/></String><History/></Entry></Group>"
    def one(name, *edits):
        edited(f"bare: {name}", content(document(bare), []), *edits, by_keepassxc=False)
    one("a field where there is none", ("set", 0, [("Title", "t", False)]))
    one("empty values", ("set", 1, [("Title", "t", False), ("P", "p", False)]))
    one("a name", ("rename", 0, "n"))
    edited("bare: a bin", content(document(bare), []), ("recycle", 1), by_keepassxc=False, minor=0)
    for meta in (b"<Meta/>", b"<Meta extra='keep' />"):
        xml = document(bare).replace(b"<Meta><Generator>made up</Generator></Meta>", meta)
        edited(f"bare: bin with {meta}", content(xml, []), ("recycle", 1), by_keepassxc=False, minor=0)
    # The entry can't say where it was, as its group has no id.
    refused("bare: from a group with no id", content(document(bare), []), "damaged-document", ("recycle", 1))


def known_names_elsewhere():
    """Elements that nobody knows, with the names of some that an edit writes into. They all stay."""
    odd = "<Odd><Entry><History><Entry><String><Key>Title</Key><Value>x</Value></String></Entry></History></Entry><Name>n</Name><Value/></Odd>"
    entry = f"<Entry>{odd}{string('Title', 't')}<Times><LastModificationTime/></Times><History>{odd}<Entry>{string('Title', 'old')}</Entry></History></Entry>"
    payload = content(document(f"<Group>{odd}<Name>g</Name>{entry}</Group>{odd}"), [])
    for name, one in [("set", ("set", 0, [("Title", "new", False)])), ("rename", ("rename", 0, "h")), ("move", ("move", 0, 0))]:
        edited(f"known names elsewhere: {name}", payload, one, by_keepassxc=False, minor=0)


def groups_first():
    """The layout of files by KeeWeb, made up by hand: groups stand before entries, and what is not set is an empty element."""
    def entry(number, title, versions=""):
        return (f"<Entry><UUID>{identity(number)}</UUID><IconID>0</IconID><ForegroundColor/><BackgroundColor/><OverrideURL/><Tags/>{times(number)}"
                f"{string('Title', title)}{string('Password', 'p')}<AutoType><Enabled>True</Enabled><DataTransferObfuscation>0</DataTransferObfuscation></AutoType>"
                f"<History>{versions}</History></Entry>")
    def group(number, name, inside):
        return (f"<Group><UUID>{identity(number)}</UUID><Name>{name}</Name><Notes/><IconID>49</IconID>{times(number)}<IsExpanded>True</IsExpanded>"
                f"<DefaultAutoTypeSequence/><EnableAutoType>null</EnableAutoType><EnableSearching>null</EnableSearching>"
                f"<LastTopVisibleEntry>{identity(0)}</LastTopVisibleEntry>{inside}</Group>")
    inside = group(20, "Inner", group(21, "Deep", "") + entry(1, "one", entry(1, "old").replace("<History></History>", "")))
    whole = document(group(10, "Outer", inside + group(30, "Bin", "") + entry(2, "two")))
    settings = f"<DatabaseName/><Color/><RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>{identity(30)}</RecycleBinUUID><EntryTemplatesGroup/>"
    # KeePassXC writes the time of now for those that are missing.
    for name in "DatabaseName", "DatabaseDescription", "DefaultUserName", "MasterKey", "RecycleBin", "EntryTemplatesGroup", "Settings":
        settings += f"<{name}Changed>{moment(1)}</{name}Changed>"
    payload = content(whole.replace(b"</Meta>", settings.encode() + b"</Meta>"), [])
    change = [("Title", "new", False), ("URL", "u", False)]
    for name, one in [("set", ("set", 0, change)), ("add", ("add", 1, change)), ("add to an empty group", ("add", 2, change)),
                      ("move out", ("move", 0, 0)), ("move in", ("move", 2, 2)), ("recycle", ("recycle", 0)), ("rename", ("rename", 1, "x")),
                      ("group", ("group", 0, "x"))]:
        edited(f"groups before entries: {name}", payload, one)


def limits_of_keepassxc():
    """KeePassXC 2.8 edits the same file, and has to keep the same earlier versions. 2.7 counts custom data in another
    way."""
    if not shutil.which("keepassxc-cli"):
        return
    version = run("keepassxc-cli", "--version")[1].split()[-1]
    if not version.startswith("2.8."):
        skip("the limits are those of KeePassXC 2.8", f"this is {version}")
        return
    # A joiner of words is no white space, though it looks like some.
    more = ("<Tags>b; a,b,,\tc </Tags>", "<Tags/>", "<Tags>\u00a0t\u3000;\u2028u\u0085,\u00a0,a\u2003b,\u200bv\u2060</Tags>",
            string("Password", "old") + "<Tags>red;blue</Tags><Tags>cyan</Tags>",
            "<AutoType><Association><Window>w*</Window><KeystrokeSequence>{USERNAME}Ё</KeystrokeSequence></Association></AutoType>",
            "<CustomData><Item><Key>k</Key><Value>я</Value></Item><Item><Key>_LAST_MODIFIED</Key><Value>Sat Jan 1 00:00:00 2028 GMT</Value></Item></CustomData>",
            string("Own", "x" * 40), string("Notes", "é"), "<OverrideURL>https://example.org</OverrideURL><Tags>t</Tags>")
    def entry(title, inside, versions=""):
        return f"<Entry><UUID>{identity(1)}</UUID>{times(1)}{string('Title', title)}{inside}{versions}</Entry>"
    def kept(path):
        return [it.findtext("String[Key='Title']/Value") for it in Model(path).entry(0).findall("History/Entry")]
    for number, one in enumerate(more):
        versions = "".join(entry(f"v{n}", it) for n, it in enumerate([one, *more[:2]]))
        inside = entry("now", one, f"<History>{versions}</History>")
        def payload(most, size):
            limits = f"<HistoryMaxItems>{most}</HistoryMaxItems><HistoryMaxSize>{size}</HistoryMaxSize>"
            whole = document(f"<Group><UUID>{identity(10)}</UUID><Name>Root</Name>{inside}</Group>")
            return content(whole.replace(b"</Meta>", limits.encode() + b"</Meta>"), [b"attached"])
        model = Model(sealed_at(payload(-1, -1)))
        own = model.entry(0)
        sizes = [model.size(it) for it in [*own.findall("History/Entry"), own]]
        cases = {(-1, sum(sizes[n:]) - less) for n in range(4) for less in (0, 1)} | {(most, -1) for most in range(5)} | {(2, sizes[3]), (-1, -1)}
        for most, size in sorted(cases):
            path = edited(f"limits of kind {number}: {most} and {size}", payload(most, size), ("set", 0, [("Title", "new", False)]), by_keepassxc=False)
            other = WORK / "by-keepassxc.kdbx"
            other.write_bytes(path.with_name("edited.kdbx").read_bytes())
            check(f"limits of kind {number}: {most} and {size}: KeePassXC edits",
                  saved_by_keepassxc("edit", "-t", "new", other, "now", typed=b"pass\n")[0], 0)
            check(f"limits of kind {number}: {most} and {size}: as KeePassXC", kept(path), kept(other))


def zero_bin():
    """The zero setting means no bin, even if one group has a zero ID."""
    whole = complete(Stream(b"i" * 64))
    xml = whole.replace(identity(30).encode(), identity(0).encode())
    edited("a zero bin setting and group", content(xml, [b"attached"]), ("recycle", 0), by_keepassxc=False)


def settings():
    """What a file says about itself is read as text and in one way only."""
    whole = complete(Stream(b"i" * 64))
    def with_setting(name, new):
        start, end = whole.index(f"<{name}>".encode()), whole.index(f"</{name}>".encode()) + len(name) + 3
        return content(whole[:start] + new.encode() + whole[end:], [b"attached"])
    change, removal = ("set", 0, [("Title", "x", False)]), ("recycle", 0)
    for name in "HistoryMaxItems", "HistoryMaxSize":
        error = f"unsupported-setting-{name}"
        for text in "", "- 1", "+-1", "1.0", "0x1", "-", "-2", "-7", "9223372036854775808", "one", "\u00a01", "<x/>":
            refused(f"{name} of {text!r}", with_setting(name, f"<{name}>{text}</{name}>"), error, change)
        refused(f"two of {name}", with_setting(name, f"<{name}>1</{name}>" * 2), error, change)
        for text in "&#x31;", "+1", " 1", "1 ", "\n1\t", "01", "-1", " -1", "-0":
            edited(f"{name} of {text!r}", with_setting(name, f"<{name}>{text}</{name}>"), change, by_keepassxc=False)
        edited(f"no {name}", with_setting(name, ""), change, by_keepassxc=False)
    name = "RecycleBinEnabled"
    for text in "1", "yes", "null", " True ", "True\n":
        refused(f"{name} of {text!r}", with_setting(name, f"<{name}>{text}</{name}>"), f"unsupported-setting-{name}", removal)
    refused(f"two of {name}", with_setting(name, f"<{name}>True</{name}>" * 2), f"unsupported-setting-{name}", removal)
    for text in "true", "TRUE", "tRuE":
        edited(f"{name} of {text!r}", with_setting(name, f"<{name}>{text}</{name}>"), removal, by_keepassxc=False)
    refused(f"{name} with an element", with_setting(name, f"<{name}><x/></{name}>"), f"unsupported-setting-{name}", removal)
    for text in "", "false", "FALSE":
        refused(f"{name} of {text!r}", with_setting(name, f"<{name}>{text}</{name}>"), "unsupported-no-bin", removal)
    edited("RecycleBinEnabled as a reference", with_setting("RecycleBinEnabled", "<RecycleBinEnabled>Tru&#101;</RecycleBinEnabled>"), removal, by_keepassxc=False)
    refused("no bin by a reference", with_setting("RecycleBinEnabled", "<RecycleBinEnabled>F&#97;lse</RecycleBinEnabled>"), "unsupported-no-bin", removal)
    bin_id = identity(30)
    as_reference = f"&#{ord(bin_id[0])};{bin_id[1:]}"
    edited("the bin by a reference", with_setting("RecycleBinUUID", f"<RecycleBinUUID>{as_reference}</RecycleBinUUID>"), removal, by_keepassxc=False)
    refused("two of RecycleBinUUID", with_setting("RecycleBinUUID", f"<RecycleBinUUID>{bin_id}</RecycleBinUUID>" * 2), "damaged-document", removal)
    twice = whole.replace(f"<UUID>{identity(21)}</UUID>".encode(), f"<UUID>{bin_id}</UUID>".encode())
    refused("two groups with the bin's id", content(twice, [b"attached"]), "damaged-document", removal)

    def with_ids(setting, group):
        return content(whole.replace(f"<RecycleBinUUID>{bin_id}<".encode(), f"<RecycleBinUUID>{setting}<".encode())
                       .replace(f"<UUID>{bin_id}<".encode(), f"<UUID>{group}<".encode()), [b"attached"])
    for text in f" {bin_id}", f"{bin_id}\n", f"{bin_id[:10]}\r\n\t{bin_id[10:]}", f"&#32;{bin_id}", " ".join(bin_id):
        edited(f"the bin's group is {text!r}", with_ids(bin_id, text), removal)
        edited(f"the bin's setting is {text!r}", with_ids(text, bin_id), removal)
    # KeePassXC reads the first four of these as the bin's id too.
    for text in f"-{bin_id}", bin_id.rstrip("="), bin_id[:21] + "h==", f"\u00a0{bin_id}", bin_id[4:], bin_id + bin_id, "?", " ", "<x/>":
        refused(f"the bin's group is {text!r}", with_ids(bin_id, text), "unsupported-group-id-3", removal)
        refused(f"the bin's setting is {text!r}", with_ids(text, bin_id), "unsupported-setting-RecycleBinUUID", removal)
    refused("the bin's group has an empty id", with_ids(bin_id, ""), "unsupported-group-id-3", removal)
    other = identity(21)
    unread = whole.replace(f"<UUID>{other}<".encode(), b"<UUID>?<")
    refused("another group with an id that can't be read", content(unread, [b"attached"]), "unsupported-group-id-2", removal)


def random_edits():
    rng = random.Random(4)
    words = ["", "a", "Ёлка & <хвост>", "x" * 3000, "🔑", "]]>", "a\nb"]
    for number in range(150):
        payload = everything(rng)
        path = WORK / "random.kdbx"
        path.write_bytes(seal(payload, items=argon2_items(ARGON2D)))
        lines = dump(path)[1].splitlines()
        entries = [line.split() for line in lines if line.startswith("entry")]
        current = [index for index, words_of in enumerate(entries) if words_of[2] == "-"]
        has_deep = {int(words_of[2]) for words_of in entries if words_of[2] != "-"
                    and entries[int(words_of[2])][2] != "-"}
        deep_owners = {int(entries[version][2]) for version in has_deep}
        groups = sum(line.startswith("group") for line in lines)
        fields = [(rng.choice(["Title", "Password", "n0", "new"]) + str(n), rng.choice(words), rng.random() < 0.5) for n in range(2)]
        fields.append(("Password", rng.choice(words), True))
        edits = [("add", rng.randrange(groups), fields), ("rename", rng.randrange(groups), rng.choice(words)),
                 ("group", rng.randrange(groups), rng.choice(words))]
        usable = [index for index in current if index not in deep_owners]
        if usable:
            edits += [("set", rng.choice(usable), fields), ("move", rng.choice(usable), rng.randrange(groups))]
        edited(f"random {number}", payload, rng.choice(edits), by_keepassxc=False)
        if deep_owners:
            refused(f"random {number}: a version of a version", payload, "not-there", ("set", min(deep_owners), fields))


if not shutil.which("keepassxc-cli"):
    skip("KeePassXC reads what is edited", "keepassxc-cli is not here")
exported_lines()
every_edit()
clocks()
every_refusal()
encodings()
namespaces()
two_fields_of_one_name()
bare_elements()
known_names_elsewhere()
groups_first()
limits_of_keepassxc()
zero_bin()
settings()
random_edits()
report("edits")
