"""Edits files, and compares each with what it has to be: the old tree of pykeepass, edited here by hand. KeePassXC reads
them too.

Usage: edits.py
"""

import base64
import copy
import random
import re
import shutil

from checking import BUILT, WORK, check, dump, exported, opened, report, run, skip
from lxml import etree
from sealing import ARGON2D, CHACHA20, Stream, argon2_items, content, seal
from trees import complete, document, everything, identity, string, times

NOW = 1_800_000_000
NEW_ID = bytes(range(16))
TIMES = ["LastModificationTime", "CreationTime", "LastAccessTime", "ExpiryTime"]


def time(now):
    return base64.b64encode((now + 62_135_596_800).to_bytes(8, "little")).decode()


def add(parent, name, text=None, **attributes):
    child = etree.SubElement(parent, name, attributes)
    child.text = text
    return child


def add_times(parent):
    times = add(parent, "Times")
    for name in TIMES:
        add(times, name, time(NOW))
    add(times, "Expires", "False")
    add(times, "UsageCount", "0")
    add(times, "LocationChanged", time(NOW))


def add_field(parent, name, value, is_protected):
    field = etree.Element("String")
    add(field, "Key", name)
    add(field, "Value", value, **({"Protected": "True"} if is_protected else {}))
    others = parent.findall("String")
    if others:
        others[-1].addnext(field)
    elif parent.find("History") is not None:
        parent.find("History").addprevious(field)
    else:
        parent.append(field)


class Model:
    """The tree of a file, on which each edit is made by hand."""

    def __init__(self, path):
        vault = opened(path)
        # The version 4.0 or 4.1 stands behind the signature.
        self.minor = path.read_bytes()[8]
        self.attached = [bytes(binary.data) for binary in vault.kdbx.body.payload.inner_header.get("binary", [])]
        self.tree = vault.tree
        self.meta = self.tree.find("Meta")

    def entries(self):
        return [it for it in self.tree.find("Root").iter("Entry") if next(it.iterancestors("Odd"), None) is None]

    def entry(self, index):
        return self.entries()[index]

    def group(self, index):
        return list(self.tree.find("Root").iter("Group"))[index]

    def limit(self, name, usual):
        number = int(self.meta.findtext(name, usual))
        return float("inf") if number < 0 else number

    def size(self, version):
        """As KeePassXC 2.7 counts it."""
        def length(text):
            return len((text or "").encode())
        usual = ["Title", "UserName", "Password", "URL", "Notes"]
        size = sum(map(length, usual))
        for field in version.findall("String"):
            name = field.findtext("Key")
            size += length(field.findtext("Value")) + (0 if name in usual else length(name))
        files = {file.findtext("Key"): int(file.find("Value").get("Ref")) for file in version.findall("Binary")}
        size += sum(length(name) + len(self.attached[number]) for name, number in files.items())
        for tags in version.findall("Tags"):
            size += sum(map(length, {tag.strip() for tag in re.split("[;,\t]", tags.text or "")}))
        for association in version.findall("AutoType/Association"):
            size += length(association.findtext("Window")) + length(association.findtext("KeystrokeSequence"))
        items = {item.findtext("Key"): item.findtext("Value") for item in version.findall("CustomData/Item")}
        items.pop("_LAST_MODIFIED", None)
        if items:
            size += 42 + sum(length(key) + length(value) for key, value in items.items())
        return size

    def set(self, index, fields):
        entry = self.entry(index)
        version = copy.deepcopy(entry)
        version.tail = None
        for history in version.findall("History"):
            version.remove(history)
        history = entry.find("History")
        versions = ([] if history is None else history.findall("Entry")) + [version]
        most, size = self.limit("HistoryMaxItems", 10), self.limit("HistoryMaxSize", 6291456)
        kept = list(versions)
        while kept and (len(kept) > most or sum(map(self.size, kept)) > size):
            kept.pop(0)
        for old in versions[:len(versions) - len(kept)]:
            if old is not version:
                history.remove(old)
        if kept:
            (add(entry, "History") if history is None else history).append(version)
        for name, value, is_protected in fields:
            own = [field for field in entry.findall("String") if field.findtext("Key") == name]
            if own:
                own[0].find("Value").text = value
                if is_protected:
                    own[0].find("Value").set("Protected", "True")
            else:
                add_field(entry, name, value, is_protected)
        self.touch(entry, "LastModificationTime", "LastAccessTime")

    def put_leaf(self, parent, name, text):
        """A new one stands before the history if there is one."""
        leaf = parent.find(name)
        if leaf is None:
            leaf = add(parent, name)
            if parent.find("History") is not None:
                parent.find("History").addprevious(leaf)
        leaf.text = text
        return leaf

    def touch(self, entry, *names):
        times = entry.find("Times")
        if times is None:
            times = self.put_leaf(entry, "Times", None)
        for name in names:
            self.put_leaf(times, name, time(NOW))

    def put(self, entry, group):
        others, inner = group.findall("Entry"), group.findall("Group")
        if others:
            others[-1].addnext(entry)
        elif inner:
            inner[0].addprevious(entry)
        else:
            group.append(entry)

    def add(self, index, fields):
        entry = etree.Element("Entry")
        add(entry, "UUID", base64.b64encode(NEW_ID).decode())
        add(entry, "IconID", "0")
        add_times(entry)
        for name, value, is_protected in fields:
            field = add(entry, "String")
            add(field, "Key", name)
            add(field, "Value", value, **({"Protected": "True"} if is_protected else {}))
        self.put(entry, self.group(index))

    def move(self, index, group):
        entry, group = self.entry(index), self.group(group)
        if self.minor:
            self.put_leaf(entry, "PreviousParentGroup", entry.getparent().findtext("UUID"))
        self.touch(entry, "LastModificationTime", "LastAccessTime", "LocationChanged")
        entry.getparent().remove(entry)
        self.put(entry, group)

    def add_group(self, parent, name, icon="48"):
        group = add(self.group(parent), "Group")
        add(group, "UUID", base64.b64encode(NEW_ID).decode())
        add(group, "Name", name)
        add(group, "IconID", icon)
        add_times(group)
        add(group, "IsExpanded", "True")

    def rename(self, index, name):
        group = self.group(index)
        (add(group, "Name") if group.find("Name") is None else group.find("Name")).text = name

    def recycle(self, index):
        entry = self.entry(index)
        wanted = self.meta.findtext("RecycleBinUUID")
        found = [number for number, group in enumerate(self.tree.find("Root").iter("Group")) if wanted and group.findtext("UUID") == wanted]
        if not found:
            self.add_group(0, "Recycle Bin", "43")
            for name, text in [("RecycleBinUUID", base64.b64encode(NEW_ID).decode()), ("RecycleBinChanged", time(NOW))]:
                old = self.meta.find(name)
                (add(self.meta, name) if old is None else old).text = text
            found = [number for number, group in enumerate(self.tree.find("Root").iter("Group"))
                     if group.findtext("UUID") == base64.b64encode(NEW_ID).decode()]
        index = self.entries().index(entry)
        self.move(index, found[0])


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
        words = [parts[0], parts[1].encode().hex()]
    else:
        words = [parts[0], parts[1].encode().hex(), NEW_ID.hex(), NOW]
    return " ".join(str(word) for word in [kind, *words])


def text_of(tree):
    """An element without a text and one with an empty text are the same."""
    for element in tree.iter():
        if element.text == "":
            element.text = None
    return etree.tostring(tree, method="c14n").decode().replace("><", ">\n<").splitlines()


def difference(found, expected):
    if found == expected:
        return None
    apart = next((place for place, pair in enumerate(zip(found, expected)) if pair[0] != pair[1]), min(len(found), len(expected)))
    return found[apart - 2:apart + 3], expected[apart - 2:apart + 3]


def edit(path, *edits):
    path.with_name(path.name + ".edits").write_text("".join(written(it) + "\n" for it in edits))
    return run(BUILT / "driver", "save", path, b"pass".hex(), "-")


def edited(name, payload, *edits, by_keepassxc=True, minor=1):
    path = WORK / "edited.kdbx"
    path.write_bytes(seal(payload, cipher=CHACHA20, items=argon2_items(ARGON2D), minor=minor))
    if not check_done(name, edit(path, *edits)):
        return None
    new_path = path.with_name(path.name + ".new")
    expected, found = Model(path), Model(new_path)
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
def every_edit():
    new_values = [("Password", "нов & <ый>", True), ("Title", "T", False), ("Own", "", False), ("More", " x\n\ty ", False), ("Pin", "1", True)]
    edited("fields", made_up(), ("set", 0, new_values))
    edited("a first version", made_up(), ("set", 3, new_values))
    edited("an empty history", made_up(), ("set", 4, new_values))
    edited("no field at all", made_up(), ("set", 0, []))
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


def every_refusal():
    refused("no such entry", made_up(), "not-there", ("set", 7, []))
    refused("an earlier version changed", made_up(), "not-there", ("set", 1, []))
    refused("an earlier version moved", made_up(), "not-there", ("move", 1, 0))
    refused("no such group", made_up(), "not-there", ("add", 4, []))
    refused("a move to no group", made_up(), "not-there", ("move", 0, 4))
    refused("no such group to rename", made_up(), "not-there", ("rename", 4, "x"))
    refused("already in the bin", made_up(), "unsupported-deletion", ("recycle", 6))
    refused("no bin wanted", made_up(has_bin=False, wants_bin=False), "unsupported-deletion", ("recycle", 0))
    for character in "\x00\x01\x1b\ufffe":
        refused(f"the character {ord(character)}", made_up(), "character", ("set", 0, [("Password", character, True)]))
    as_text = f"<Group><Name>g</Name><Entry><Times><LastModificationTime>2020-01-01T00:00:00Z</LastModificationTime></Times>{string('Title', 't')}</Entry></Group>"
    refused("a time as text", content(document(as_text), []), "unsupported-text-time", ("set", 0, []))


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
    # The entry can't say where it was, as its group has no id.
    refused("bare: from a group with no id", content(document(bare), []), "damaged-document", ("recycle", 1))


def known_names_elsewhere():
    """Elements that nobody knows, with the names of some that an edit writes into. They all stay."""
    odd = "<Odd><Entry><History><Entry><String><Key>Title</Key><Value>x</Value></String></Entry></History></Entry><Name>n</Name><Value/></Odd>"
    entry = f"<Entry>{odd}{string('Title', 't')}<Times><LastModificationTime/></Times><History>{odd}<Entry>{string('Title', 'old')}</Entry></History></Entry>"
    payload = content(document(f"<Group>{odd}<Name>g</Name>{entry}</Group>{odd}"), [])
    for name, one in [("set", ("set", 0, [("Title", "new", False)])), ("rename", ("rename", 0, "h")), ("move", ("move", 0, 0))]:
        edited(f"known names elsewhere: {name}", payload, one, by_keepassxc=False, minor=0)


def limits_of_keepassxc():
    """KeePassXC edits the same file, and has to keep the same earlier versions."""
    if not shutil.which("keepassxc-cli"):
        return
    more = ("<Tags>b; a,b,,\tc </Tags>", "<Tags/>",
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
                  run("keepassxc-cli", "edit", "-t", "new", other, "now", typed=b"pass\n")[0], 0)
            check(f"limits of kind {number}: {most} and {size}: as KeePassXC", kept(path), kept(other))


def settings():
    """What a file says about itself is read as text and in one way only."""
    whole = complete(Stream(b"i" * 64))
    def with_setting(name, new):
        start, end = whole.index(f"<{name}>".encode()), whole.index(f"</{name}>".encode()) + len(name) + 3
        return content(whole[:start] + new.encode() + whole[end:], [b"attached"])
    change, removal = ("set", 0, [("Title", "x", False)]), ("recycle", 0)
    for name, one in [("HistoryMaxItems", change), ("HistoryMaxSize", change)]:
        for text in "", "+1", " 1", "1.0", "0x1", "-", "9223372036854775808", "one", "<x/>":
            refused(f"{name} of {text!r}", with_setting(name, f"<{name}>{text}</{name}>"), "damaged-document", one)
        refused(f"two of {name}", with_setting(name, f"<{name}>1</{name}>" * 2), "damaged-document", one)
        edited(f"{name} as a reference", with_setting(name, f"<{name}>&#x31;</{name}>"), one, by_keepassxc=False)
        edited(f"any negative {name}", with_setting(name, f"<{name}>-7</{name}>"), one, by_keepassxc=False)
        edited(f"no {name}", with_setting(name, ""), one, by_keepassxc=False)
    for text in "true", "1", "", "TRUE", "yes":
        refused(f"RecycleBinEnabled of {text!r}", with_setting("RecycleBinEnabled", f"<RecycleBinEnabled>{text}</RecycleBinEnabled>"), "damaged-document", removal)
    refused("two of RecycleBinEnabled", with_setting("RecycleBinEnabled", "<RecycleBinEnabled>True</RecycleBinEnabled>" * 2), "damaged-document", removal)
    edited("RecycleBinEnabled as a reference", with_setting("RecycleBinEnabled", "<RecycleBinEnabled>Tru&#101;</RecycleBinEnabled>"), removal, by_keepassxc=False)
    refused("no bin by a reference", with_setting("RecycleBinEnabled", "<RecycleBinEnabled>F&#97;lse</RecycleBinEnabled>"), "unsupported-deletion", removal)
    bin_id = identity(30)
    as_reference = f"&#{ord(bin_id[0])};{bin_id[1:]}"
    edited("the bin by a reference", with_setting("RecycleBinUUID", f"<RecycleBinUUID>{as_reference}</RecycleBinUUID>"), removal, by_keepassxc=False)
    refused("two of RecycleBinUUID", with_setting("RecycleBinUUID", f"<RecycleBinUUID>{bin_id}</RecycleBinUUID>" * 2), "damaged-document", removal)
    refused("a RecycleBinUUID that is no Base64", with_setting("RecycleBinUUID", "<RecycleBinUUID>?</RecycleBinUUID>"), "damaged-document", removal)
    twice = whole.replace(f"<UUID>{identity(21)}</UUID>".encode(), f"<UUID>{bin_id}</UUID>".encode())
    refused("two groups with the bin's id", content(twice, [b"attached"]), "damaged-document", removal)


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
every_edit()
every_refusal()
encodings()
namespaces()
two_fields_of_one_name()
bare_elements()
known_names_elsewhere()
limits_of_keepassxc()
settings()
random_edits()
report("edits")
