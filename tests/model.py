"""The tree of a file as pykeepass reads it, on which each edit is made by hand."""

import base64
import copy
import re

from checking import opened
from lxml import etree

TIMES = ["LastModificationTime", "CreationTime", "LastAccessTime", "ExpiryTime"]


def time(now):
    return base64.b64encode((now + 62_135_596_800).to_bytes(8, "little")).decode()


def later(now, *texts):
    old = [int.from_bytes(base64.b64decode(text), "little") - 62_135_596_800 for text in texts if text]
    return max([now] + [second + 1 for second in old])


def add(parent, name, text=None, **attributes):
    child = etree.SubElement(parent, name, attributes)
    child.text = text
    return child


def add_times(parent, now):
    times = add(parent, "Times")
    for name in TIMES:
        add(times, name, time(now))
    add(times, "Expires", "False")
    add(times, "UsageCount", "0")
    add(times, "LocationChanged", time(now))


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

    def __init__(self, path, now=0, new_id=bytes(16)):
        self.now, self.new_id = now, base64.b64encode(new_id).decode()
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
        """As KeePassXC 2.8 counts it."""
        def length(text):
            return len((text or "").encode())
        usual = ["Title", "UserName", "Password", "URL", "Notes"]
        size = sum(map(length, usual))
        for field in version.findall("String"):
            name = field.findtext("Key")
            size += length(field.findtext("Value")) + (0 if name in usual else length(name))
        files = {file.findtext("Key"): int(file.find("Value").get("Ref")) for file in version.findall("Binary")}
        size += sum(length(name) + len(self.attached[number]) for name, number in files.items())
        tags = version.findall("Tags")
        if tags:
            size += sum(map(length, {tag.strip() for tag in re.split("[;,\t]", tags[-1].text or "")}))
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
        for name, value, is_protected in fields:
            own = [field for field in entry.findall("String") if field.findtext("Key") == name]
            if own:
                own[0].find("Value").text = value
                if is_protected:
                    own[0].find("Value").set("Protected", "True")
            elif value:
                add_field(entry, name, value, is_protected)
        if text_of(version) == text_of(entry):
            return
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
        history = add(entry, "History") if history is None else history
        if kept:
            history.append(version)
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
        clocks = [times.findtext(name) for name in names if name != "LastAccessTime"]
        stamp = time(later(self.now, *clocks))
        for name in names:
            self.put_leaf(times, name, stamp)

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
        add(entry, "UUID", self.new_id)
        add(entry, "IconID", "0")
        add_times(entry, self.now)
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
        add(group, "UUID", self.new_id)
        add(group, "Name", name)
        add(group, "IconID", icon)
        add_times(group, self.now)
        add(group, "IsExpanded", "True")
        if icon == "43":
            add(group, "EnableAutoType", "false")
            add(group, "EnableSearching", "false")

    def rename(self, index, name):
        group = self.group(index)
        self.put_leaf(group, "Name", name)
        self.touch(group, "LastModificationTime", "LastAccessTime")

    def recycle(self, index):
        entry = self.entry(index)
        wanted = plain(self.meta.findtext("RecycleBinUUID"))
        if wanted == base64.b64encode(bytes(16)).decode():
            wanted = ""
        found = [number for number, group in enumerate(self.tree.find("Root").iter("Group")) if wanted and plain(group.findtext("UUID")) == wanted]
        if not found:
            self.add_group(0, "Recycle Bin", "43")
            for name, text in [("RecycleBinUUID", self.new_id), ("RecycleBinChanged", time(later(self.now, self.meta.findtext("RecycleBinChanged"))))]:
                old = self.meta.find(name)
                (add(self.meta, name) if old is None else old).text = text
            found = [number for number, group in enumerate(self.tree.find("Root").iter("Group"))
                     if group.findtext("UUID") == self.new_id]
        index = self.entries().index(entry)
        self.move(index, found[0])


def plain(id_text):
    """An id without white space, which doesn't count in it."""
    return "".join((id_text or "").split())


def text_of(tree):
    """An element without a text and one with an empty text are the same."""
    for element in tree.iter():
        if element.text == "":
            element.text = None
    return etree.tostring(tree, method="c14n").decode().replace("><", ">\n<").split("\n")


def difference(found, expected):
    if found == expected:
        return None
    apart = next((place for place, pair in enumerate(zip(found, expected)) if pair[0] != pair[1]), min(len(found), len(expected)))
    return found[apart - 2:apart + 3], expected[apart - 2:apart + 3]
