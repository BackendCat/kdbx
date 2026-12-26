"""Small files, and what has to be read from each of them or why it has to be refused, written down by hand.

Usage: expected.py. The expected lines come from the format, <https://keepass.info/help/kb/kdbx.html>, and from no other reader.
"""

import hashlib

import sealing
from checking import WORK, check, dump, is_read, is_refused, report
from sealing import Stream, content, seal

PATH = WORK / "expected.kdbx"


# ---- What the driver prints

def group(parent, name):
    return f"group {parent} {'-' if name is None else name.encode().hex()}"


def entry(group, version_of="-"):
    return f"entry {group} {version_of}"


def field(name, value, is_protected=False):
    return f"field {str(is_protected).lower()} {name.encode().hex()} {value.encode().hex()}"


def attachment(name, index, data):
    return f"attachment {name.encode().hex()} {index} {hashlib.sha256(data).hexdigest()}"


# ---- What is in the files

def string(name, value, attributes=""):
    return f"<String><Key>{name}</Key><Value{attributes}>{value}</Value></String>"


def title(text):
    return string("Title", text)


def one(inside):
    """An entry with this inside, in the group `Root`."""
    return f"<KeePassFile><Meta/><Root><Group><Name>Root</Name><Entry>{inside}</Entry></Group></Root></KeePassFile>"


def reads(name, document, lines, binaries=()):
    document = document if isinstance(document, bytes) else document.encode()
    PATH.write_bytes(seal(content(document, binaries)))
    check(name, dump(PATH), is_read(lines))


def reads_one(name, inside, lines, binaries=()):
    reads(name, one(inside), [group("-", "Root"), entry(0), *lines], binaries)


def refuses(name, inside, error, binaries=()):
    refuses_document(name, one(inside), error, binaries)


def refuses_document(name, document, error, binaries=()):
    PATH.write_bytes(seal(content(document.encode(), binaries)))
    check(name, dump(PATH), is_refused(error))


def texts():
    alpha = [field("Title", "alpha")]
    reads("a mark in front of the document", b"\xef\xbb\xbf" + one(title("alpha")).encode(), [group("-", "Root"), entry(0), *alpha])
    reads_one("entities", title("&lt;&gt;&amp;&quot;&apos;&#233;&#x1F511;"), [field("Title", "<>&\"'é🔑")])
    reads_one("ends of lines", title("a\r\nb\rc&#13;d&#10;e\tf"), [field("Title", "a\nb\nc\rd\ne\tf")])
    reads_one("spaces only", title("  ") + string("Notes", "\t\n "), [field("Title", "  "), field("Notes", "\t\n ")])
    reads_one("empty values", title("") + "<String><Key>Notes</Key><Value/></String>", [field("Title", ""), field("Notes", "")])
    reads_one("a value before its key", "<String><Value>alpha</Value><Key>Title</Key></String>", alpha)
    reads_one("spaces between elements", "\n <String>\n <Key>Title</Key>\n <!-- c --> <Value>alpha</Value>\n </String>\n", alpha)

    for name, value in {
        "a comment": "A<!--split-->B", "a comment between spaces": " <!--split--> ", "a comment alone": "<!--split-->",
        "CDATA": "<![CDATA[A & B]]>", "CDATA behind a text": "A<![CDATA[B]]>", "an instruction": "\t<?check here?> ",
    }.items():
        refuses(f"{name} in a value", title(value), "unsupported-mixed-text")
    refuses("an element in a value", title("<One>A</One>"), "damaged-document")
    refuses("an element behind a text", title("A<One/>"), "unsupported-mixed-text")
    refuses("a text behind an element", title("<One/>A"), "unsupported-mixed-text")
    refuses("a text behind a nested element", title("<One><Two/></One>A"), "unsupported-mixed-text")
    for name, value in {"0": "&#0;", "1": "&#x1;", "FFFE": "&#xFFFE;", "a surrogate": "&#xD800;"}.items():
        refuses(f"a reference to the character {name}", title(f"A{value}B"), "damaged-document")


def protected_texts():
    def alpha():
        return Stream(b"i" * 64).protect(b"alpha")

    protected = ' Protected="True"'
    reads_one("a protected value", string("Title", alpha(), protected), [field("Title", "alpha", True)])
    reads_one("not protected", string("Title", "alpha", ' Protected="False"'), [field("Title", "alpha")])
    reads_one("an empty protected value", f"<String><Key>Title</Key><Value{protected}/></String>", [field("Title", "", True)])
    refuses("an entity in an attribute", string("Title", alpha(), ' Protected="Tr&#117;e"'), "unsupported-entity")
    refuses("an entity in a protected value", string("Title", alpha().replace("=", "&#61;"), protected), "unsupported-entity")
    refuses("a line break in a protected value", string("Title", alpha()[:4] + "\n" + alpha()[4:], protected), "damaged-protected")

    for size in (12287, 12288, 12289, 12290, 24577):
        stream = Stream(b"i" * 64)
        data = "a" * size
        first = string("Password", stream.protect(data.encode()), protected)
        second = string("Next", stream.protect(b"after"), protected)
        reads_one(f"a protected value of {size} bytes", first + second,
                  [field("Password", data, True), field("Next", "after", True)])
    refuses("bad padding after a block", string("Title", "A" * 16384 + "AB==", protected), "damaged-protected")

    # Whatever is passed over takes its part of the stream, in the order of the document.
    stream = Stream(b"i" * 64)
    secret = lambda name, text: string(name, stream.protect(text.encode()), protected)
    skipped = lambda: f"<Unknown{protected}>{stream.protect(b'opaque')}</Unknown>"
    meta = f"<Meta>{skipped()}<CustomData><Item><Key>x</Key><Value{protected}>{stream.protect(b'custom')}</Value></Item></CustomData></Meta>"
    first = f"<Entry>{skipped()}{secret('Password', 'one')}<Extra><Entry>{secret('Password', 'not shown')}</Entry></Extra>"
    first += f"<History><Entry>{secret('Password', 'past')}</Entry>{skipped()}</History>{secret('Example', 'two')}</Entry>"
    second = f"<Entry>{secret('Password', 'three')}</Entry>"
    reads("protected values that are passed over", f"<KeePassFile>{meta}<Root><Group><Name>g</Name>{first}{second}</Group></Root></KeePassFile>", [
        group("-", "g"),
        entry(0), field("Password", "one", True), field("Example", "two", True),
        entry(0, 0), field("Password", "past", True),
        entry(0), field("Password", "three", True),
    ])


def places():
    inner = lambda name, inside: f"<Group><Name>{name}</Name>{inside}</Group>"
    deep = inner("A", f"<Entry>{title('a')}</Entry>" + inner("B", f"<Entry>{title('b')}</Entry>")) + inner("C", "")
    reads("groups in groups", f"<KeePassFile><Root>{inner('Root', deep)}<DeletedObjects/></Root></KeePassFile>", [
        group("-", "Root"), group(0, "A"), group(1, "B"), group(0, "C"),
        entry(1), field("Title", "a"), entry(2), field("Title", "b"),
    ])
    reads("a group without a name", "<KeePassFile><Root><Group><Group><Name></Name></Group></Group></Root></KeePassFile>",
          [group("-", None), group(0, "")])

    versions = f"<History><Entry>{title('old')}<History><Entry>{title('older')}</Entry></History></Entry><Entry>{title('young')}</Entry></History>"
    reads_one("versions of versions", title("now") + versions, [
        field("Title", "now"), entry(0, 0), field("Title", "old"), entry(0, 1), field("Title", "older"),
        entry(0, 0), field("Title", "young"),
    ])
    reads_one("two fields of one name", title("A") + title("B"), [field("Title", "A"), field("Title", "B")])

    # Only what stands on its path counts.
    alpha = [field("Title", "alpha")]
    reads_one("a field in an unknown element", title("alpha") + f"<Extra>{string('Notes', 'B')}</Extra>", alpha)
    reads_one("a field in a field", f"<String><Key>Title</Key><Value>alpha</Value><Extra>{string('Notes', 'B')}</Extra></String>", alpha)
    reads_one("an entry in an entry", title("alpha") + f"<Entry>{title('B')}</Entry><Extra><Entry>{title('C')}</Entry></Extra>", alpha)
    reads("a group outside", f"<KeePassFile><Meta>{inner('Other', '')}</Meta><Root>{inner('Root', '')}</Root>{inner('Late', '')}</KeePassFile>",
          [group("-", "Root")])

    refuses_document("another root", "<Unrelated/>", "damaged-document")
    refuses_document("another root around it", f"<Unrelated>{one('')}</Unrelated>", "damaged-document")
    refuses_document("no group", "<KeePassFile><Root></Root></KeePassFile>", "damaged-document")
    refuses_document("a group with two names", "<KeePassFile><Root><Group><Name>a</Name><Name>b</Name></Group></Root></KeePassFile>",
                     "damaged-document")
    for name, inside in {
        "two keys": "<Key>Title</Key><Key>Notes</Key><Value>A</Value>", "two values": "<Key>Title</Key><Value>A</Value><Value>B</Value>",
        "no key": "<Value>A</Value>", "no value": "<Key>Title</Key>", "nothing": "",
    }.items():
        refuses(f"a field with {name}", f"<String>{inside}</String>", "damaged-document")


def attachments():
    binary = lambda name, index: f'<Binary><Key>{name}</Key><Value Ref="{index}"/></Binary>'
    data = [b"blob", b"", b"blob"]
    reads_one("attachments", binary("a", 2) + binary("b", 0) + binary("c", 1) + binary("a", 2), [
        attachment("a", 2, b"blob"), attachment("b", 0, b"blob"), attachment("c", 1, b""), attachment("a", 2, b"blob"),
    ], data)
    reads_one("an index with zeros", binary("a", "0002"), [attachment("a", 2, b"blob")], data)
    for index in ("3", "-1", "+0", " 0 ", "", "x", "18446744073709551616"):
        refuses(f"the index `{index}`", binary("a", index), "damaged-document", data)
    refuses("an entity in an index", binary("a", "&#48;"), "unsupported-entity", data)

    whole = content(one(binary("a", 0)).encode(), [b""])
    PATH.write_bytes(seal(whole.replace(sealing.field(3, b"\1"), sealing.field(3, b""), 1)))
    check("a binary without its flags", dump(PATH), is_refused("damaged-fields"))


if __name__ == "__main__":
    texts()
    protected_texts()
    places()
    attachments()
    report("expected records")
