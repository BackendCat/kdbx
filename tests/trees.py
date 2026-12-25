"""Documents that are made up, with all that the library knows and some of what it doesn't."""

import base64
import re
from xml.sax.saxutils import escape

from sealing import Stream, content


def string(name, value, stream=None):
    if stream:
        return f'<String><Key>{escape(name)}</Key><Value Protected="True">{stream.protect(value.encode())}</Value></String>'
    return f"<String><Key>{escape(name)}</Key><Value>{escape(value)}</Value></String>"


def document(body):
    start = '<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n<KeePassFile><Meta><Generator>made up</Generator></Meta>'
    return f"{start}<Root>{body}</Root></KeePassFile>".encode()


def everything(rng, entry_count=6):
    """A document with all that the view knows, and some of what it doesn't."""
    stream = Stream(b"i" * 64)
    words = ["Почта", "Ёлка & <хвост>", "🔑🗝️", "", "a\nb\tc", "quote \" and '", "x" * 5000, "]]>", "é", "\u00a0"]
    binaries = [b"", b"\x00", rng.randbytes(100_000), "текст".encode()]

    def entry(depth):
        parts = [f"<Entry><UUID>{base64.b64encode(rng.randbytes(16)).decode()}</UUID><!-- a comment --><Unknown a='1'><Deep/></Unknown>"]
        parts += [string("Title", rng.choice(words)), string("Password", rng.choice(words), stream)]
        parts += [string(rng.choice(words) + str(n), rng.choice(words), rng.choice([stream, None])) for n in range(3)]
        for n in range(rng.randrange(3)):
            parts.append(f'<Binary><Key>{escape(rng.choice(words))}{n}</Key><Value Ref="{rng.randrange(4)}"/></Binary>')
        if depth == 0:
            parts.append("<History>" + "".join(entry(1) for _ in range(rng.randrange(3))) + "</History>")
        elif depth == 1:
            parts.append("<History>" + "".join(entry(2) for _ in range(rng.randrange(2))) + "</History>")
        return "".join(parts) + "</Entry>\n"

    def group(depth):
        inner = "".join(entry(0) for _ in range(rng.randrange(entry_count)))
        inner += "".join(group(depth + 1) for _ in range(rng.randrange(3) if depth < 3 else 0))
        return f"<Group>\n  <UUID>{base64.b64encode(rng.randbytes(16)).decode()}</UUID><Name>{escape(rng.choice(words))}</Name>{inner}</Group>"

    return content(document(group(0)), binaries)

def identity(number):
    return base64.b64encode(number.to_bytes(16, "big")).decode()


def moment(seconds):
    """A time as version 4 writes it: seconds since the year 1."""
    return base64.b64encode((63_000_000_000 + seconds).to_bytes(8, "little")).decode()


def times(seconds):
    names = ["LastModificationTime", "CreationTime", "LastAccessTime", "ExpiryTime", "LocationChanged"]
    written = "".join(f"<{name}>{moment(seconds + number)}</{name}>" for number, name in enumerate(names))
    return f"<Times>{written}<Expires>False</Expires><UsageCount>3</UsageCount></Times>"


def complete(stream, max_items=10, max_size=6291456, has_bin=True, wants_bin=True):
    """A document as KeePassXC writes it, with every time in it, so that a program has nothing to fill in by itself. It has
    custom icons, custom data at every place, attachments, earlier versions, and elements that nobody knows."""
    def entry(number, title, *more, versions=""):
        return (f"<Entry><UUID>{identity(number)}</UUID><IconID>1</IconID><CustomIconUUID>{identity(900)}</CustomIconUUID>"
                f"<Tags>a;b</Tags>{times(number)}{string('Title', title)}{string('UserName', 'имя & <co>')}"
                f'<String><Key>Password</Key><Value Protected="True">*password {title}*</Value></String>{"".join(more)}'
                f"<AutoType><Enabled>True</Enabled><DefaultSequence/></AutoType>"
                f"<CustomData><Item><Key>entry</Key><Value>{title}</Value></Item></CustomData>"
                f'<Unknown a="1">kept {title}</Unknown>{versions}</Entry>')

    def group(number, name, inside):
        return (f"<Group><UUID>{identity(number)}</UUID><Name>{escape(name)}</Name><Notes>n</Notes><IconID>48</IconID>{times(number)}"
                f"<IsExpanded>True</IsExpanded><CustomData><Item><Key>group</Key><Value>v</Value></Item></CustomData>"
                f"<UnknownOfGroup><Deep/></UnknownOfGroup>{inside}</Group>")

    file = '<Binary><Key>file.bin</Key><Value Ref="0"/></Binary>'
    versions = f"<History>{entry(1, 'first')}{entry(1, 'second', file)}</History>"
    inside = entry(1, "Почта", string("Own", "x\ny"), file, versions=versions) + entry(2, "Bank")
    inside += group(20, "Работа", entry(3, "Server", versions="<History/>") + group(21, "Deep", entry(4, "Deep one")))
    if has_bin:
        inside += group(30, "Recycle Bin", entry(5, "Old one"))
    changed = "".join(f"<{name}Changed>{moment(7)}</{name}Changed>"
                      for name in ["Settings", "DatabaseName", "DatabaseDescription", "DefaultUserName", "MasterKey", "EntryTemplatesGroup"])
    icon = base64.b64encode(b"\x89PNG made up").decode()
    meta = (f"<Generator>made up</Generator>{changed}<DatabaseName>d</DatabaseName><Color/>"
            f"<CustomIcons><Icon><UUID>{identity(900)}</UUID><Name>icon</Name><LastModificationTime>{moment(8)}</LastModificationTime>"
            f"<Data>{icon}</Data></Icon></CustomIcons><RecycleBinEnabled>{wants_bin}</RecycleBinEnabled>"
            f"<RecycleBinUUID>{identity(30 if has_bin else 0)}</RecycleBinUUID><RecycleBinChanged>{moment(9)}</RecycleBinChanged>"
            f"<EntryTemplatesGroup>{identity(0)}</EntryTemplatesGroup>"
            f"<HistoryMaxItems>{max_items}</HistoryMaxItems><HistoryMaxSize>{max_size}</HistoryMaxSize>"
            f"<CustomData><Item><Key>file</Key><Value>v</Value><LastModificationTime>{moment(10)}</LastModificationTime></Item></CustomData>"
            f"<UnknownOfFile/>")
    deleted = f"<DeletedObjects><DeletedObject><UUID>{identity(99)}</UUID><DeletionTime>{moment(11)}</DeletionTime></DeletedObject></DeletedObjects>"
    whole = (f'<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n<KeePassFile><Meta>{meta}</Meta>'
             f"<Root>{group(10, 'Root', inside)}{deleted}</Root></KeePassFile>\n")
    # The stream goes through the values in the order of the document, so they are encrypted when that is known.
    return re.sub(r"\*(password [^*]*)\*", lambda value: stream.protect(value[1].encode()), whole).encode()
