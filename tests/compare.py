"""Compares what the library reads from KeePass files with what pykeepass reads, and what each wrong file is refused for.

Usage: compare.py [FOLDER], where FOLDER has the test files of the `keepass` crate.
It needs pykeepass, and keepassxc-cli for the files that KeePassXC writes. All files are made here, in a temporary folder.
"""

import base64
import gzip
import hashlib
import random
import re
import shutil
import struct
import sys
from pathlib import Path

import sealing
from checking import BUILT, WORK, check, dump, is_read, is_refused, report, run, saved_by_keepassxc, skip
from pykeepass import PyKeePass
from sealing import AES256, ARGON2D, ARGON2ID, CHACHA20, TWOFISH, Stream, aes_items, argon2_items, content, seal
from trees import document, everything, string

FOLDER = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None


def hexadecimal(text):
    return (text or "").encode().hex()


def oracle(path, password, key_file=None):
    """The lines that the driver has to print, from the tree that pykeepass decrypts. Only elements on their paths count."""
    vault = PyKeePass(str(path), password=password and password.decode(), keyfile=key_file and str(key_file))
    groups, entries = [], []

    def text(element, name):
        (found,) = element.findall(name)
        return hexadecimal(found.text)

    def walk_group(element, parent):
        name = text(element, "Name") if element.findall("Name") else "-"
        groups.append(f"group {parent} {name}")
        index = len(groups) - 1
        for child in element:
            if child.tag == "Group":
                walk_group(child, index)
            if child.tag == "Entry":
                walk_entry(child, index, "-")

    def walk_entry(element, group, version_of):
        own = [f"entry {group} {version_of}"]
        entries.append(own)
        index = len(entries) - 1
        for child in element:
            if child.tag == "String":
                is_protected = str(child.find("Value").get("Protected") == "True").lower()
                own.append(f"field {is_protected} {text(child, 'Key')} {text(child, 'Value')}")
            if child.tag == "Binary":
                number = int(child.find("Value").get("Ref"))
                own.append(f"attachment {text(child, 'Key')} {number} {hashlib.sha256(vault.binaries[number]).hexdigest()}")
            if child.tag == "History":
                for version in child.findall("Entry"):
                    walk_entry(version, group, index)

    for group in vault.tree.getroot().findall("Root/Group"):
        walk_group(group, "-")
    return is_read(groups + [line for own in entries for line in own])


def same(name, path, password, key_file=None):
    check(name, dump(path, password, key_file), oracle(path, password, key_file))


def in_usual_file(payload):
    """What pykeepass reads of this content. It takes an empty password for none, and doesn't know every kind of key file."""
    path = WORK / "usual.kdbx"
    path.write_bytes(seal(payload, items=aes_items(rounds=1)))
    return oracle(path, b"pass")


def refused(name, written, error, password=b"pass", key_file=None):
    path = WORK / "refused.kdbx"
    path.write_bytes(written)
    check(name, dump(path, password, key_file), is_refused(error))


def small(body="", stream_key=b"i" * 64, **more):
    return content(document(f"<Group><Name>g</Name><Entry>{body}</Entry></Group>"), stream_key=stream_key, **more)


# ---- What has to be read

def own_files():
    rng = random.Random(1)
    path = WORK / "own.kdbx"
    derivations = {"argon2d": argon2_items(ARGON2D), "argon2id": argon2_items(ARGON2ID), "aes": aes_items()}
    for derivation, items in derivations.items():
        for cipher_name, cipher in {"aes": AES256, "chacha20": CHACHA20}.items():
            for is_packed in (True, False):
                for block in (1 << 20, 1000, 17):
                    payload = everything(rng, 2 if block == 17 else 6)
                    path.write_bytes(seal(payload, cipher=cipher, items=items, is_packed=is_packed, block=block))
                    same(f"own {derivation} {cipher_name} packed={is_packed} block={block}", path, b"pass")
    for items in (argon2_items(ARGON2ID, lanes=1, memory=8192, passes=1), argon2_items(ARGON2D, salt=b"12345678", lanes=3),
                  aes_items(rounds=1)):
        path.write_bytes(seal(everything(rng), items=items))
        same("own cost", path, b"pass")
    for password in (b"", "пароль 🔑".encode(), b"x" * 300):
        payload = everything(rng)
        path.write_bytes(seal(payload, password=password, minor=0))
        check(f"own password {password[:9]}", dump(path, password), in_usual_file(payload))
    payload = everything(rng)
    # Public custom data, a field that nobody knows, and items that a newer writer of version 1 could add.
    path.write_bytes(seal(payload, extra=[(12, sealing.dictionary([(0x18, b"n", b"v")])), (99, b"unknown")],
                          items=argon2_items(ARGON2D) + [(0x71, b"x", b"new")], version=b"\x07\x01"))
    check("own unknown header fields", dump(path), in_usual_file(payload))


def key_files():
    key = hashlib.sha256(b"made up").digest()
    first = f"<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{base64.b64encode(key).decode()}</Data></Key></KeyFile>"
    digits = key.hex().upper()
    spaced = "\n\t" + " ".join(digits[n:n + 8] for n in range(0, 64, 8)) + "\n"
    check_value = hashlib.sha256(key).hexdigest()[:8].upper()
    second = f'<?xml version="1.0"?>\n<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="{check_value}">{spaced}</Data></Key></KeyFile>'
    any_file = b"any file at all" * 100
    cases = {
        "xml 1": (first.encode(), key),
        "xml 1 with a mark": (b"\xef\xbb\xbf" + first.encode(), key),
        "xml 2": (second.encode(), key),
        "raw": (key, key),
        "digits": (key.hex().encode(), key),
        "capital digits": (digits.encode(), key),
        "other": (any_file, hashlib.sha256(any_file).digest()),
        "empty": (b"", hashlib.sha256(b"").digest()),
        "other xml": (b"<a>b</a>", hashlib.sha256(b"<a>b</a>").digest()),
    }
    path, key_path = WORK / "key.kdbx", WORK / "key"
    payload = everything(random.Random(2))
    read = in_usual_file(payload)
    for name, (written, value) in cases.items():
        key_path.write_bytes(written)
        for password in (b"pass", b"", None):
            path.write_bytes(seal(payload, password=password, key=value))
            check(f"key file {name} {password}", dump(path, password, key_path), read)
            check(f"key file {name} {password} wrong", dump(path, b"other", key_path), is_refused("wrong-key"))
    path.write_bytes(seal(payload, key=key))
    for name, written in {
        "check value": second.replace(check_value, "00000000"), "no check value": second.replace(f' Hash="{check_value}"', ""),
        "version 3": second.replace("2.0", "3.0"), "short": first.replace("<Data>", "<Data>AAAA"),
        "comment": first.replace("<Data>", "<Data><!-- c -->"), "entity": first.replace("=", "&#61;"),
        "CDATA": first.replace("<Data>", "<Data><![CDATA[").replace("</Data>", "]]></Data>"),
        "entity in the version": second.replace("2.0", "2&#46;0"), "instruction": first.replace("<Data>", "<Data><?a?>"),
        "document type": "<!DOCTYPE KeyFile>" + first, "not whole": first[:-5], "two keys": first.replace("</Data>", "</Data><Data/>"),
        "other order": re.sub("(<Meta>.*</Meta>)(<Key>.*</Key>)", r"\2\1", first), "inside": f"<a>{first}</a>",
    }.items():
        key_path.write_text(written)
        check(f"key file {name}", dump(path, b"pass", key_path), is_refused("key-file"))
    for encoding in ("utf-16", "utf-16-le", "utf-16-be"):
        key_path.write_bytes(first.encode(encoding))
        check(f"key file {encoding}", dump(path, b"pass", key_path), is_refused("key-file"))


def by_keepassxc():
    if not shutil.which("keepassxc-cli"):
        skip("files by KeePassXC", "keepassxc-cli is not here")
        return
    path = WORK / "xc.kdbx"

    def cli(*arguments, typed="made up\n"):
        status, _, error = saved_by_keepassxc(*arguments, typed=typed.encode())
        if status:
            raise RuntimeError(f"{arguments}: {error}")

    # `db-create` writes version 3.1. It keeps version 4 where it finds it, and writes the whole file anew.
    empty = content(document("<Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name></Group>"))
    large = WORK / "large.bin"
    large.write_bytes(random.Random(3).randbytes(3_000_000))
    for cipher in (AES256, CHACHA20):
        for kind in (ARGON2D, ARGON2ID):
            path.write_bytes(seal(empty, password=b"made up", cipher=cipher, items=argon2_items(kind)))
            cli("mkdir", path, "Группа 🔑")
            cli("add", path, "Группа 🔑/Почта", "-u", "имя", "--url", "https://example.org/?a=1&b=2", "-p",
                typed="made up\nпароль <1>\n")
            cli("edit", path, "Группа 🔑/Почта", "-p", "--notes", "one", typed="made up\nsecond\n")
            cli("edit", path, "Группа 🔑/Почта", "-t", "Новая почта")
            cli("add", path, "empty")
            cli("attachment-import", path, "empty", "большой файл", large)
            check("version of KeePassXC's file", path.read_bytes()[10:12], b"\4\0")
            same("KeePassXC", path, b"made up")
            check("KeePassXC wrong", dump(path, b"made up "), is_refused("wrong-key"))

    # The key file that KeePassXC makes, and a file of ours under it, which KeePassXC has to open too.
    key_path = WORK / "xc.keyx"
    cli("db-create", "-k", key_path, WORK / "old.kdbx", typed="")
    digits = re.search(r"<Data[^>]*>([^<]*)<", key_path.read_text()).group(1)
    path.write_bytes(seal(empty, password=b"made up", key=bytes.fromhex(digits)))
    cli("add", path, "one", "-g", "-k", key_path)
    same("KeePassXC with its key file", path, b"made up", key_path)


def by_keepass_rs():
    if not FOLDER:
        skip("files of the `keepass` crate", "their folder was not given")
        return
    for path in sorted(FOLDER.glob("*kdbx4*.kdbx")) + [FOLDER / "test_db_few_rounds.kdbx"]:
        key_path = None
        password = b"test" if "totp" in path.name else b"demopass"
        if "keyfile" in path.name:
            key_path = path.with_suffix(".keyx")
            if not key_path.exists():
                key_path, password = FOLDER / "test_key.key", None
        if "twofish" in path.name:
            check(path.name, dump(path, password), is_refused("unsupported-twofish"))
        else:
            same(path.name, path, password, key_path)


# ---- What has to be refused

def most_pieces():
    """The piece limit is exact, and a large vault of one person is within it."""
    limit = 1 << 24
    title = string("Title", "t")
    around = document(f"<Group><Name>g</Name><Entry>{title}</Entry></Group>")
    front, back = around[:-len(b"</Group></Root></KeePassFile>")], b"</Group></Root></KeePassFile>"
    # Each `<` begins a piece, and so does each text. An attribute counts as four, and here is none: that of the XML
    # declaration is a part of its one piece.
    of_around = around.count(b"<") + len(re.findall(rb">[^<]", around))
    path = WORK / "pieces.kdbx"
    program = BUILT / "kdbx_cli"
    for name, piece, weight in [("comments", b"<!---->", 1), ("attributes", b'<a b=""/>', 5)]:
        many, others = divmod(limit - of_around, weight)
        payload = content(front + piece * many + b"<!---->" * others + back)
        path.write_bytes(seal(payload, items=aes_items(rounds=1)))
        check(f"as many as allowed: {name}", run(program, "list", path, typed=b"pass\n"), (0, "1  t\n", ""))
        refused(f"one more: {name}", seal(content(front + piece * many + b"<!---->" * (others + 1) + back), items=aes_items(rounds=1)), "too-costly-pieces")
    refused("a tag with too many attributes", seal(small("<a" + ' b=""' * 1001 + "/>")), "damaged-document")
    check("a tag with many attributes", in_usual(small("<a" + ' b=""' * 1000 + "/>")), 0)

    stream = Stream(b"i" * 64)
    leaves = lambda names, value: "".join(f"\n\t\t\t\t\t<{name}>{value}</{name}>" for name in names)
    times_of_one = leaves(["CreationTime", "LastModificationTime", "LastAccessTime", "ExpiryTime", "Expires", "UsageCount", "LocationChanged"], "WJGh3A4AAAA=")
    text = lambda name, value: f"\n\t\t\t\t<String>\n\t\t\t\t\t<Key>{name}</Key>\n\t\t\t\t\t{value}\n\t\t\t\t</String>"
    plain = "".join(text(name, "<Value>somebody@example.org</Value>") for name in ["Notes", "Title", "URL", "UserName"])

    def version(history):
        password = text("Password", f'<Value Protected="True">{stream.protect(b"0123456789abcdef")}</Value>')
        return (f"\n\t\t\t<Entry>{leaves(['UUID', 'IconID', 'ForegroundColor', 'BackgroundColor', 'OverrideURL', 'Tags'], 'a')}"
                f"\n\t\t\t\t<Times>{times_of_one}\n\t\t\t\t</Times>{plain}{password}\n\t\t\t\t<AutoType>"
                f"{leaves(['Enabled', 'DataTransferObfuscation', 'DefaultSequence'], '0')}\n\t\t\t\t</AutoType>{history()}\n\t\t\t</Entry>")

    earlier = lambda: "<History>" + "".join(version(str) for _ in range(3)) + "\n\t\t\t\t</History>"
    large = "".join(version(earlier) for _ in range(20_000))
    path.write_bytes(seal(content(document(f"<Group><Name>g</Name>{large}</Group>")), items=aes_items(rounds=1)))
    status, output, _ = run(program, "list", path, typed=b"pass\n")
    check("20,000 entries with three earlier versions each", (status, output.count("\n")), (0, 20_000))
    path.unlink()


def in_usual(payload):
    path = WORK / "usual.kdbx"
    path.write_bytes(seal(payload, items=aes_items(rounds=1)))
    return dump(path)[0]


def padded_limit():
    # One byte of padding makes the last four bytes look like a smaller size.
    data = bytes(20 << 20)
    packed = gzip.compress(data, mtime=0)
    # Each empty deflate block adds five bytes. 13 is the inverse of 5 modulo 16.
    count = (15 - len(packed)) * 13 % 16
    member = packed[:10] + bytes.fromhex("000000ffff") * count + packed[10:]
    assert len(member) % 16 == 15 and gzip.decompress(member) == data
    path = WORK / "limited.kdbx"
    for padding in (b"", b"\x01"):
        path.write_bytes(seal(data, cipher=CHACHA20, pack=lambda _: member + padding))
        for limit in (18 << 20, len(data) - 1, len(data)):
            want = is_refused("too-costly-content") if limit < len(data) else is_read([str(len(data))])
            check(f"content limit {limit}, padding {len(padding)}",
                  run(BUILT / "driver", f"size={limit}", path, b"pass".hex(), "-"), want)


def go_files():
    """The suffix and the gzip padding may occur together or separately."""
    path = WORK / "padding.kdbx"
    good = small(string("Title", "t"))
    want = in_usual_file(good)
    for cipher in (AES256, CHACHA20):
        for packed in (False, True):
            path.write_bytes(seal(good, cipher=cipher, is_packed=packed, tail=bytes(36)))
            check("36 zeros after the last block", dump(path), want)
    seen = set()
    for n in range(16):
        # Uncompressed deflate blocks give one file with each legal padding count.
        payload = good + b" " * n
        member = gzip.compress(payload, compresslevel=0, mtime=0)
        size = 16 - len(member) % 16
        seen.add(size)
        padded = member + bytes([size]) * size
        for tail in (b"", bytes(36)):
            path.write_bytes(seal(payload, cipher=CHACHA20, pack=lambda _: padded, tail=tail))
            check(f"gzip with {size} bytes of padding and {len(tail)} zeros", dump(path), want)
        for wrong in (member + bytes(size), member + b"!" + padded[len(member) + 1:],
                      padded + b"\x01", member + b"\x11" * 17):
            path.write_bytes(seal(payload, cipher=CHACHA20, pack=lambda _: wrong, tail=bytes(36)))
            check("malformed padding", dump(path)[0], 1)
        path.write_bytes(seal(payload, cipher=AES256, pack=lambda _: padded))
        check("padding inside AES padding", dump(path)[0], 1)
    check("all padding lengths", seen, set(range(1, 17)))
    payload = good + b" " * (-len(good) % 16)
    path.write_bytes(seal(payload + b"\x10" * 16, cipher=CHACHA20, is_packed=False, tail=bytes(36)))
    check("no padding removal from uncompressed data", dump(path)[0], 1)


def wrong_files():
    good = small(string("Title", "t"))
    refused("wrong password", seal(good), "wrong-key", b"Pass")
    refused("no password", seal(good), "wrong-key", None)
    refused("empty file", b"", "not-keepass")
    refused("version 3.1", seal(good, major=3, minor=1), "version-3.1")
    refused("version 4.2", seal(good, minor=2), "version-4.2")
    for name, changes, error in [
        ("cipher twice", {"extra": [(2, AES256)]}, "damaged-header"),
        ("no cipher", {"drop": [2]}, "damaged-header"),
        ("no seed", {"drop": [4]}, "damaged-header"),
        ("no iv", {"drop": [7]}, "damaged-header"),
        ("Twofish", {"drop": [2], "extra": [(2, TWOFISH)]}, "unsupported-twofish"),
        ("packing 2", {"drop": [3], "extra": [(3, b"\2\0\0\0")]}, "unsupported-compression"),
        ("K", {"items": argon2_items(ARGON2D) + [(0x42, b"K", b"k")]}, "unsupported-argon2"),
        ("A", {"items": argon2_items(ARGON2D) + [(0x42, b"A", b"")]}, "unsupported-argon2"),
        ("old Argon2", {"items": argon2_items(ARGON2D, version=0x10)}, "unsupported-argon2"),
        ("M twice", {"items": argon2_items(ARGON2D) + [(5, b"M", b"\0" * 8)], "is_computable": False}, "damaged-header"),
        ("other derivation", {"items": argon2_items(b"x" * 16)}, "unsupported-derivation"),
        ("no lanes", {"items": argon2_items(ARGON2D, lanes=0), "is_computable": False}, "damaged-header"),
        ("no passes", {"items": argon2_items(ARGON2D, passes=0), "is_computable": False}, "damaged-header"),
        ("too little memory", {"items": argon2_items(ARGON2D, memory=8192, lanes=2), "is_computable": False}, "damaged-header"),
        ("a dictionary of version 2", {"version": b"\0\2"}, "unsupported-dictionary"),
        ("a dictionary of version 0", {"version": b"\1\0"}, "unsupported-dictionary"),
        *((f"another type of {name.decode()}", {"items": [(0x18 if other == name else kind, other, value)
                                                          for kind, other, value in items]}, "damaged-header")
          for items in (argon2_items(ARGON2D), aes_items()) for _, name, _ in items),
        ("something behind", {"tail": b"\0"}, "damaged-end"),
        *((f"{n} extra zeros", {"tail": bytes(n)}, "damaged-end") for n in (35, 37, 72)),
        ("one bit set after the end", {"tail": bytes(17) + b"\x04" + bytes(18)}, "damaged-end"),
        ("no gzip", {"pack": lambda text: text}, "damaged-packing"),
        ("gzip cut", {"pack": lambda text: gzip.compress(text)[:-1]}, "damaged-packing"),
        ("gzip with a flag", {"pack": lambda text: (lambda member: member[:3] + b"\1" + member[4:])(gzip.compress(text))},
         "unsupported-gzip"),
        ("gzip twice", {"pack": lambda text: gzip.compress(text) * 2}, "damaged-packing"),
    ]:
        refused(name, seal(good, **changes), error)
    # Costs that would take hours or all memory: the file only says them, so its key is not right, and it must not come to that.
    for name, items, error in [
        ("memory", {"memory": 2**40}, "too-costly-memory"), ("all memory", {"memory": 2**64 - 1}, "too-costly-memory"),
        ("passes", {"passes": 2**63}, "too-costly-mixing"),
    ]:
        refused(name, seal(good, items=argon2_items(ARGON2D, **items), is_computable=False), error)
    refused("rounds", seal(good, items=aes_items(rounds=2**60), is_computable=False), "too-costly-rounds")
    # The limits are in bytes, and Argon2 counts in KiB: one byte more is too much.
    refused("a byte too much", seal(good, items=argon2_items(ARGON2D, memory=2**30 + 1), is_computable=False), "too-costly-memory")
    bomb = lambda text: gzip.compress(text)[:-4] + struct.pack("<I", 2**32 - 1)
    refused("says 4 GiB", seal(good, pack=bomb), "too-costly-content")
    lies = lambda text: gzip.compress(text)[:-4] + struct.pack("<I", 100)
    refused("says 100 bytes", seal(good, pack=lies), "damaged-packing")

    for name, payload, error in [
        ("Salsa20", small(stream=2), "unsupported-stream"),
        ("no fields", b"", "damaged-fields"),
        ("no last field", sealing.field(1, b"\3\0\0\0"), "damaged-fields"),
        ("text beside elements", small("text<Tags/>"), "unsupported-mixed-text"),
        ("DOCTYPE", content(b'<!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>'), "damaged-document"),
        ("unknown entity", small("<String><Key>&b;</Key></String>"), "damaged-document"),
        ("crossed tags", small("<a><b></a></b>"), "damaged-document"),
        ("no end", content(b"<KeePassFile><Root>"), "damaged-document"),
        ("no document", content(b""), "damaged-document"),
        ("two documents", content(b"<a></a><b></b>"), "damaged-document"),
        ("not UTF-8", small("<a>").replace(b"<a>", b"<a>\xff</a>"), "damaged-document"),
        ("no Base64", small('<String><Key>a</Key><Value Protected="True">*</Value></String>'), "damaged-protected"),
        ("odd Protected", small('<String><Key>a</Key><Value Protected="1">AA==</Value></String>'), "damaged-protected"),
        ("Protected twice", small('<String><Value Protected="True" Protected="False">AA==</Value></String>'), "damaged-document"),
        ("no such attachment", small('<Binary><Key>a</Key><Value Ref="0"/></Binary>'), "damaged-document"),
        ("no attachment", small("<Binary><Key>a</Key></Binary>"), "damaged-document"),
        ("entry without a group", content(document("<Entry><a/></Entry>")), "damaged-document"),
    ]:
        refused(name, seal(payload), error)


def damaged_files():
    rng = random.Random(4)
    for cipher in (AES256, CHACHA20):
        for items in (aes_items(rounds=1), argon2_items(ARGON2ID, memory=8192, lanes=1, passes=1)):
            path = WORK / "damaged.kdbx"
            path.write_bytes(seal(small(string("Title", "t")), cipher=cipher, items=items, block=64))
            size = path.stat().st_size
            check("each beginning and each changed bit", run(BUILT / "driver", "damage", path, b"pass".hex(), "-"),
                  (0, f"tried {size * 9 + 1} accepted 0\n", ""))


def odd_contents():
    """Whatever stands inside a file whose codes are right, there is an answer. Which one is right is not checked here."""
    rng = random.Random(5)
    payload = everything(rng, 2)
    path = WORK / "odd.kdbx"
    read = 0
    for _ in range(300):
        odd = bytearray(payload[:20_000] if rng.random() < 0.5 else payload)
        for _ in range(rng.randrange(1, 4)):
            place = rng.randrange(len(odd))
            odd[place:place + rng.randrange(3)] = rng.choice([b"<", b">", b"/", b"\"", b"&", b"", b"\xff", rng.randbytes(2)])
        path.write_bytes(seal(bytes(odd), items=aes_items(rounds=1)))
        status, output, error = dump(path)
        first = output.split(" ")[0]
        check("odd content", (status, first, error) in [(0, "group", ""), (1, "error", "")], True)
        read += status == 0
    print(f"of 300 odd contents {read} were read and {300 - read} refused")


own_files()
key_files()
by_keepassxc()
by_keepass_rs()
most_pieces()
padded_limit()
go_files()
wrong_files()
damaged_files()
odd_contents()
report("comparisons")
