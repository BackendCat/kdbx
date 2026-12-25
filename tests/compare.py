"""Compares what the library reads from KeePass files with what pykeepass reads, and what each wrong file is refused for.

Usage: compare.py DRIVER [FOLDER], where FOLDER has the test files of the `keepass` crate.
It needs pykeepass, and keepassxc-cli for the files that KeePassXC writes. All files are made here, in a temporary folder.
"""

import base64
import gzip
import hashlib
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from xml.sax.saxutils import escape

import sealing
from pykeepass import PyKeePass
from sealing import AES256, ARGON2D, ARGON2ID, CHACHA20, TWOFISH, Stream, aes_items, argon2_items, content, seal

DRIVER = sys.argv[1]
FOLDER = Path(sys.argv[2]) if len(sys.argv) > 2 else None
WORK = Path(tempfile.mkdtemp(prefix="kdbx-", dir=os.environ.get("KDBX_WORK")))
failures = []
checks = 0


def check(name, found, expected):
    global checks
    checks += 1
    if found != expected:
        failures.append(name)
        print(f"FAILED {name}\n  found    {str(found)[:400]}\n  expected {str(expected)[:400]}")


def driver(command, path, password, key_file=None):
    arguments = [DRIVER, command, str(path), "-" if password is None else password.hex(), str(key_file or "-")]
    done = subprocess.run(arguments, capture_output=True, text=True, timeout=600)
    if done.returncode not in (0, 1) or done.stderr:
        return f"crash {done.returncode} {done.stderr}"
    return done.stdout


def hexadecimal(text):
    return (text or "").encode().hex()


def oracle(path, password, key_file=None):
    """The same lines as the driver's `dump`, from pykeepass's decrypted tree."""
    vault = PyKeePass(str(path), password=password and password.decode(), keyfile=key_file and str(key_file))
    lines, groups, entries = [], [], []

    def text(element, name):
        found = element.find(name)
        return "" if found is None else found.text

    def walk(element, group, entry):
        if element.tag == "Group":
            groups.append((group, hexadecimal(text(element, "Name"))))
            group = len(groups) - 1
        if element.tag == "Entry":
            own = []
            entries.append((group, entry, own))
            entry = len(entries) - 1
            for string in element.findall("String"):
                value = string.find("Value")
                is_protected = str(value is not None and value.get("Protected") == "True").lower()
                own.append(f"field {is_protected} {hexadecimal(text(string, 'Key'))} {hexadecimal(text(string, 'Value'))}")
            for binary in element.findall("Binary"):
                data = vault.binaries[int(binary.find("Value").get("Ref"))]
                own.append(f"attachment {hexadecimal(text(binary, 'Key'))} {hashlib.sha256(data).hexdigest()}")
        for child in element:
            if isinstance(child.tag, str):
                walk(child, group, entry)

    walk(vault.tree.getroot(), None, None)
    shown = lambda index: "-" if index is None else index
    lines += [f"group {shown(parent)} {name}" for parent, name in groups]
    for group, version_of, own in entries:
        lines += [f"entry {group} {shown(version_of)}", *own]
    return "".join(line + "\n" for line in lines)


def same(name, path, password, key_file=None):
    check(name, driver("dump", path, password, key_file), oracle(path, password, key_file))


def refused(name, written, error, password=b"pass", key_file=None):
    path = WORK / "refused.kdbx"
    path.write_bytes(written)
    check(name, driver("dump", path, password, key_file), f"error {error}\n")


# ---- Documents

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
        parts = [f"<Entry><UUID>AAAA</UUID><!-- a comment --><Unknown a='1'><Deep/></Unknown>"]
        parts += [string("Title", rng.choice(words)), string("Password", rng.choice(words), stream)]
        parts += [string(rng.choice(words) + str(n), rng.choice(words), rng.choice([stream, None])) for n in range(3)]
        for n in range(rng.randrange(3)):
            parts.append(f'<Binary><Key>{escape(rng.choice(words))}{n}</Key><Value Ref="{rng.randrange(4)}"/></Binary>')
        parts.append("<String><Key>no value</Key></String><String><Value>no key</Value></String>")
        if depth == 0:
            parts.append("<History>" + "".join(entry(1) for _ in range(rng.randrange(3))) + "</History>")
        return "".join(parts) + "</Entry>\n"

    def group(depth):
        inner = "".join(entry(0) for _ in range(rng.randrange(entry_count)))
        inner += "".join(group(depth + 1) for _ in range(rng.randrange(3) if depth < 3 else 0))
        return f"<Group>\n  <Name>{escape(rng.choice(words))}</Name>{inner}</Group>"

    return content(document(group(0)), binaries)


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
        path.write_bytes(seal(everything(rng), password=password, minor=0))
        # pykeepass takes an empty password for none.
        if password:
            same("own password", path, password)
        else:
            check("own empty password", driver("dump", path, password)[:7], "group -")
    path.write_bytes(seal(everything(rng), extra=[(12, sealing.dictionary([(0x18, b"n", b"v")])), (99, b"unknown")]))
    check("own unknown header fields", driver("dump", path, b"pass")[:7], "group -")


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
    for name, (written, value) in cases.items():
        key_path.write_bytes(written)
        for password in (b"pass", None):
            path.write_bytes(seal(payload, password=password, key=value))
            check(f"key file {name} {password}", driver("dump", path, password, key_path)[:7], "group -")
            check(f"key file {name} wrong", driver("dump", path, b"other", key_path), "error wrong-key\n")
        if name in ("xml 1", "xml 2", "raw", "other"):
            path.write_bytes(seal(payload, key=value))
            same(f"key file {name} as pykeepass", path, b"pass", key_path)
    for name, written in {
        "check value": second.replace(check_value, "00000000"), "no check value": second.replace(f' Hash="{check_value}"', ""),
        "version 3": second.replace("2.0", "3.0"), "short": first.replace("<Data>", "<Data>AAAA"),
    }.items():
        key_path.write_text(written)
        path.write_bytes(seal(payload, key=key))
        check(f"key file {name}", driver("dump", path, b"pass", key_path), "error key-file\n")


def by_keepassxc():
    if not shutil.which("keepassxc-cli"):
        print("keepassxc-cli is not here, so none of its files were compared")
        return
    home = WORK / "home"
    home.mkdir()
    environment = {"PATH": os.environ["PATH"], "HOME": str(home), "LANG": "C.UTF-8", "QT_QPA_PLATFORM": "offscreen"}
    path = WORK / "xc.kdbx"

    def cli(*arguments, typed="made up\n"):
        done = subprocess.run(["keepassxc-cli", *map(str, arguments)], input=typed, text=True, capture_output=True,
                              env=environment, timeout=120)
        if done.returncode:
            raise RuntimeError(f"{arguments}: {done.stderr}")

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
            check("KeePassXC wrong", driver("dump", path, b"made up "), "error wrong-key\n")

    # The key file that KeePassXC makes, and a file of ours under it, which KeePassXC has to open too.
    key_path = WORK / "xc.keyx"
    cli("db-create", "-k", key_path, WORK / "old.kdbx", typed="")
    digits = re.search(r"<Data[^>]*>([^<]*)<", key_path.read_text()).group(1)
    path.write_bytes(seal(empty, password=b"made up", key=bytes.fromhex(digits)))
    cli("add", path, "one", "-g", "-k", key_path)
    same("KeePassXC with its key file", path, b"made up", key_path)


def by_keepass_rs():
    if not FOLDER:
        return
    for path in sorted(FOLDER.glob("*kdbx4*.kdbx")) + [FOLDER / "test_db_few_rounds.kdbx"]:
        key_path = None
        password = b"test" if "totp" in path.name else b"demopass"
        if "keyfile" in path.name:
            key_path = path.with_suffix(".keyx")
            if not key_path.exists():
                key_path, password = FOLDER / "test_key.key", None
        if "twofish" in path.name:
            check(path.name, driver("dump", path, password), "error unsupported-twofish\n")
        else:
            same(path.name, path, password, key_path)


# ---- What has to be refused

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
        ("M twice", {"items": argon2_items(ARGON2D) + [(5, b"M", b"\0" * 8)]}, "damaged-header"),
        ("other derivation", {"items": argon2_items(b"x" * 16)}, "unsupported-derivation"),
        ("no lanes", {"items": argon2_items(ARGON2D, lanes=0)}, "damaged-header"),
        ("no passes", {"items": argon2_items(ARGON2D, passes=0)}, "damaged-header"),
        ("too little memory", {"items": argon2_items(ARGON2D, memory=8192, lanes=2)}, "damaged-header"),
        ("something behind", {"tail": b"\0"}, "damaged-end"),
        ("no gzip", {"pack": lambda text: text}, "damaged-packing"),
        ("gzip cut", {"pack": lambda text: gzip.compress(text)[:-1]}, "damaged-packing"),
        ("gzip twice", {"pack": lambda text: gzip.compress(text) * 2}, "damaged-packing"),
    ]:
        refused(name, seal(good, **changes), error)
    # Costs that would take hours or all memory: the file only says them, so its key is not right, and it must not come to that.
    for name, items, error in [
        ("memory", {"memory": 2**40}, "too-costly-memory"), ("all memory", {"memory": 2**64 - 1}, "too-costly-memory"),
        ("passes", {"passes": 2**63}, "too-costly-mixing"),
    ]:
        base = argon2_items(ARGON2D, **items)
        original = sealing.transformed
        sealing.transformed = lambda *_: bytes(32)
        refused(name, seal(good, items=base), error)
        refused("rounds", seal(good, items=aes_items(rounds=2**60)), "too-costly-rounds")
        sealing.transformed = original
    bomb = lambda text: gzip.compress(text)[:-4] + struct.pack("<I", 2**32 - 1)
    refused("says 4 GiB", seal(good, pack=bomb), "too-costly-content")
    lies = lambda text: gzip.compress(text)[:-4] + struct.pack("<I", 100)
    refused("says 100 bytes", seal(good, pack=lies), "damaged-packing")

    for name, payload, error in [
        ("Salsa20", small(stream=2), "unsupported-stream"),
        ("no fields", b"", "damaged-fields"),
        ("no last field", sealing.field(1, b"\3\0\0\0"), "damaged-fields"),
        ("CDATA", small("<String><Key>a</Key><Value><![CDATA[b]]></Value></String>"), "unsupported-mixed-text"),
        ("text beside elements", small("text<String/>"), "unsupported-mixed-text"),
        ("DOCTYPE", content(b'<!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>'), "damaged-document"),
        ("unknown entity", small("<String><Key>&b;</Key></String>"), "damaged-document"),
        ("crossed tags", small("<a><b></a></b>"), "damaged-document"),
        ("no end", content(b"<KeePassFile><Root>"), "damaged-document"),
        ("no document", content(b""), "damaged-document"),
        ("two documents", content(b"<a></a><b></b>"), "damaged-document"),
        ("not UTF-8", small("<a>").replace(b"<a>", b"<a>\xff</a>"), "damaged-document"),
        ("no Base64", small('<String><Value Protected="True">*</Value></String>'), "damaged-protected"),
        ("odd Protected", small('<String><Value Protected="1">AA==</Value></String>'), "damaged-protected"),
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
            check("damaged", driver("damage", path, b"pass"), f"tried {size * 9 + 1} accepted 0\n")
    # Inside a file whose codes are right, any content must give an answer, whatever it is.
    payload = everything(rng, 2)
    path = WORK / "odd.kdbx"
    for _ in range(300):
        odd = bytearray(payload[:20_000] if rng.random() < 0.5 else payload)
        for _ in range(rng.randrange(1, 4)):
            place = rng.randrange(len(odd))
            odd[place:place + rng.randrange(3)] = rng.choice([b"<", b">", b"/", b"\"", b"&", b"", b"\xff", rng.randbytes(2)])
        path.write_bytes(seal(bytes(odd), items=aes_items(rounds=1)))
        found = driver("dump", path, b"pass")
        check("odd content", found.startswith("crash"), False)


try:
    own_files()
    key_files()
    by_keepassxc()
    by_keepass_rs()
    wrong_files()
    damaged_files()
finally:
    shutil.rmtree(WORK)
print(f"{checks} checks, {len(failures)} failed")
sys.exit(bool(failures))
