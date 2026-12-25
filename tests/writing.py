"""Saves files and compares them, as whole trees, with what they were: by pykeepass, by KeePassXC, and part by part.

Usage: writing.py
"""

import random
import shutil
import struct

import sealing
from checking import BUILT, WORK, check, dump, report, run, skip
from lxml import etree
from pykeepass import PyKeePass
from sealing import AES256, ARGON2D, ARGON2ID, CHACHA20, Stream, aes_items, argon2_items, content, seal
from trees import complete, everything

SEED, IV, DERIVATION = 4, 7, 11
PUBLIC_DATA = (12, sealing.dictionary([(0x18, b"n", b"v")]))


def header_fields(file):
    """The fields of the header in their order, and what is behind them."""
    fields, place = [], 12
    while True:
        number, size = struct.unpack_from("<BI", file, place)
        fields.append((number, file[place + 5:place + 5 + size]))
        place += 5 + size
        if number == 0:
            return fields


def without_salt(derivation):
    start = derivation.index(b"\1\0\0\0S") + 5
    (size,) = struct.unpack_from("<I", derivation, start)
    return derivation[:start + 4] + derivation[start + 4 + size:], derivation[start + 4:start + 4 + size]


def random_parts(file):
    """The seed, the initialization vector and the salt."""
    fields = dict(header_fields(file))
    return fields[SEED], fields[IV], without_salt(fields[DERIVATION])[1]


def kept_parts(file):
    """The start of the file and all fields of the header, with only the lengths of what is drawn at random."""
    kept = [file[:12]]
    for number, value in header_fields(file):
        if number in (SEED, IV):
            value = len(value)
        if number == DERIVATION:
            value = without_salt(value)[0]
        kept.append((number, value))
    return kept


def tree(path, password, key_file):
    """The whole document as pykeepass decrypts it, and the attachments in front of it, with their flags."""
    vault = PyKeePass(str(path), password=password and password.decode(), keyfile=key_file and str(key_file))
    attached = [bytes(binary.data) for binary in vault.kdbx.body.payload.inner_header.get("binary", [])]
    return etree.tostring(vault.tree, method="c14n"), attached


def exported(path, password, key_file):
    """The document as KeePassXC writes it. It adds the time of now to custom data, whose items it has in no order."""
    options = ["--key-file", key_file] if key_file else []
    status, output, error = run("keepassxc-cli", "export", *options, path, typed=password + b"\n")
    if status:
        raise RuntimeError(error)
    root = etree.fromstring(output.encode(), etree.XMLParser(remove_blank_text=True))
    for custom in root.iter("CustomData"):
        items = [item for item in custom if item.findtext("Key") != "_LAST_MODIFIED"]
        custom[:] = sorted(items, key=lambda item: item.findtext("Key"))
    return etree.tostring(root, encoding="unicode", pretty_print=True).splitlines()


def saved(name, path, password=b"pass", key_file=None, is_known=True):
    old = path.read_bytes()
    check(f"{name}: saved", run(BUILT / "driver", "save", path, password.hex(), key_file or "-"), (0, "", ""))
    new_path = path.with_name(path.name + ".new")
    new = new_path.read_bytes()
    check(f"{name}: the header", kept_parts(new), kept_parts(old))
    for part, before, after in zip(["seed", "vector", "salt"], random_parts(old), random_parts(new)):
        check(f"{name}: a new {part}", (len(after), after != before), (len(before), True))
    check(f"{name}: the view", dump(new_path, password, key_file), dump(path, password, key_file))
    if is_known:
        check(f"{name}: the tree", tree(new_path, password, key_file), tree(path, password, key_file))
    return new_path


def every_kind():
    rng = random.Random(1)
    path, key_path = WORK / "own.kdbx", WORK / "own.key"
    key_path.write_bytes(b"k" * 32)
    has_keepassxc = shutil.which("keepassxc-cli")
    if not has_keepassxc:
        skip("KeePassXC reads what is saved", "keepassxc-cli is not here")
    for derivation, items in {"argon2d": argon2_items(ARGON2D), "argon2id": argon2_items(ARGON2ID), "aes": aes_items()}.items():
        for cipher_name, cipher in {"aes": AES256, "chacha20": CHACHA20}.items():
            for is_packed in (True, False):
                for minor in (0, 1):
                    for key_file in (None, key_path):
                        name = f"{derivation} {cipher_name} packed={is_packed} 4.{minor} key file={bool(key_file)}"
                        extra = [PUBLIC_DATA]
                        made_up = content(complete(Stream(b"i" * 64)), [b"attached"])
                        for payload in (everything(rng), made_up):
                            path.write_bytes(seal(payload, cipher=cipher, items=items, is_packed=is_packed, minor=minor,
                                                  key=key_file.read_bytes() if key_file else b"", extra=extra))
                            new_path = saved(name, path, key_file=key_file)
                        if has_keepassxc:
                            check(f"{name}: KeePassXC", exported(new_path, b"pass", key_file), exported(path, b"pass", key_file))


def unknown_fields():
    path = WORK / "unknown.kdbx"
    items = argon2_items(ARGON2D) + [(0x71, b"x", b"new")]
    path.write_bytes(seal(everything(random.Random(2)), extra=[PUBLIC_DATA, (99, b"unknown")], items=items, version=b"\x07\x01"))
    saved("fields that nobody knows", path, is_known=False)


every_kind()
unknown_fields()
report("writing")
