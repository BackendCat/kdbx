"""Writes KDBX 4 files from parts, right or wrong ones, after https://keepass.info/help/kb/kdbx.html."""

import base64
import gzip
import hashlib
import hmac
import os
import struct
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from Cryptodome.Cipher import AES, ChaCha20

HERE = Path(__file__).parent

AES256 = bytes.fromhex("31c1f2e6bf714350be5805216afc5aff")
CHACHA20 = bytes.fromhex("d6038a2b8b6f4cb5a524339a31dbb59a")
TWOFISH = bytes.fromhex("ad68f29f576f4bb9a36ad47af965346c")
AES_KDF = bytes.fromhex("c9d9f39a628a4460bf740d08c18a4fea")
ARGON2D = bytes.fromhex("ef636ddf8c29444b91f7a9a403e30a0c")
ARGON2ID = bytes.fromhex("9e298b1956db4773b23dfc3ec6f0a1e6")
SIGNATURE = bytes.fromhex("03d9a29a67fb4bb5")


def sha256(text):
    return hashlib.sha256(text).digest()


def sha512(text):
    return hashlib.sha512(text).digest()


def field(number, value):
    return bytes([number]) + struct.pack("<I", len(value)) + value


def dictionary(items, version=b"\x00\x01"):
    written = b"".join(
        bytes([kind]) + struct.pack("<I", len(name)) + name + struct.pack("<I", len(value)) + value
        for kind, name, value in items
    )
    return version + written + b"\x00"


def argon2_items(kind, salt=b"s" * 32, memory=64 * 1024, passes=2, lanes=2, version=0x13):
    return [
        (0x42, b"$UUID", kind),
        (0x42, b"S", salt),
        (0x04, b"P", struct.pack("<I", lanes)),
        (0x05, b"M", struct.pack("<Q", memory)),
        (0x05, b"I", struct.pack("<Q", passes)),
        (0x04, b"V", struct.pack("<I", version)),
    ]


def aes_items(seed=b"k" * 32, rounds=1000):
    return [(0x42, b"$UUID", AES_KDF), (0x05, b"R", struct.pack("<Q", rounds)), (0x42, b"S", seed)]


def transformed(items, composite):
    values = {name: value for _, name, value in items}
    if values[b"$UUID"] == AES_KDF:
        cipher = AES.new(values[b"S"], AES.MODE_ECB)
        for _ in range(struct.unpack("<Q", values[b"R"])[0]):
            composite = cipher.encrypt(composite)
        return sha256(composite)
    kind = Type.ID if values[b"$UUID"] == ARGON2ID else Type.D
    (memory,), (passes,) = struct.unpack("<Q", values[b"M"]), struct.unpack("<Q", values[b"I"])
    (lanes,), (version,) = struct.unpack("<I", values[b"P"]), struct.unpack("<I", values[b"V"])
    return hash_secret_raw(composite, values[b"S"], passes, memory // 1024, lanes, 32, kind, version)


class Stream:
    """The cipher of the protected values. It goes on from value to value."""

    def __init__(self, key):
        whole = sha512(key)
        self.cipher = ChaCha20.new(key=whole[:32], nonce=whole[32:44])

    def protect(self, text):
        return base64.b64encode(self.cipher.encrypt(text)).decode()


def content(document, binaries=(), stream_key=b"i" * 64, stream=3):
    fields = field(1, struct.pack("<I", stream)) + field(2, stream_key)
    fields += b"".join(field(3, b"\x01" + binary) for binary in binaries)
    return fields + field(0, b"") + document


def seal(payload, password=b"pass", key=b"", cipher=AES256, items=None, is_packed=True, minor=1, block=1 << 20,
         extra=(), drop=(), pack=None, tail=b"", major=4, version=b"\x00\x01", is_computable=True):
    """`is_computable` is false for parameters that nobody can derive a key with. The reader has to refuse them before that.
    `version` is that of the dictionary."""
    items = items or argon2_items(ARGON2D)
    master = os.urandom(32)
    iv = os.urandom(12 if cipher == CHACHA20 else 16)
    fields = [(2, cipher), (3, struct.pack("<I", int(is_packed))), (4, master), (7, iv), (11, dictionary(items, version))]
    fields = [(number, value) for number, value in fields if number not in drop] + list(extra)
    head = SIGNATURE + struct.pack("<HH", minor, major)
    head += b"".join(field(number, value) for number, value in fields)
    head += field(0, b"\r\n\r\n")

    composite = sha256((sha256(password) if password is not None else b"") + key)
    moved = transformed(items, composite) if is_computable else bytes(32)
    base = sha512(master + moved + b"\x01")

    def code(number, message):
        return hmac.new(sha512(struct.pack("<Q", number) + base), message, hashlib.sha256).digest()

    packed = pack(payload) if pack else gzip.compress(payload, mtime=0) if is_packed else payload
    if cipher == CHACHA20:
        text = ChaCha20.new(key=sha256(master + moved), nonce=iv).encrypt(packed)
    else:
        missing = 16 - len(packed) % 16
        text = AES.new(sha256(master + moved), AES.MODE_CBC, iv).encrypt(packed + bytes([missing]) * missing)

    written = head + sha256(head) + code(2**64 - 1, head)
    blocks = [text[start:start + block] for start in range(0, len(text), block)] + [b""]
    for number, part in enumerate(blocks):
        size = struct.pack("<I", len(part))
        written += code(number, struct.pack("<Q", number) + size + part) + size + part
    return written + tail
