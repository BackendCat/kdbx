"""Changes files with the program, and compares each as a whole with the old one: the tree, the header, the attachments and
what has to be random.

Usage: whole.py
"""

import base64
import shutil
import time

import tracing
from checking import BUILT, WORK, check, opened, report, run, skip
from headers import kept_parts, random_parts
from model import Model, difference, text_of
from sealing import AES256, ARGON2D, ARGON2ID, CHACHA20, Stream, aes_items, argon2_items, content, seal
from trees import complete

PROGRAM = BUILT / "kdbx_cli"
FOLDER = WORK / "whole"
FILE = FOLDER / "vault.kdbx"
YEAR_1970 = 62_135_596_800


def draws(path):
    """Everything in a file that is drawn at random for each save: also the key of the protected values."""
    inner = opened(path).kdbx.body.payload.inner_header
    return *random_parts(path.read_bytes()), bytes(inner.protected_stream_key.data)


def inner_header(path):
    """The attachments with their flags, and which stream the values are protected with."""
    inner = opened(path).kdbx.body.payload.inner_header
    return inner.protected_stream_id.data, [bytes(binary.data) for binary in inner.get("binary", [])]


def is_fresh(name, path, seen):
    for part, drawn, others in zip(["seed", "vector", "salt", "inner key"], draws(path), seen):
        check(f"{name}: a new {part}", drawn in others, False)
        others.add(drawn)


def time_of(entry):
    text = entry.findtext("Times/LastModificationTime")
    return int.from_bytes(base64.b64decode(text), "little") - YEAR_1970


def changed(name, seen, arguments, typed, *edit):
    old_path = WORK / "old.kdbx"
    old_path.write_bytes(FILE.read_bytes())
    backups = set(FOLDER.glob("*.bak"))
    start = int(time.time())
    done = run(PROGRAM, *arguments, typed=typed)
    end = int(time.time())
    check(f"{name}: done", (done[0], done[2]), (0, ""))
    found = Model(FILE)
    times = [time_of(entry) for entry in found.entries() if entry.find("Times/LastModificationTime") is not None]
    now = max(times)
    check(f"{name}: the time is now", start <= now <= end, True)
    kind, *parts = edit
    expected = Model(old_path, now)
    if kind == "add":
        known = {it.findtext("UUID") for it in expected.entries()}
        expected.new_id = next(it.findtext("UUID") for it in found.entries() if it.findtext("UUID") not in known)
    elif expected.meta.findtext("RecycleBinUUID") != found.meta.findtext("RecycleBinUUID"):
        expected.new_id = found.meta.findtext("RecycleBinUUID")
    getattr(expected, kind)(*parts)
    check(f"{name}: the tree", difference(text_of(found.tree), text_of(expected.tree)), None)
    check(f"{name}: the header", kept_parts(FILE.read_bytes()), kept_parts(old_path.read_bytes()))
    check(f"{name}: the attachments", inner_header(FILE), inner_header(old_path))
    new = set(FOLDER.glob("*.bak")) - backups
    check(f"{name}: the backup", [path.read_bytes() == old_path.read_bytes() for path in new], [True])
    is_fresh(name, FILE, seen)
    if shutil.which("keepassxc-cli"):
        check(f"{name}: KeePassXC", run("keepassxc-cli", "ls", FILE, typed=b"pass\n")[0], 0)


def fresh_folder(file):
    shutil.rmtree(FOLDER, ignore_errors=True)
    FOLDER.mkdir()
    FILE.write_bytes(file)


def every_kind():
    for derivation, items in {"argon2d": argon2_items(ARGON2D), "argon2id": argon2_items(ARGON2ID), "aes": aes_items()}.items():
        for cipher in (AES256, CHACHA20):
            for is_packed, minor, has_bin in [(True, 1, True), (False, 0, False)]:
                payload = content(complete(Stream(b"i" * 64), has_bin=has_bin), [b"attached"])
                fresh_folder(seal(payload, cipher=cipher, items=items, is_packed=is_packed, minor=minor))
                name = f"{derivation}, {'AES' if cipher == AES256 else 'ChaCha20'}, 4.{minor}"
                seen = [{drawn} for drawn in draws(FILE)]
                changed(f"{name}, edit", seen, ["edit", "--title", "B & <b>", "--password", FILE, "Bank"], b"pass\nnew one\n",
                        "set", 3, [("Title", "B & <b>", False), ("Password", "new one", True)])
                # Bank has an earlier version by now, so Server is one further.
                changed(f"{name}, remove", seen, ["remove", FILE, "Работа/Server"], b"pass\n", "recycle", 5)
                changed(f"{name}, add", seen, ["add", "--user-name", "me", FILE, "One more"], b"pass\nsecret\n", "add", 0,
                        [("Title", "One more", False), ("UserName", "me", False), ("Password", "secret", True), ("URL", "", False),
                         ("Notes", "", False)])


def after_an_error():
    """A save that failed after its file was written, and the next one, share nothing that has to be random."""
    old = seal(content(complete(Stream(b"i" * 64)), [b"attached"]))
    fresh_folder(old)
    failed = WORK / "failed.kdbx"

    def keep_and_disturb(_, call, __):
        if call != "renameat2" or failed.exists():
            return
        (written,) = FOLDER.glob(".*saving*")
        failed.write_bytes(written.read_bytes())
        FILE.write_bytes(old + b"x")

    edit = [PROGRAM, "edit", "--title", "B", FILE, "Bank"]
    status = tracing.trace(edit, b"pass\n", WORK, keep_and_disturb)
    (disturbed,) = FOLDER.glob("*.bak")
    check("the first save fails", (status, disturbed.read_bytes() == old + b"x"), (4, True))
    FILE.write_bytes(old)
    seen = [{drawn} for drawn in draws(FILE)]
    is_fresh("the save that failed", failed, seen)
    check("the next save", run(*edit, typed=b"pass\n")[0], 0)
    is_fresh("the next save", FILE, seen)


if not shutil.which("keepassxc-cli"):
    skip("KeePassXC opens what is changed", "keepassxc-cli is not here")
every_kind()
after_an_error()
report("whole files")
