"""Changes files with the program, and compares each as a whole with the old one: the tree, the header, the attachments and
what has to be random.

Usage: whole.py. With `keepassxc-cli` also files that KeePassXC wrote, and copies that it merges.
"""

import base64
import shutil
import time

import tracing
from checking import BUILT, WORK, check, opened, report, run, saved_by_keepassxc, skip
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
    kind, *parts = edit
    expected = Model(old_path, start)
    if kind == "add":
        known = {it.findtext("UUID") for it in expected.entries()}
        expected.new_id = next(it.findtext("UUID") for it in found.entries() if it.findtext("UUID") not in known)
        changed_id = expected.new_id
    else:
        changed_id = expected.entry(parts[0]).findtext("UUID")
        if expected.meta.findtext("RecycleBinUUID") != found.meta.findtext("RecycleBinUUID"):
            expected.new_id = found.meta.findtext("RecycleBinUUID")
    changed = next(it for it in found.entries() if it.findtext("UUID") == changed_id)
    expected.now = min(end, max(start, time_of(changed)))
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


def unchanged_bytes():
    """A tree comparison would miss changes to quotes, spaces, line ends, entities and comments."""
    unknown = (b"""<Unknown x='A'   y="2">\r\n<!--before--><Unfamiliar>an &amp; &#x41;</Unfamiliar>"""
               + b"<More><Nested /></More>" * 1300 + b"<!--after-->\r\n</Unknown>")
    xml = complete(Stream(b"i" * 64)).replace(b'<Unknown a="1">kept Bank</Unknown>', unknown)
    data = seal(content(xml, [b"attached"]))
    for command, typed, copies in [(["edit", "--title", "New", FILE, "Bank"], b"", 2),
                                    (["add", FILE, "New"], b"made up\n", 1), (["remove", FILE, "Bank"], b"", 1)]:
        fresh_folder(data)
        FILE.with_suffix(".kdbx.span").write_bytes(unknown)
        check(f"{command[0]} with an unknown subtree", run(PROGRAM, *command, typed=b"pass\n" + typed)[0], 0)
        check(f"{command[0]} keeps its exact bytes", run(BUILT / "driver", "count", FILE, b"pass".hex(), "-"),
              (0, f"{copies}\n", ""))


def pruning():
    """Remove adjacent runs on either side of pieces that belong to neither version."""
    gap = b"\n<!--middle-->  <Unknown keep='yes'/>\r\n"
    versions = [f"<Entry><String><Key>Title</Key><Value>old {n}</Value></String></Entry>".encode() for n in range(400)]
    history = b"<History>" + b"".join(versions[:100]) + gap + b"".join(versions[100:]) + b"</History>"
    xml = complete(Stream(b"i" * 64), max_items=2).replace(b"<History/>", history)
    fresh_folder(seal(content(xml, [b"attached"])))
    status, out, _ = run(PROGRAM, "edit", "--title", "New", FILE, "Server", typed=b"pass\n")
    check("large history", (status, "removed: 399." in out), (0, True))
    FILE.with_suffix(".kdbx.span").write_bytes(b"<History>" + gap + versions[-1])
    check("kept the intervening bytes and last old title", run(BUILT / "driver", "count", FILE, b"pass".hex(), "-"),
          (0, "1\n", ""))


def long_value():
    """An edit copies the value into history and shifts the stream of the next entry."""
    password = "a" * 24577

    class LongPassword(Stream):
        def protect(self, data):
            return super().protect(password.encode() if data == b"password Bank" else data)

    fresh_folder(seal(content(complete(LongPassword(b"i" * 64)), [b"attached"])))
    check("edit with a long protected value", run(PROGRAM, "edit", "--title", "New", FILE, "Bank", typed=b"pass\n")[0], 0)
    for title, expected in [("New", password), ("Server", "password Server")]:
        lines = run(PROGRAM, "show", "--reveal", FILE, title, typed=b"pass\n")[1].splitlines()
        check(f"the password of {title} after the edit", [line for line in lines if line.startswith("  Password")],
              [f"  Password: {expected}"])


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


def keepassxc(*arguments, typed=b""):
    status, _, error = saved_by_keepassxc(*arguments, typed=b"pass\n" + typed)
    if status:
        raise RuntimeError(f"{arguments}: {error}")


def written_by_keepassxc():
    """A file as KeePassXC writes it, with an earlier version of its making, custom data and attachments, is changed here."""
    attached = WORK / "attached.bin"
    attached.write_bytes(bytes(range(256)) * 5000)
    fresh_folder(seal(content(complete(Stream(b"i" * 64)), [b"attached"])))
    keepassxc("edit", "-p", FILE, "Bank", typed=b"by KeePassXC\n")
    keepassxc("attachment-import", FILE, "Bank", "large.bin", attached)
    keepassxc("add", "-u", "me", "-p", FILE, "Работа/Of KeePassXC", typed=b"another\n")
    # KeePassXC leaves out what it does not know, so this tells who wrote the file.
    check("the file is KeePassXC's", Model(FILE).tree.find(".//Unknown"), None)
    check("it has custom data", len(list(Model(FILE).tree.iter("CustomData"))) > 1, True)

    def index(title):
        return [it.findtext("String[Key='Title']/Value") for it in Model(FILE).entries()].index(title)

    seen = [{drawn} for drawn in draws(FILE)]
    changed("KeePassXC's file, edit", seen, ["edit", "--title", "B", "--password", FILE, "Bank"], b"pass\nnew one\n",
            "set", index("Bank"), [("Title", "B", False), ("Password", "new one", True)])
    changed("KeePassXC's file, remove", seen, ["remove", FILE, "Работа/Of KeePassXC"], b"pass\n", "recycle", index("Of KeePassXC"))
    changed("KeePassXC's file, add", seen, ["add", FILE, "One more"], b"pass\nsecret\n", "add", 0,
            [("Title", "One more", False), ("Password", "secret", True), ("UserName", "", False), ("URL", "", False), ("Notes", "", False)])
    brought_out = WORK / "brought-out.bin"
    keepassxc("attachment-export", FILE, "B", "large.bin", brought_out)
    check("KeePassXC brings the attachment out", brought_out.read_bytes() == attached.read_bytes(), True)
    lines = run(PROGRAM, "show", "--reveal", "--history", FILE, "B", typed=b"pass\n")[1].splitlines()
    check("all passwords of the entry", [line for line in lines if "Password" in line],
          ["  Password: new one", "  Password: password Bank", "  Password: by KeePassXC", "  Password: by KeePassXC"])


def merged():
    """A change, an addition and a removal win over an older copy, on whose side another entry was changed by KeePassXC. It makes
    no difference which of the two is merged into the other one."""
    for into_the_older in (True, False):
        fresh_folder(seal(content(complete(Stream(b"i" * 64)), [b"attached"])))
        older = FOLDER / "older.kdbx"
        older.write_bytes(FILE.read_bytes())
        for arguments, typed in [(["edit", "--password", FILE, "Bank"], b"mine\n"), (["add", FILE, "One more"], b"new\n"),
                                 (["remove", FILE, "Работа/Server"], b"")]:
            check(f"before the merge: {arguments[0]}", run(PROGRAM, *arguments, typed=b"pass\n" + typed)[0], 0)
        keepassxc("edit", "-p", older, "Почта", typed=b"theirs\n")
        both = [older, FILE] if into_the_older else [FILE, older]
        keepassxc("merge", "--same-credentials", *both)
        name = f"merged into the {'older' if into_the_older else 'newer'} one"
        listed = run(PROGRAM, "list", both[0], typed=b"pass\n")[1].splitlines()
        check(f"{name}: each entry once, in its place", sorted(line[3:] for line in listed),
              sorted(["Почта", "Bank", "One more", "Работа/Deep/Deep one", "Recycle Bin/Old one", "Recycle Bin/Server"]))
        for entry, password in [("Bank", "mine"), ("One more", "new"), ("Почта", "theirs")]:
            lines = run(PROGRAM, "show", "--reveal", both[0], entry, typed=b"pass\n")[1].splitlines()
            check(f"{name}: the password of {entry}", [line for line in lines if line.startswith("  Password")], [f"  Password: {password}"])


def example():
    """The program of the README changes the entry with this title, though earlier versions of another one stand before it."""
    path, new_path = WORK / "example.kdbx", WORK / "example-new.kdbx"
    path.write_bytes(seal(content(complete(Stream(b"i" * 64)), [b"attached"])))

    def passwords(path):
        return [(it.title, it.password, [old.password for old in it.history]) for it in opened(path).entries]

    # A directory of prebuilt programs may only have the new_password example.
    titles = BUILT / "titles"
    if titles.is_file():
        for ending in (b"\n", b"\r\n"):
            status, out, err = run(titles, path, typed=b"pass" + ending)
            check(f"titles with {ending!r}", (status, '"Bank"' in out.splitlines(), err), (0, True, ""))

    before = passwords(path)
    place = [title for title, _, _ in before].index("Bank")
    check("an entry with earlier versions comes first", any(history for _, _, history in before[:place]), True)
    check("the example", run(BUILT / "new_password", path, "Bank", new_path, typed=b"pass\nnew one\n"), (0, "", ""))
    title, password, history = before[place]
    check("it changed this entry alone", passwords(new_path), [*before[:place], (title, "new one", [*history, password]), *before[place + 1:]])
    written = new_path.read_bytes()
    check("the example, a name that is taken", (run(BUILT / "new_password", path, "Bank", new_path, typed=b"pass\nnewer\n")[0], new_path.read_bytes() == written), (1, True))
    new_path.unlink()
    for name, title, typed, status in [
        ("no such title", "Nobody", b"pass\nnew\n", 1),
        ("a second line of a password", "Bank", b"pass\nlogin: me\nnew\n", 2),
        ("a cut last line", "Bank", b"pass\npart", 2),
        ("invalid bytes after the last line", "Bank", b"pass\nnew\n\xff", 2),
    ]:
        output = new_path.with_name(name)
        check(f"the example, {name}", (run(BUILT / "new_password", path, title, output, typed=typed)[0], output.exists()), (status, False))
    check("the example, Windows newlines", run(BUILT / "new_password", path, "Bank", new_path, typed=b"pass\r\nnew one\r\n"), (0, "", ""))
    check("the example, no carriage return", passwords(new_path)[place][1], "new one")


every_kind()
unchanged_bytes()
pruning()
long_value()
after_an_error()
example()
if shutil.which("keepassxc-cli"):
    written_by_keepassxc()
    merged()
else:
    skip("files of KeePassXC and its merges", "keepassxc-cli is not here")
report("whole files")
