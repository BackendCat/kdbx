"""What the test scripts share: the folder that they write into, the two programs, the counts, and how others read a file."""

import array
import atexit
import fcntl
import os
import shutil
import subprocess
import sys
import tempfile
import termios
from pathlib import Path

from lxml import etree
from pykeepass import PyKeePass

BUILT = Path(os.environ.get("KDBX_BUILT", Path(__file__).parent.parent / ".scratch/unproved"))
WORK = Path(tempfile.mkdtemp(prefix="kdbx-", dir=os.environ.get("KDBX_WORK")))
atexit.register(shutil.rmtree, WORK)
ENVIRONMENT = {"PATH": os.environ["PATH"], "HOME": str(WORK), "LANG": "C.UTF-8", "QT_QPA_PLATFORM": "offscreen"}

executed = 0
failures = []
skipped = []


def check(name, found, expected):
    global executed
    executed += 1
    if found != expected:
        failures.append(name)
        print(f"FAILED {name}\n  found    {str(found)[:600]}\n  expected {str(expected)[:600]}")


def skip(what, reason):
    """On a build server everything is there, so a skipped group is a failure."""
    skipped.append(what)
    if "CI" in os.environ:
        failures.append(what)
    print(f"skipped {what}: {reason}")


def report(what):
    print(f"{what}: {executed} checks, {len(failures)} failed, {len(skipped)} groups of checks skipped")
    sys.exit(bool(failures))


def run(*arguments, typed=b"", timeout=600):
    """The status and both outputs."""
    done = subprocess.run([str(argument) for argument in arguments], input=typed, capture_output=True, env=ENVIRONMENT,
                          cwd=WORK, timeout=timeout)
    return done.returncode, done.stdout.decode(), done.stderr.decode()


def wait_until_it_has_read(pipe):
    """Until all of its input so far is taken. The program has read the file before that."""
    left = array.array("i", [1])
    while left[0]:
        fcntl.ioctl(pipe, termios.FIONREAD, left)


def saved_by_keepassxc(*arguments, typed):
    """KeePassXC 2.7.10 and 2.8.0 fail to write one file in about 500, by chance and before they change it. So it may try again."""
    for _ in range(5):
        status, output, error = run("keepassxc-cli", *arguments, typed=typed)
        if "Cannot process 0 length data" not in error:
            break
    return status, output, error


def dump(path, password=b"pass", key_file=None):
    return run(BUILT / "driver", "dump", path, "-" if password is None else password.hex(), key_file or "-")


def is_read(lines):
    return 0, "".join(line + "\n" for line in lines), ""


def is_refused(error):
    return 1, f"error {error}\n", ""


def opened(path, password=b"pass", key_file=None):
    return PyKeePass(str(path), password=password and password.decode(), keyfile=key_file and str(key_file))


def tree(path, password, key_file):
    """The whole document as pykeepass decrypts it, and the attachments in front of it, with their flags."""
    vault = opened(path, password, key_file)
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
