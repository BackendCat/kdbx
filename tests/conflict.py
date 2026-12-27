"""Replay the conflict walkthrough in a private terminal. Invented data only."""
from pathlib import Path
import os
import pty
import select
import shlex
import subprocess
import sys
import tempfile
import termios
import time

from pykeepass import PyKeePass
from survival import database, Version

ROOT = Path(__file__).resolve().parents[1]
A = Path("Sync/My Vault.kdbx")
B = Path("Sync/My Vault.sync-conflict-20261226-150000-PHONE.kdbx")


def prepare():
    A.parent.mkdir()
    A.write_bytes(database([(1, [Version(200, "wanted")])], limit=0))
    B.write_bytes(database([(1, [Version(300, "old", notes="keep me")])], limit=0))
    return A.read_bytes(), B.read_bytes()


def terminal(script, answers):
    wrapper = ROOT / "programs/kdbx_cli/kdbx.sh"
    script = script.replace("./kdbx.sh", shlex.quote(str(wrapper)))
    script = script.replace("keepassxc-cli ", shlex.quote(sys.argv[2]) + " ")
    master, slave = pty.openpty()
    before = termios.tcgetattr(slave)
    output = b""
    try:
        with subprocess.Popen(["/bin/bash", "-c", script], stdin=slave, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as process:
            try:
                for answer in answers:
                    line = b""
                    while not line.endswith(b": "):
                        assert select.select([process.stdout], [], [], 10)[0], output
                        byte = os.read(process.stdout.fileno(), 1)
                        assert byte, output
                        output += byte
                        line = b"" if byte == b"\n" else line + byte
                        # KeePassXC can print the prompt before it switches off echo.
                        if line.startswith(b"Enter password to unlock ") and line.endswith(b": "):
                            deadline = time.monotonic() + 10
                            while termios.tcgetattr(slave)[3] & termios.ECHO:
                                assert time.monotonic() < deadline, output
                                time.sleep(0.01)
                        elif line.endswith(b": ") and termios.tcgetattr(slave)[3] & termios.ECHO:
                            line = b""
                    os.write(master, answer + b"\n")
                output += process.communicate(timeout=15)[0]
            finally:
                if process.poll() is None:
                    os.close(master)
                    master = None
        assert termios.tcgetattr(slave) == before
        assert b"wanted" not in output
        print(process.returncode, output.decode().strip())
        return process.returncode, output
    finally:
        os.close(slave)
        if master is not None:
            os.close(master)


def check():
    originals = prepare()
    doc = (ROOT / "docs/lost.md").read_text()
    script = doc.split("<!-- conflict -->\n```sh\n")[1].split("```")[0]
    same = script.replace(str(B), str(A))
    status, text = terminal(same, [])
    assert status and b"lost status" not in text
    Path("result").rmdir()
    status, text = terminal(script, [b"pass"] * 5)
    assert status == 5 and b"lost status 5" in text and b"password at field 2" in text
    assert originals == (Path("result/A").read_bytes(), Path("result/B").read_bytes())
    result = Path("result/MERGED")
    data = result.read_bytes()
    entry, = PyKeePass(result, password="pass").entries
    assert entry.password == "old" and entry.notes == "keep me" and not entry.history
    # Single file mode has no evidence left.
    assert terminal("./kdbx.sh lost result/MERGED", [b"pass"])[0] == 0
    status, text = terminal(script, [])
    assert status != 0 and b"lost status" not in text
    repair = doc.split("<!-- work -->\n```sh\n")[1].split("```")[0]
    assert terminal(repair, [b"pass"])[0] == 0
    assert Path("repair/WORK").read_bytes() == data
    edit = "./kdbx.sh edit --password repair/WORK --number 1"
    assert edit in doc
    assert terminal(edit, [b"pass", b"wanted", b"wanted"])[0] == 0
    entry, = PyKeePass("repair/WORK", password="pass").entries
    assert entry.password == "wanted" and entry.notes == "keep me"
    assert originals == (A.read_bytes(), B.read_bytes())
    assert originals == (Path("result/A").read_bytes(), Path("result/B").read_bytes())
    assert result.read_bytes() == data


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("enable assertions")
    assert len(sys.argv) == 3 and all(Path(s).is_absolute() for s in sys.argv[1:])
    with tempfile.TemporaryDirectory() as work:
        os.environ.update(HOME=work, KDBX_CLI=sys.argv[1], PATH="/usr/bin:/bin", LC_ALL="C")
        os.chdir(work)
        check()
    print("conflict walkthrough passed")
