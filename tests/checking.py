"""What the test scripts share: the folder that they write into, the two programs, and the counts."""

import atexit
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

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
    skipped.append(what)
    print(f"skipped {what}: {reason}")


def report(what):
    print(f"{what}: {executed} checks, {len(failures)} failed, {len(skipped)} groups of checks skipped")
    sys.exit(bool(failures))


def run(*arguments, typed=b"", timeout=600):
    """The status and both outputs."""
    done = subprocess.run([str(argument) for argument in arguments], input=typed, capture_output=True, env=ENVIRONMENT,
                          cwd=WORK, timeout=timeout)
    return done.returncode, done.stdout.decode(), done.stderr.decode()


def dump(path, password=b"pass", key_file=None):
    return run(BUILT / "driver", "dump", path, "-" if password is None else password.hex(), key_file or "-")


def is_read(lines):
    return 0, "".join(line + "\n" for line in lines), ""


def is_refused(error):
    return 1, f"error {error}\n", ""
