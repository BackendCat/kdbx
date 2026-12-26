"""Run the CLI in a new process for each measurement, on made-up files only.

Usage: python tests/memory.py CLI [--limits | --compare OLD_CLI] [--check]
On Linux. Requires the packages for tests/compare.py and bash. Set KDBX_WORK
to a folder for temporary files. CSV sizes are bytes, limits and RSS are KiB.
The clock includes startup, key derivation, backup, read-back and replacement.
With --compare, run both binaries three times, alternating the order.
Use taskset to keep them on the same core on a machine with unlike cores.
"""

import argparse
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

from sealing import CHACHA20, Stream, content, seal
from trees import document, identity, string, times


def fixture(count, attached, noisy):
    stream = Stream(b"i" * 64)
    bodies = [f"<Group><UUID>{identity(count + 1)}</UUID><Name>Root</Name>"]
    for number in range(1, count + 1):
        versions = []
        for version in range(4):
            fields = (string("Title", f"item-{number}") + string("UserName", "made up") +
                      string("Password", f"made up {number} {version}", stream) +
                      string("URL", "https://example.org/") + string("Notes", "notes & more"))
            binary = '<Binary><Key>file.bin</Key><Value Ref="0"/></Binary>' if number == 1 and attached else ""
            versions.append(f"<Entry><UUID>{identity(number)}</UUID><IconID>1</IconID>{times(version)}"
                            f"{fields}{binary}<AutoType><Enabled>True</Enabled></AutoType>"
                            f"<CustomData><Item><Key>custom</Key><Value>{version}</Value></Item></CustomData>"
                            "<!--keep--><Unknown a='x' /></Entry>")
        bodies.append(versions[0][:-8] + "<History>" + "".join(versions[1:]) + "</History></Entry>")
    bodies.append("</Group>")
    xml = document("".join(bodies))
    binaries = []
    if attached:
        size = attached << 20
        binaries.append(random.Random(17).randbytes(size) if noisy else bytes(size))
    payload = content(xml, binaries)
    return seal(payload, cipher=CHACHA20), len(xml), len(payload)


# wait4 counts memory from before exec too. Run it in a fresh interpreter
# without the libraries and buffers that made the sample.
WATCH = """
import os
import sys
import time

start = time.monotonic()
pid = os.fork()
if pid == 0:
    os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
    os.execvp(sys.argv[1], sys.argv[1:])
_, status, usage = os.wait4(pid, 0)
print(usage.ru_maxrss, time.monotonic() - start, os.waitstatus_to_exitcode(status), usage.ru_utime + usage.ru_stime)
"""


def run(binary, root, original, arguments, limit):
    with tempfile.TemporaryDirectory(dir=root) as folder:
        path = Path(folder) / "made.kdbx"
        path.write_bytes(original)
        call = [binary, *(str(path) if arg == "FILE" else arg for arg in arguments)]
        # Measure the child alone, without inheriting the generator's peak.
        command = ["bash", "-c", 'ulimit -v "$1" || exit 125; shift; exec "$@"', "limit", str(limit), *call]
        typed = b"pass\nmade up\n" if arguments[0] == "add" else b"pass\n"
        result = subprocess.run([sys.executable, "-S", "-c", WATCH, *command], input=typed,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        rss, elapsed, code, cpu = result.stdout.split()
        status = int(code)
        error = result.stderr
        if status:
            if status == 125:
                raise RuntimeError("could not set memory limit")
            if status not in (-5, -6) and not (status == 2 and b"out of memory" in error):
                raise RuntimeError(f"{call} failed unexpectedly: {status}, {error[:300]}")
            if path.read_bytes() != original:
                raise RuntimeError(f"{call} changed the original on failure")
        elif arguments[0] in ("remove", "add", "edit"):
            backup, = Path(folder).glob("*.bak")
            if path.read_bytes() == original or backup.read_bytes() != original:
                raise RuntimeError(f"{call} did not save and keep an exact backup")
        return int(rss), round(float(elapsed), 3), status, round(float(cpu), 3)


CALLS = ["list FILE", "show FILE item-1", "find FILE item-1", "edit --title edited FILE item-1",
         "add FILE added", "remove FILE item-1"]


HIGH = 3735552


def trials(binary, compare, limits, decrypted):
    if compare:
        for attempt in range(3):
            pair = [(compare, "before"), (binary, "after")]
            for program, name in reversed(pair) if attempt % 2 else pair:
                yield program, name, attempt + 1, HIGH
    else:
        if limits:
            # This build reserves 256 MiB of address space. Try startup
            # failure, four times the content beyond the reservation, then
            # allow for mappings, stacks and unused parts of heap segments.
            tight = (256 << 10) + decrypted // 256
            for limit in [(256 << 10) + 4096, tight, tight + (32 << 10)]:
                yield binary, "after", 1, limit
        yield binary, "after", 1, HIGH


def measure(args, root, count, kind):
    attached = 0 if kind == "none" else 50
    original, xml, decrypted = fixture(count, attached, kind == "random")
    misses = 0
    for call in CALLS:
        for binary, name, attempt, limit in trials(args.cli, args.compare, args.limits, decrypted):
            rss, elapsed, status, cpu = run(binary.resolve(), root, original, call.split(), limit)
            print(count, attached, xml, decrypted, len(original), call.split()[0], limit, rss, elapsed, status,
                  kind, name, attempt, cpu, sep=",", flush=True)
            if limit == HIGH and status:
                raise RuntimeError(f"{call} failed at {limit} KiB")
            if args.limits and limit == (256 << 10) + 4096 and not status:
                raise RuntimeError(f"{call} passed the low limit")
            if args.check and name == "after" and not status and rss * 1024 > 4 * decrypted:
                misses += 1
    return misses


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--limits", action="store_true", help="also test failure and a tighter address space")
    mode.add_argument("--compare", type=Path, help="pair with a baseline binary")
    parser.add_argument("--check", action="store_true", help="require peak RSS within four times the decrypted size")
    parser.add_argument("--count", type=int, nargs="+", default=[1000, 5000, 20000])
    kinds = ("none", "zeros", "random")
    parser.add_argument("--binary", choices=kinds, nargs="+", default=kinds, help="kind of attachment")
    args = parser.parse_args()
    print("entries,MiB,xml,decrypted,file,command,limit_KiB,peak_KiB,seconds,status,attachment,version,attempt,cpu_s")
    with tempfile.TemporaryDirectory(dir=os.environ.get("KDBX_WORK")) as directory:
        misses = sum(measure(args, directory, n, kind) for n in args.count for kind in args.binary)
    if misses:
        sys.exit(f"{misses} calls used more than four times the decrypted size")
