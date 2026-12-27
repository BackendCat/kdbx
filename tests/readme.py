"""Checks that README.md shows its example as the file has it. A block that stands below a line
`<!-- example: FILE FIRST-LAST -->` has to be these lines of the file."""

import pathlib
import re
import subprocess
import sys

root = pathlib.Path(__file__).parent.parent
readme = (root / "README.md").read_text()
blocks = re.findall(r"<!-- example: (\S+) (\d+)-(\d+) -->\n```\w*\n(.*?)```\n", readme, re.DOTALL)
if len(blocks) != readme.count("<!-- example:"):
    sys.exit("An example marker has no matching code block")
if not blocks:
    sys.exit("README.md needs a source example")
if len(set(blocks)) != len(blocks):
    sys.exit("A source example is repeated")
for name, first, last, shown in blocks:
    lines = (root / name).read_text().splitlines(keepends=True)
    start, end = int(first), int(last)
    if not 1 <= start <= end <= len(lines):
        sys.exit(f"No such lines in {name}: {first}-{last}")
    if "".join(lines[start - 1 : end]) != shown:
        sys.exit(f"README.md does not show {name} as it is")
print("README.md shows its example as it is")

# With an extracted release, compare the two calls and all their output.
if len(sys.argv) == 2:
    program = pathlib.Path(sys.argv[1]).resolve()
    expected = readme.split("<!-- output -->\n```text\n")[1].split("```")[0]
    def demo(*args):
        call = subprocess.run([program, *args], input=b"demo-only\n", cwd=program.parent,
                              capture_output=True, check=True, timeout=30)
        if call.stderr:
            sys.exit("unexpected diagnostic from the example")
        return call.stdout

    actual = demo("list", "example.kdbx") + demo("show", "example.kdbx", "Work/Mail")
    if actual != expected.encode():
        sys.exit("README output differs from the archived example")

    if demo("list", "--numbers", "example.kdbx") != b"1\n2\n":
        sys.exit("unexpected entry numbers")
    if demo("show", "example.kdbx", "--number", "2") != demo("show", "example.kdbx", "Work/Mail"):
        sys.exit("number 2 does not show Work/Mail")

    # The walkthrough hides passwords. A wrong order of protected values can go unseen.
    for entry, passwords in [("Bank", [b"pretend-bank"]), ("Work/Mail", [b"pretend-mail", b"pretend-old-mail"])]:
        shown = demo("show", "--history", "--reveal", "example.kdbx", entry)
        if re.findall(rb"^  Password: (.*)$", shown, re.MULTILINE) != passwords:
            sys.exit("unexpected password in the example or its history")
    print("README output and demo passwords match the archived example")

    # Exercise the actual installed script away from the unpacked directory.
    files = [program.parent / "lost" / name for name in ("A.kdbx", "B.kdbx", "M.kdbx")]
    script = program.parent / "lost-demo.sh"
    before = [p.read_bytes() for p in files]
    check = subprocess.run([script], cwd=root, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=30)
    warning = re.search(
        rb"^Copy 1, entry 1, password at field [0-9]+: went back .*only in MERGED history.*",
        check.stdout, re.MULTILINE
    )
    if check.returncode != 5 or not warning:
        sys.exit("lost demo did not report the rollback in the merged history")
    quoted = readme.split("<!-- lost -->\n```text\n")[1].split("```")[0]
    if warning.group() + b"\n" != quoted.encode():
        sys.exit("README warning differs from the lost demo")
    if any(p in check.stdout + check.stderr for p in (b"new-in-A", b"pretend-bank", b"demo-only")):
        sys.exit("lost demo printed an example password")
    if [p.read_bytes() for p in files] != before:
        sys.exit("lost demo changed a file")
    print("lost demo found the Bank rollback without changing the three inputs")
