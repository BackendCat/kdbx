"""Checks that README.md shows its example as the file has it. A block that stands below a line
`<!-- example: FILE FIRST-LAST -->` has to be these lines of the file."""

import pathlib
import re
import subprocess
import sys

root = pathlib.Path(__file__).parent.parent
blocks = re.findall(r"<!-- example: (\S+) (\d+)-(\d+) -->\n```\w*\n(.*?)```\n", (root / "README.md").read_text(), re.DOTALL)
if len(blocks) != 1:
    sys.exit(f"README.md has {len(blocks)} blocks from files, and 1 is expected")
for name, first, last, shown in blocks:
    lines = (root / name).read_text().splitlines(keepends=True)
    if "".join(lines[int(first) - 1 : int(last)]) != shown:
        sys.exit(f"README.md does not show {name} as it is")
print("README.md shows its example as it is")

# With an extracted release, compare the two calls and all their output.
if len(sys.argv) == 2:
    program = pathlib.Path(sys.argv[1]).resolve()
    readme = (root / "README.md").read_text()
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
