"""Checks that README.md shows its example as the file has it. A block that stands below a line
`<!-- example: FILE FIRST-LAST -->` has to be these lines of the file."""

import pathlib
import re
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
