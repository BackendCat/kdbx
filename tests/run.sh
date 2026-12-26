#!/bin/bash
# Builds the library without proofs, and checks what it reads against records written by hand, pykeepass and KeePassXC.
# Usage: tests/run.sh [FOLDER], where FOLDER has the test files of the `keepass` crate.
# PYTHON has to have pykeepass, whose packages argon2 and Cryptodome are used too.
set -euo pipefail

cd "$(dirname "$0")/.."
tools/unproved.sh examples/new_password
tools/unproved.sh tests/driver
tools/unproved.sh programs/kdbx_cli
for script in expected writing edits program saving whole revisions; do
  "${PYTHON:-python3}" -B "tests/$script.py"
done
"${PYTHON:-python3}" -B tests/compare.py "$@"
