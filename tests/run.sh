#!/bin/bash
# Builds the library without proofs, and checks what it reads against records written by hand, pykeepass and KeePassXC.
# Usage: tests/run.sh [FOLDER], where FOLDER has the test files of the `keepass` crate.
# KDBX_PROGRAM names a built program to test, such as that of a release. Without it, one is built without proofs.
# PYTHON has to have pykeepass, whose packages argon2 and Cryptodome are used too.
set -euo pipefail

cd "$(dirname "$0")/.."
tools/unproved.sh examples/new_password
tools/unproved.sh tests/driver
if [[ -n ${KDBX_PROGRAM:-} ]]; then
  install -m 755 "$KDBX_PROGRAM" .scratch/unproved/kdbx_cli
else
  tools/unproved.sh programs/kdbx_cli
fi
for script in expected writing edits program saving whole revisions; do
  "${PYTHON:-python3}" -B "tests/$script.py"
done
"${PYTHON:-python3}" -B tests/compare.py "$@"
