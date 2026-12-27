#!/bin/bash
# Builds the library without proofs, and checks what it reads against records written by hand, pykeepass and KeePassXC.
# Usage: tests/run.sh [FOLDER], where FOLDER has the test files of the `keepass` crate.
# KDBX_PROGRAM names a built program to test, such as that of a release. Without it, one is built without proofs.
# PYTHON has to have pykeepass, whose packages argon2 and Cryptodome are used too.
set -euo pipefail
unset CDPATH

cd "$(dirname "$0")/.."
# A proved build can supply all three executables in one directory.
if [[ -n ${KDBX_BUILT:-} ]]; then
  for program in kdbx_cli driver new_password; do
    [[ $KDBX_BUILT == /* && -x $KDBX_BUILT/$program ]] || exit 2
  done
else
  tools/unproved.sh examples/new_password
  tools/unproved.sh examples/titles
  tools/unproved.sh tests/driver
  if [[ -n ${KDBX_PROGRAM:-} ]]; then
    install -m 755 "$KDBX_PROGRAM" .scratch/unproved/kdbx_cli
  else
    tools/unproved.sh programs/kdbx_cli
  fi
fi
for script in scripts expected writing edits program names saving whole revisions; do
  "${PYTHON:-python3}" -B "tests/$script.py"
done
"${PYTHON:-python3}" -B tests/compare.py "$@"
