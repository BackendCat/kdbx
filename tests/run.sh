#!/bin/bash
# Builds the library without proofs and compares it with pykeepass and KeePassXC.
# Usage: tests/run.sh [FOLDER], where FOLDER has the test files of the `keepass` crate. PYTHON has to have pykeepass.
set -euo pipefail

cd "$(dirname "$0")/.."
tools/unproved.sh tests/driver
"${PYTHON:-python3}" -B tests/compare.py .scratch/unproved/driver "$@"
