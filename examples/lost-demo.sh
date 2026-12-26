#!/bin/sh
# The three files were made with KeePassXC CLI 2.7.6 from example.kdbx.
# Copy it to A and B. Edit Bank's password in A. Two seconds later, edit
# Bank's notes in B. Copy A to M and merge B into M. No real data.
set -eu
if [ "$#" -ne 0 ]; then
    echo "Usage: lost-demo.sh (no arguments, bundled files only)" >&2
    exit 2
fi
script=$(readlink -f -- "$0")
cd -P "$(dirname -- "$script")"
echo "A changed the Bank password. B changed its notes later. M is the merge."
echo "Expect exit 5. The new password survives only in the history of M."
printf 'demo-only\ndemo-only\ndemo-only\n' |
    "$PWD/kdbx_cli" lost lost/A.kdbx lost/B.kdbx lost/M.kdbx
