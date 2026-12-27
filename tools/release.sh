#!/bin/bash
# Makes the file of a release in `.scratch/release/`: an archive with the program, its wrapper and all licences. Beside it lies
# its SHA-256. This publishes nothing.
# Usage: tools/release.sh VERSION [PROGRAM]
# PROGRAM is what a build with all proofs made. Without it, that build is done first. What `tools/unproved.sh` makes is not
# for a release, and this script can't tell the two apart. PASSHASH names the folder of that library.
set -euo pipefail
unset CDPATH

cd "$(dirname "$0")/.."
version=$1
changes=$(git status --porcelain)
if [[ -n $changes ]]; then
  echo "there are changes without a commit, so nobody could make the same release" >&2
  exit 1
fi
if [[ $# -lt 2 ]]; then
  bazel build //programs/kdbx_cli
fi
program=${2:-bazel-bin/programs/kdbx_cli/kdbx_cli}
if [[ $(file -bL "$program") != *static* ]]; then
  echo "$program needs libraries of the system" >&2
  exit 1
fi
actual=$("$program" --version)
if [[ $actual != "kdbx $version" ]]; then
  echo "$program says '$actual', expected 'kdbx $version'" >&2
  exit 1
fi

name=kdbx-$version-linux-x86_64
out=.scratch/release
rm -rf "${out:?}/${name:?}"
mkdir -p "$out/$name"
install -m 755 "$program" "$out/$name/kdbx_cli"
install -m 755 programs/kdbx_cli/kdbx.sh "$out/$name/"
tools/licenses.sh "${PASSHASH:-.cache/passhash}" > "$out/$name/LICENSES-OF-OTHERS.txt"
install -m 644 LICENSE examples/example.kdbx "$out/$name/"
install -m 755 examples/lost-demo.sh "$out/$name/"
install -d -m 755 "$out/$name/lost"
install -m 644 examples/lost/{A,B,M}.kdbx "$out/$name/lost/"

committed=$(git log -1 --format=%ct)

cd $out
# Two runs give the same archive.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$committed" -c "$name" | gzip -n9 > "$name.tar.gz"
rm -rf "${name:?}"
sha256sum "$name.tar.gz" | tee "$name.tar.gz.sha256"
