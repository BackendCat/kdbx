#!/bin/bash
# Applies each patch of `code/PACKAGE/` to a copy of that package, and passes only if the proved build refuses it with
# every text that the patch names behind `Refused:`. The copy as it is has to build, or a refusal would say nothing.
# RATTLE_BUILD is the command that builds a label, and MODULE goes before the label if another workspace builds it.
set -euo pipefail
unset CDPATH
cd "$(dirname "$0")/../.."

build=${RATTLE_BUILD:-bazel build --noshow_progress}
mkdir -p tests/refused/work
run=$(mktemp -d tests/refused/work/run.XXXXXXXX)
trap 'rm -rf "${run:?}"' EXIT
work=$run/package
log=$run/build.log

copy() {
  rm -rf "${work:?}"
  mkdir "$work"
  if [ "$1" = kdbx ]; then
    cp -r src specs proofs BUILD.bazel "$work"
  elif [ "$1" = kdbx_cli ]; then
    cp -r programs/kdbx_cli/. "$work"
  else
    cp -r "$1/." "$work"
  fi
}

builds() { $build "${MODULE:-}//$work:$1" > "$log" 2>&1; }

# With no arguments, run every patch as before.
part=${1-0}
parts=${2-1}
[[ $# == 0 || $# == 2 ]] && [[ $part =~ ^[0-9]$ && $parts =~ ^[1-9]$ && $part -lt $parts ]] || exit 2
index=0
failed=0
count=0
for folder in tests/refused/code/*/; do
  package=$(basename "$folder")
  clean=0
  for patch in "$folder"*.patch; do
    index=$((index + 1))
    if (( (index - 1) % parts != part )); then continue; fi
    if (( !clean )); then
      copy "$package"
      builds "$package" || { cat "$log" >&2; echo "$package doesn't build without a patch" >&2; exit 1; }
      clean=1
    fi
    echo "checking $patch"
    count=$((count + 1))
    copy "$package"
    patch --quiet --fuzz=0 -d "$work" -p1 < "$patch"
    if builds "$package"; then
      echo "accepted: $patch" >&2
      failed=1
      continue
    fi
    expected=$(grep '^Refused:' "$patch") || { echo "$patch: missing Refused: message" >&2; exit 1; }
    while read -r tag text; do
      if [[ $tag != Refused: || -z $text ]]; then
        echo "$patch: expected a message after Refused:" >&2
        exit 1
      fi
      grep -qF -- "$text" "$log" || { cat "$log" >&2; echo "$patch: refused, but not with: $text" >&2; failed=1; }
    done <<< "$expected"
  done
done
[ "$count" -gt 0 ] || exit 1
[ "$failed" = 0 ] && echo "all $count patches are refused where they say"
exit "$failed"
