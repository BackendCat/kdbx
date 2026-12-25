#!/bin/sh
# Runs the program and hides what is typed meanwhile, which the program can't do itself.
# KDBX_CLI names the program, if it is not beside this script.

# The script can be called by a link.
program=${KDBX_CLI:-$(dirname "$(readlink -f "$0")")/kdbx_cli}
if [ -t 0 ]; then
  settings=$(stty -g)
  trap 'stty "$settings"' EXIT
  trap 'exit 130' HUP INT QUIT TERM
  stty -echo
fi
"$program" "$@"
