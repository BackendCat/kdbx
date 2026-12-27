#!/bin/sh
# Runs the program and hides what is typed meanwhile, which the program can't do itself.
# KDBX_CLI names the program, if it is not beside this script.

# The script can be called by a link.
program=${KDBX_CLI:-$(dirname "$(readlink -f "$0")")/kdbx_cli}
if [ -t 0 ]; then
  settings=$(stty -g) || exit 2
  trap 'stty "$settings"' EXIT
  # Bash stops a calling script only if the command died from INT.
  trap 'stty "$settings"; trap - INT; kill -INT $$' INT
  trap 'exit 130' HUP QUIT TERM
  stty -echo || exit 2
fi
"$program" "$@"
