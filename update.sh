#!/bin/sh
set -eu
# Help requires no interpreter, privileges, network, or local state.
for arg do
    case "$arg" in -h|--help) printf '%s\n' 'Usage: ./update.sh [--frontends all|telegram,webtrade,webtrade2] [--rollback]'; exit 0;; esac
done
PATH=/usr/bin:/bin; export PATH
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
[ -x /usr/bin/python3 ] || { printf '%s\n' 'refused: distro /usr/bin/python3 with its standard library is required for safe bootstrap' >&2; exit 1; }
exec /usr/bin/python3 -ISB "$root/installer/portable_bootstrap.py" update "$@"
