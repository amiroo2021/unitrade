#!/bin/sh
set -eu
# Help requires no interpreter, privileges, network, or local state.
for arg do
    case "$arg" in -h|--help) printf '%s\n' \
        'Usage: ./install.sh [--frontends all|telegram,webtrade,webtrade2]' \
        'Existing Hermes: run ./install.sh from an independent root terminal.' \
        'Gateway restart requires operator confirmation. Installation does not enable live execution.'; exit 0;; esac
done
PATH=/usr/bin:/bin; export PATH
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
[ -x /usr/bin/python3 ] || { printf '%s\n' 'refused: distro /usr/bin/python3 with its standard library is required for safe bootstrap' >&2; exit 1; }
exec /usr/bin/python3 -ISB "$root/installer/portable_bootstrap.py" install "$@"
