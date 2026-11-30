#!/bin/bash
# Owner-operated release tooling, not part of the installed application.
set -euo pipefail
umask 077
HERE="$(cd -- "$(dirname -- "$0")" && pwd -P)"
exec /opt/homebrew/bin/python3 -I -B "$HERE/owner_release_key.py" "$@"
