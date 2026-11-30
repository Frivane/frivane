#!/usr/bin/env bash
# Landing pages: dictionaries, English baseline, wording, no third-party requests.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 -I -B "${ROOT}/scripts/qa/test_landing_i18n.py" "$@"
python3 -I -B "${ROOT}/scripts/qa/test_landing_home.py" "$@"
