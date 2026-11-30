#!/usr/bin/env bash
# Keep the three extraction witnesses and all six property mutants in the sweep.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
python3 -I -B "$ROOT/scripts/tests/test_installer_contract_extraction.py"
