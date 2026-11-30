#!/usr/bin/env bash
# Finished release files must not carry a build host's home path or account.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT}"
python3 -I -B scripts/tests/test_release_host_paths.py
