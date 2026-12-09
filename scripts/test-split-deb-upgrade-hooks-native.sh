#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PATH="${HOME}/.cargo/bin:${PATH}"
[[ "$(id -u)" != 0 ]]
trap 'python3 -I -B scripts/tests/split_deb_builder_fixture.py --cleanup' EXIT
python3 -I -B scripts/tests/split_deb_builder_fixture.py --prepare
sudo -n /usr/bin/python3 -I -B -m unittest discover -s scripts/tests -p 'test_split_deb_upgrade_hooks.py'
