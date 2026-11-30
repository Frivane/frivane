#!/usr/bin/env bash
# Exercise the shipped helper bodies in a private filesystem with inert NM/D-Bus.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
python3 -I - "$ROOT" <<'PY'
import pathlib, shutil, subprocess, sys, tempfile
CASES = (
    ('PY_NM_POLICY', 'nm_owned_config.py', 'scripts/tests/networkmanager/test_nm_owned_config.py'),
    ('PY_NM_VALIDATE', 'validator.py', 'scripts/tests/networkmanager/test_validator.py'),
)
root = pathlib.Path(sys.argv[1])
source = (root / 'scripts/aegis-device-egress-guard.sh').read_text()
with tempfile.TemporaryDirectory(prefix='aegis-nm-contract-') as temporary:
    target = pathlib.Path(temporary)
    shutil.copyfile(root / 'install.sh', target / 'install.sh')
    for marker, module, test in CASES:
        start = "<<'" + marker + "'\n"
        assert source.count(start) == 1 and source.count('\n' + marker + '\n') == 1
        body = source.split(start, 1)[1].split('\n' + marker + '\n', 1)[0]
        (target / module).write_text(body + '\n')
        fixture = (root / test).read_text()
        name = pathlib.Path(test).name
        (target / name).write_text(fixture)
        subprocess.run([sys.executable, '-I', str(target / name)], check=True, timeout=90)
print('PASS: production NetworkManager ownership crash/retry and applied-policy contracts; no native networking claim')
PY
