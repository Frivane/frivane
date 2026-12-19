#!/usr/bin/env python3
"""Inert shell preflight checks; never calls dpkg, systemctl or sudo."""
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = Path(__file__).with_name('run-lifecycle.sh')
SOURCE = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
PACKAGE_SHA = 'a' * 64
PACKAGE = 'frivane-client_0.3.50_amd64.deb'
VALID = {'schema': 'aegis_unsigned_x86_64_deb_ci_v1', 'source_sha': SOURCE,
         'package_sha256': PACKAGE_SHA, 'package': PACKAGE,
         'cargo_lock_sha256': 'b' * 64, 'signed': False, 'installed': False}


def check(args, expected, label):
    result = subprocess.run(['bash', str(SCRIPT), *args], capture_output=True, text=True, timeout=5)
    assert (result.returncode == 0) == expected, (label, result.returncode, result.stdout, result.stderr)
    print(f'PASS {label}: exit {result.returncode}')


with tempfile.TemporaryDirectory(prefix='aegis-x86-preflight-') as directory:
    temp = Path(directory)
    receipt = temp / 'receipt.json'
    receipt.write_text(json.dumps(VALID) + '\n')
    args = ['--check-receipt', str(receipt), SOURCE, PACKAGE_SHA, PACKAGE]
    check(args, True, 'receipt-valid')
    for label, change in [
        ('wrong-source', {'source_sha': '0' * 40}),
        ('wrong-schema', {'schema': 'aegis_unsigned_arm64_deb_ci_v1'}),
        ('signed', {'signed': True}),
        ('extra-key', {'unexpected': 1}),
    ]:
        receipt.write_text(json.dumps({**VALID, **change}) + '\n')
        check(args, False, label)
    receipt.write_text(json.dumps(VALID).replace('"signed": false', '"signed": false, "signed": false') + '\n')
    check(args, False, 'duplicate-json-key')

    control = temp / 'control'
    control.mkdir()
    (control / 'postinst').write_text('''#!/bin/sh
command -v systemd-tmpfiles >/dev/null 2>&1
systemd-tmpfiles --create /usr/lib/tmpfiles.d/aegis-client.conf
if [ "${1:-}" = configure ] && [ -z "${2:-}" ]; then
  systemctl preset --preset-mode=enable-only aegis-client.service
fi
''')
    (control / 'prerm').write_text('#!/bin/sh\nexit 0\n')
    (control / 'postrm').write_text('#!/bin/sh\nexit 0\n')
    check(['--check-control', str(control)], True, 'control-valid')
    (control / 'postinst').write_text((control / 'postinst').read_text().replace(
        'systemd-tmpfiles --create /usr/lib/tmpfiles.d/aegis-client.conf',
        'systemd-tmpfiles --create /usr/lib/tmpfiles.d/aegis-client.conf || true'))
    check(['--check-control', str(control)], False, 'control-ignored-tmpfiles-failure')
