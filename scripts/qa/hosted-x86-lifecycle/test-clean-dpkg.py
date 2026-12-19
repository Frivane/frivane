#!/usr/bin/env python3
"""Inert tri-state dpkg query tests; no installed package is queried."""
import importlib.util
from pathlib import Path
import subprocess

SOURCE = Path(__file__).with_name('verify-clean-dpkg.py')
spec = importlib.util.spec_from_file_location('verify_clean_dpkg', SOURCE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def outcome(code, stdout='', stderr=''):
    return subprocess.CompletedProcess([], code, stdout, stderr)


def verify(label, overrides, expected):
    def query(command):
        if command[0] == '/usr/bin/dpkg' and command[1] == '--audit':
            return overrides.get('audit', outcome(0))
        if command[-1] == 'dpkg':
            return overrides.get('database', outcome(0, 'install ok installed'))
        package = command[-1]
        return overrides.get(package, outcome(1, '', f'dpkg-query: no packages found matching {package}\n'))
    try:
        module.verify_clean(query)
        actual = True
    except SystemExit:
        actual = False
    assert actual == expected, label
    print(f'PASS {label}: accepted={actual}')


verify('all-three-absent', {}, True)
verify('renamed-client-installed', {'frivane-client': outcome(0, 'install ok installed')}, False)
verify('client-installed', {'aegis-client': outcome(0, 'install ok installed')}, False)
verify('server-half-configured', {'aegis-server': outcome(0, 'install ok half-configured')}, False)
verify('combined-installed', {'aegis': outcome(0, 'install ok installed')}, False)
verify('query-io-error', {'aegis-client': outcome(1, '', 'dpkg database read error\n')}, False)
verify('query-timeout-code', {'aegis-client': outcome(124)}, False)
verify('query-empty-success', {'aegis-client': outcome(0)}, False)
verify('database-unhealthy', {'database': outcome(2, '', 'database error\n')}, False)
verify('pending-dpkg-repair', {'audit': outcome(0, 'unpacked package needs configure\n')}, False)
