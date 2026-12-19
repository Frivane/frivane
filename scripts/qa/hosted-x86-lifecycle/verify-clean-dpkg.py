#!/usr/bin/env python3
"""Refuse a hosted lifecycle unless dpkg proves three packages absent."""
import os
import subprocess

PACKAGES = ('frivane-client', 'frivane-server', 'frivane', 'aegis-client', 'aegis-server', 'aegis')


def run(command):
    environment = dict(os.environ)
    environment['LC_ALL'] = 'C'
    return subprocess.run(command, text=True, capture_output=True,
                          timeout=15, env=environment, check=False)


def verify_clean(query=run):
    healthy = query(['/usr/bin/dpkg-query', '-W', '-f=${Status}', 'dpkg'])
    if (healthy.returncode != 0 or healthy.stdout != 'install ok installed' or healthy.stderr):
        raise SystemExit('dpkg package database health unknown')
    audit = query(['/usr/bin/dpkg', '--audit'])
    if audit.returncode != 0 or audit.stdout or audit.stderr:
        raise SystemExit('dpkg database has pending package repairs')
    for name in PACKAGES:
        result = query(['/usr/bin/dpkg-query', '-W', '-f=${Status}', name])
        expected = f'dpkg-query: no packages found matching {name}\n'
        if result.returncode != 1 or result.stdout or result.stderr != expected:
            raise SystemExit(f'{name} is present or dpkg query failed')
    print('PASS clean dpkg database and three exact absent Aegis packages')


if __name__ == '__main__':
    verify_clean()
