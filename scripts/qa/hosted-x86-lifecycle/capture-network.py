#!/usr/bin/env python3
"""Bounded, fail-closed `ip -j` capture with explicit exit metadata."""
import json
import os
from pathlib import Path
import subprocess
import sys


def new(path, data):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(data)


def capture(family, kind, output, runner=None):
    if family not in ('4', '6') or kind not in ('routes', 'rules'):
        raise SystemExit('invalid network capture selector')
    path = Path(output)
    if not path.is_absolute() or path.exists() or path.is_symlink():
        raise SystemExit('network capture output must be new absolute path')
    command = ['/usr/sbin/ip', '-j', f'-{family}', 'route' if kind == 'routes' else 'rule', 'show']
    if runner is None:
        runner = lambda argv: subprocess.run(argv, capture_output=True, timeout=10, check=False)
    try:
        result = runner(command)
        code, stdout, stderr = result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired as error:
        code, stdout, stderr = 124, error.stdout or b'', error.stderr or b'timeout'
    except OSError as error:
        code, stdout, stderr = 127, b'', str(error).encode()
    new(str(path) + '.exit', f'{code}\n'.encode())
    new(str(path) + '.err', stderr)
    new(path, stdout)
    if code != 0 or not 2 <= len(stdout) <= 1024 * 1024:
        raise SystemExit('network capture command failed, empty or oversized')
    try:
        value = json.loads(stdout)
    except (ValueError, UnicodeDecodeError):
        raise SystemExit('network capture JSON invalid') from None
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        raise SystemExit('network capture shape invalid')
    return path


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit('usage: capture-network.py FAMILY routes|rules OUTPUT')
    capture(*sys.argv[1:])
