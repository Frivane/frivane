#!/usr/bin/env python3
"""Require an actual successful systemd virtual-machine probe."""
import re
import subprocess


def probe(runner=None):
    if runner is None:
        runner = lambda: subprocess.run(['/usr/bin/systemd-detect-virt', '--vm'],
                                        capture_output=True, text=True, timeout=10, check=False)
    result = runner()
    name = result.stdout.strip()
    if result.returncode != 0 or result.stderr or name == 'none' or \
       not re.fullmatch(r'[a-z0-9_-]+', name):
        raise SystemExit('hosted runner VM probe failed or returned no VM')
    return name


if __name__ == '__main__':
    print(probe())
