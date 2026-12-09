#!/usr/bin/env python3
"""Проверить охват самостоятельных Cargo-потребителей CI без запуска Cargo."""
import argparse
from pathlib import Path
import re


SCRIPT = re.compile(r"scripts/[A-Za-z0-9_./-]+\.(?:sh|py|ps1)")
VENDOR = re.compile(r"third_party/[A-Za-z0-9_.-]+")
CARGO_BUILD = re.compile(
    r"(?m)^\s*(?:run:\s*)?cargo\s+(?:test|clippy|build|check|bench|run)\b")
STANDALONE = re.compile(r"--manifest-path|(?m:^\s*cd\s+[^\n]*third_party/)")


def required_locks(root):
    pending = list((root / '.github/workflows').glob('*.yml'))
    pending += list((root / '.github/workflows').glob('*.yaml'))
    seen, required = set(), set()
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        seen.add(path)
        text = path.read_text()
        pending.extend(root / name for name in SCRIPT.findall(text)
                       if (root / name).is_file())
        if not CARGO_BUILD.search(text) or not STANDALONE.search(text):
            continue
        for vendor in VENDOR.findall(text):
            lock = vendor + '/Cargo.lock'
            if (root / lock).is_file():
                required.add(lock)
    return required


def check(root, audited):
    missing = required_locks(root) - set(audited)
    if missing:
        raise ValueError('Активные standalone lock отсутствуют в аудите: '
                         + ', '.join(sorted(missing)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('locks', nargs='+')
    args = parser.parse_args()
    try:
        check(args.root, args.locks)
    except ValueError as error:
        parser.exit(1, str(error) + '\n')
    print('Охват standalone lock CI подтверждён.')


if __name__ == '__main__':
    main()
