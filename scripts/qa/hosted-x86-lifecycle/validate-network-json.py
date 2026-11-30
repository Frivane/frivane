#!/usr/bin/env python3
"""Reject empty, malformed or oversized `ip -j` route/rule snapshots."""
import json
from pathlib import Path
import sys


def validate(path):
    source = Path(path)
    size = source.stat().st_size
    if not 2 <= size <= 1024 * 1024:
        raise SystemExit('network snapshot empty or oversized')
    value = json.loads(source.read_text(encoding='utf-8'))
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        raise SystemExit('network snapshot is not a JSON array of objects')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: validate-network-json.py FILE')
    validate(sys.argv[1])
