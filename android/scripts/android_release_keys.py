"""Read the reviewed Rust release roster; never accept an adjacent trust file."""
import hashlib
from pathlib import Path
import re


def release_keys(root):
    source = (Path(root) / 'aegis-own-server-policy/src/release_keys.rs').read_text()
    source = re.sub(r'//[^\n]*', '', source)
    match = re.search(r"pub const RELEASE_KEYS: &\[ReleaseKey<'static>\] = &(\[.*\]);", source, re.S)
    if match is None:
        raise ValueError('Rust release key roster is missing')
    body = match[1][1:-1].strip()
    keys = []
    while body:
        row = re.match(r'ReleaseKey\s*\{\s*public:\s*\[([^\[\]]*)\],\s*'
                       r'(?:mldsa65:\s*None,\s*)?'
                       r'fingerprint:\s*"([0-9a-f]{64})",?\s*\}\s*(?:,\s*|$)', body, re.S)
        if row is None:
            raise ValueError('unrecognized Rust release key literal')
        numbers = [part.strip() for part in row[1].split(',') if part.strip()]
        if len(numbers) != 32 or any(not re.fullmatch(r'0x[0-9a-fA-F]{2}|[0-9]{1,3}', n) for n in numbers):
            raise ValueError('release key must contain 32 literal bytes')
        key = bytes(int(n, 16 if n.startswith('0x') else 10) for n in numbers)
        if key == bytes(32) or key in keys:
            raise ValueError('zero or duplicate release key')
        if hashlib.sha256(key).hexdigest() != row[2]:
            raise ValueError('release key fingerprint mismatch')
        keys.append(key)
        body = body[row.end():].strip()
    return keys
