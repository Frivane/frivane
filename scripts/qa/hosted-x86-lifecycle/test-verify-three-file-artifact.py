#!/usr/bin/env python3
"""Inert bounded parser tests; no package installation or systemd calls."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = Path(__file__).with_name('verify-three-file-artifact.py')
SOURCE = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
LOCK = hashlib.sha256((ROOT / 'Cargo.lock').read_bytes()).hexdigest()
NAME = 'frivane-client_0.3.50_amd64.deb'
CONTROL = b'Package: frivane-client\nVersion: 0.3.50\nArchitecture: amd64\n'


def make(folder, extra=(), control=CONTROL, receipt_change=None):
    folder.mkdir()
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w:xz', format=tarfile.USTAR_FORMAT) as tar:
        for name, contents, kind in [('./control', control, 'file'), *extra]:
            info = tarfile.TarInfo(name)
            if kind == 'symlink':
                info.type = tarfile.SYMTYPE
                info.linkname = '/etc/passwd'
            else:
                info.size = len(contents)
            tar.addfile(info, io.BytesIO(contents) if kind == 'file' else None)
    members = [('debian-binary', b'2.0\n'), ('control.tar.xz', output.getvalue()),
               ('data.tar.xz', b'inert fixture')]
    raw = bytearray(b'!<arch>\n')
    for name, data in members:
        header = f'{name + "/":<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n'.encode()
        assert len(header) == 60
        raw.extend(header)
        raw.extend(data)
        if len(data) % 2:
            raw.extend(b'\n')
    (folder / NAME).write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    (folder / (NAME + '.sha256')).write_text(f'{digest}  {NAME}\n')
    receipt = {'schema': 'aegis_unsigned_x86_64_deb_ci_v1', 'source_sha': SOURCE,
               'cargo_lock_sha256': LOCK, 'package': NAME, 'package_sha256': digest,
               'signed': False, 'installed': False}
    if receipt_change:
        receipt_change(receipt)
    (folder / 'receipt.json').write_text(json.dumps(receipt) + '\n')


def run(folder, expected, message):
    result = subprocess.run(['python3', '-I', '-B', str(SCRIPT), str(folder), SOURCE, str(ROOT)],
                            capture_output=True, text=True, timeout=15)
    combined = result.stdout + result.stderr
    assert (result.returncode == 0) == expected and message in combined, (folder, result.returncode, combined)
    print(f'PASS {folder.name}: expected {message}')


with tempfile.TemporaryDirectory(prefix='aegis-x86-verifier-test-') as temp:
    base = Path(temp)
    valid = base / 'valid'; make(valid); run(valid, True, '"unsigned": true')
    bomb = base / 'expanded-bomb'; make(bomb, [('./padding', b'0' * (3 * 1024 * 1024), 'file')]); run(bomb, False, 'expanded size exceeded')
    duplicate = base / 'duplicate-control'; make(duplicate, [('./control', CONTROL, 'file')]); run(duplicate, False, 'duplicate normalized control member')
    symlink = base / 'symlink-control'; make(symlink, [('./postinst', b'', 'symlink')]); run(symlink, False, 'nonregular control member')
    bad_arch = base / 'wrong-arch'; make(bad_arch, control=CONTROL.replace(b'amd64', b'arm64')); run(bad_arch, False, 'DEB architecture mismatch')
    extra = base / 'extra-file'; make(extra); (extra / 'surprise').write_text('x'); run(extra, False, 'artifact must have exact')
    wrong_lock = base / 'wrong-lock'; make(wrong_lock, receipt_change=lambda r: r.update(cargo_lock_sha256='0' * 64)); run(wrong_lock, False, 'receipt Cargo.lock hash mismatch')
    duplicate_json = base / 'duplicate-json'; make(duplicate_json)
    raw = (duplicate_json / 'receipt.json').read_text()
    (duplicate_json / 'receipt.json').write_text(raw.replace('"signed": false', '"signed": false, "signed": false'))
    run(duplicate_json, False, 'duplicate receipt JSON key')
