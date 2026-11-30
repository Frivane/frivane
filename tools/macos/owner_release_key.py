#!/opt/homebrew/bin/python3
"""Local owner ceremony wrapper around an independently verified provision CLI.

Build/release tooling only: not shipped with the app. Never reads the private
key's contents, prints child streams, changes code or sends network requests.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def owner_home():
    return Path.home().resolve(strict=True)


def trusted_parent(path):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError('parent must be an existing canonical absolute directory')
    uid = os.geteuid()
    for ancestor in (path, *path.parents):
        m = ancestor.lstat()
        sticky = ancestor != path and m.st_uid == 0 and bool(m.st_mode & stat.S_ISVTX)
        if (not stat.S_ISDIR(m.st_mode) or m.st_uid not in (0, uid)
                or (m.st_mode & 0o022 and not sticky)):
            raise ValueError('untrusted writable or aliased parent directory')
    if path.lstat().st_uid != uid:
        raise ValueError('destination parent must belong to the invoking owner')


def tool_digest(path):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError('tool must be a canonical absolute regular executable')
    m = path.lstat()
    if (not stat.S_ISREG(m.st_mode) or m.st_nlink != 1 or m.st_uid not in (0, os.geteuid())
            or m.st_mode & 0o6022 or not m.st_mode & 0o111):
        raise ValueError('untrusted provision tool executable')
    # Verify ancestors as well; root-owned installation directories are allowed.
    for parent in path.parents:
        p = parent.lstat()
        sticky = p.st_uid == 0 and bool(p.st_mode & stat.S_ISVTX)
        if not stat.S_ISDIR(p.st_mode) or p.st_uid not in (0, os.geteuid()) or (p.st_mode & 0o022 and not sticky):
            raise ValueError('untrusted provision tool ancestry')
    digest = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            digest.update(chunk)
        after = os.fstat(stream.fileno())
    stamp = lambda x: (x.st_dev, x.st_ino, x.st_uid, x.st_gid, x.st_mode, x.st_nlink,
                       x.st_size, x.st_mtime_ns, x.st_ctime_ns)
    if stamp(m) != stamp(before) or stamp(before) != stamp(after) or stamp(after) != stamp(path.lstat()):
        raise ValueError('provision tool changed during digest verification')
    return digest.hexdigest()


def public_result(directory):
    private, public = directory / 'own-server.pk8', directory / 'own-server.pub'
    for path, mode in ((private, 0o600), (public, 0o644)):
        m = path.lstat()
        if (not stat.S_ISREG(m.st_mode) or m.st_nlink != 1 or m.st_uid != os.geteuid()
                or stat.S_IMODE(m.st_mode) != mode or not 0 < m.st_size <= 4096):
            raise ValueError('keygen output custody invalid; retain the private directory for owner inspection')
    # Only the public file is opened. The trusted CLI derives it from PKCS8.
    fd = os.open(public, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        raw = stream.read(65)
    if not re.fullmatch(rb'[0-9a-f]{64}', raw):
        raise ValueError('keygen public output must be exactly 64 lowercase hex characters')
    value = raw.decode('ascii')
    fingerprint = hashlib.sha256(bytes.fromhex(value)).hexdigest()
    public_array = ', '.join('0x' + value[i:i + 2] for i in range(0, 64, 2))
    entry = 'ReleaseKey {\n    public: [' + public_array + '],\n    fingerprint: "' + fingerprint + '",\n},'
    return dict(public=value, fingerprint=fingerprint, rust_entry=entry)


def create_key(cli, expected_digest, directory):
    cli, directory = Path(cli), Path(directory)
    if not re.fullmatch('[0-9a-f]{64}', expected_digest) or tool_digest(cli) != expected_digest:
        raise ValueError('tool digest does not match the independently approved binary')
    if directory.exists() or directory.is_symlink():
        raise ValueError('destination already exists; nothing was overwritten')
    if not directory.is_absolute() or directory.name in ('', '.', '..'):
        raise ValueError('destination must be a new absolute directory')
    home = owner_home()
    if not directory.is_relative_to(home) or directory.parent.stat().st_dev != home.stat().st_dev:
        raise ValueError('use a local directory under the owner home, not another volume')
    trusted_parent(directory.parent)
    if any((parent / '.git').exists() or (parent / '.git').is_symlink() for parent in directory.parents):
        raise ValueError('keys must stay outside every source checkout')
    try:
        directory.mkdir(mode=0o700)  # Atomic reservation, before overwrite-capable keygen.
    except FileExistsError:
        raise ValueError('destination already exists; nothing was overwritten') from None
    try:
        result = subprocess.run([str(cli), 'keygen', '--private', str(directory / 'own-server.pk8'),
                                 '--public', str(directory / 'own-server.pub')],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError('keygen did not finish; private directory retained; inspect locally, do not overwrite') from None
    if result.returncode:
        raise ValueError('keygen refused; private directory retained; inspect locally, do not overwrite')
    return public_result(directory)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    interactive = not argv
    if interactive:
        print('Create a NEW own-server package release key locally. No upload, signing or build.')
        argv = ['--provision-cli', input('Verified provision CLI absolute path: ').strip(),
                '--expected-cli-sha256', input('Independently approved CLI SHA256: ').strip(),
                '--directory', input('New private directory absolute path: ').strip()]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--provision-cli', required=True, type=Path)
    parser.add_argument('--expected-cli-sha256', required=True)
    parser.add_argument('--directory', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        result = create_key(args.provision_cli, args.expected_cli_sha256, args.directory)
        print('PUBLIC KEY (hex): ' + result['public'])
        print('KEY ID = SHA256(raw public bytes): ' + result['fingerprint'])
        print('PUBLIC-ONLY proposed roster entry (review before adding to code):\n' + result['rust_entry'])
        print('Private key was not displayed. Keep the directory private; no code or release gate was changed.')
        code = 0
    except ValueError as error:
        print('REFUSED: ' + str(error), file=sys.stderr)
        code = 1
    except OSError:
        print('REFUSED: check verified tool/hash and a NEW owner-held directory; existing material is never overwritten. '
              'If keygen began, retain the private directory and inspect it locally.', file=sys.stderr)
        code = 1
    if interactive:
        input('Press Enter to close. ')
    return code


if __name__ == '__main__':
    raise SystemExit(main())
