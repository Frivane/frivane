#!/usr/bin/env python3
"""Isolate exactly five locally retained weak AEGIS backup apps.

The source-bound input manifest records the installed backup and retained
stapled-ZIP identities. Default mode validates and prints a plan. --execute
requires root (owner Terminal sudo) and moves only exact apps to one root-only
directory. It does not touch the signed ZIPs, receipts, installed app, filter
or VPN. A partial move leaves the already moved apps isolated and records it.
"""

# Standalone laboratory payloads deliberately do not import a repository helper.
def _aegis_fleet(template):
    """Resolve local configuration before any operation; no fleet defaults."""
    import os
    import re
    def required(match):
        name = match.group(1)
        value = (os.environ.get(name) or os.path.expanduser('~') if name == 'AEGIS_OWNER_HOME'
                 else os.environ.get(name, ''))
        # Values can enter quoted Python/shell payloads: forbid metacharacters.
        pattern = r'[A-Za-z0-9_./@:+-]+'
        if not value or not re.fullmatch(pattern, value):
            raise ValueError('fleet configuration required or unsafe: ' + name)
        if name.endswith(('_HOME', '_IDENTITY', '_CONFIG', '_KNOWN_HOSTS')) and not value.startswith('/'):
            raise ValueError('fleet configuration must be absolute: ' + name)
        if name.endswith('_SHA256') and not re.fullmatch(r'[0-9a-f]{64}', value):
            raise ValueError('fleet configuration requires SHA-256: ' + name)
        return value
    binary = isinstance(template, bytes)
    if binary:
        template = template.decode('utf-8')
    value = re.sub(r'\$\{(AEGIS_[A-Z0-9_]+)\}', required, template)
    return value.encode('utf-8') if binary else value


import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

MANIFEST_SHA256 = 'c30b0c07e94ff24b8b532969dabb3687af6abc50fcf97671d05c3c63cc77df81'
BACKUPS = Path(_aegis_fleet('${AEGIS_OWNER_HOME}/Library/Application Support/aegis-packaging/install/backups'))
QUARANTINE = Path('/private/var/root/Library/Application Support/aegis-packaging/quarantine-v25-v29-20261102-r1')
VERSIONS = tuple(range(25, 30))
TEAM = 'ABCDE12345'


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def sha_fd(fd):
    h = hashlib.sha256()
    size = os.fstat(fd).st_size
    for offset in range(0, size, 1024 * 1024):
        part = os.pread(fd, min(1024 * 1024, size - offset), offset)
        need(len(part) == min(1024 * 1024, size - offset), 'held_host_short_read')
        h.update(part)
    need(not os.pread(fd, 1, size), 'held_host_grew')
    return h.hexdigest()


def generation(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def stable_directory(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid)


def direct_file(path):
    need(path.is_absolute() and path.resolve() == path, 'path_alias')
    st = path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, 'file_not_regular_single_link')
    return st


def direct_app(path, parent=BACKUPS):
    need(path.is_absolute() and path.parent == parent and path.resolve() == path,
         'backup_app_path')
    st = path.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == 501, 'backup_app_not_owner_directory')
    return st


def version(path):
    return subprocess.check_output(
        ['/usr/libexec/PlistBuddy', '-c', 'Print :CFBundleVersion',
         str(path / 'Contents/Info.plist')], text=True, timeout=15).strip()


def signature(path):
    raw = subprocess.check_output(['/usr/bin/codesign', '-dv', '--verbose=4', str(path)],
                                  stderr=subprocess.STDOUT, text=True, timeout=30)
    fields = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
    need(fields.get('Identifier') == 'dev.aegis.macos' and
         fields.get('TeamIdentifier') == TEAM, 'backup_app_signature_identity')
    return fields.get('CDHash')


def admit(manifest, already_moved=frozenset()):
    direct_file(manifest)
    need(sha(manifest) == MANIFEST_SHA256, 'manifest_digest')
    data = json.loads(manifest.read_bytes())
    need(data.get('schema') == 'aegis_weak_backup_host_identity_v1' and
         len(data.get('rows', [])) == 5, 'manifest_schema_or_count')
    rows = sorted(data['rows'], key=lambda x: x['version'])
    need(tuple(x['version'] for x in rows) == VERSIONS, 'manifest_versions')
    for row in rows:
        v = row['version']
        app = Path(row['app'])
        need(re.fullmatch(rf'AEGIS\.app\.replaced-{v}-2026[0-9]{{4}}T[0-9]{{6}}Z', app.name),
             'backup_app_name')
        moved = v in already_moved
        observed = QUARANTINE / app.name if moved else app
        if moved:
            need(not app.exists() and not app.is_symlink(), 'resumed_source_still_present')
        else:
            need(not (QUARANTINE / app.name).exists(), 'unexpected_quarantined_copy')
        app_st = direct_app(observed, QUARANTINE if moved else BACKUPS)
        host = observed / 'Contents/MacOS/aegis-ne-host'
        host_st = direct_file(host)
        need(host_st.st_size == row['host_size'] and sha(host) == row['host_sha256'],
             'backup_host_bytes_changed')
        need(version(observed) == str(v) and signature(observed) == row['cdhash'],
             'backup_app_version_or_signature_changed')
        row['_admitted_app_generation'] = generation(app_st)
        row['_admitted_host_generation'] = generation(host_st)
        receipt = Path(row['receipt'])
        archive = Path(row['stapled_zip'])
        direct_file(receipt)
        direct_file(archive)
        need(sha(receipt) == row['receipt_sha256'] and
             sha(archive) == row['stapled_zip_sha256'], 'retained_recovery_receipt_or_zip_changed')
        build = json.loads(receipt.read_bytes())
        need(build['commit'] == row['ledger_commit'] and
             build['bundle_version'] == str(v) and
             build['stapled_zip_sha256'] == row['stapled_zip_sha256'],
             'retained_recovery_binding_changed')
    return rows


def stopped():
    raw = subprocess.check_output(['/usr/sbin/scutil', '--nc', 'list'], text=True, timeout=15)
    entries = [line for line in raw.splitlines() if 'VPN (dev.aegis.macos)' in line]
    need(entries and all('(Disconnected)' in line for line in entries),
         'vpn_not_confirmed_disconnected')


def private_destination():
    # The root home is outside the user-owned backup tree. Never follow a
    # preexisting symlink or accept a destination that already holds data.
    need(str(QUARANTINE).startswith('/private/var/root/Library/Application Support/'),
         'quarantine_root')
    current = Path('/')
    for part in QUARANTINE.parts[1:-1]:
        current /= part
        if current.exists():
            need(stat.S_ISDIR(current.lstat().st_mode), 'quarantine_ancestor_alias')
        else:
            current.mkdir(mode=0o700)
    if not QUARANTINE.exists():
        QUARANTINE.mkdir(mode=0o700)
    st = QUARANTINE.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o700,
         'quarantine_not_root_private')


def plan(rows):
    return [{'version': row['version'], 'source_path': row['app'],
             'quarantine_path': str(QUARANTINE / Path(row['app']).name),
             'host_sha256': row['host_sha256'],
             'retained_zip_path': row['stapled_zip'],
             'retained_zip_sha256': row['stapled_zip_sha256']}
            for row in rows]


def prior_receipt(path, pin):
    need(path is not None and path.is_absolute() and re.fullmatch(r'[0-9a-f]{64}', pin or ''),
         'resume_receipt_pin_required')
    direct_file(path)
    need(sha(path) == pin, 'resume_receipt_digest')
    data = json.loads(path.read_bytes())
    need(data.get('schema') == 'aegis_weak_backup_quarantine_v1' and
         data.get('manifest_sha256') == MANIFEST_SHA256 and
         data.get('quarantine') == str(QUARANTINE), 'resume_receipt_scope')
    moved = data.get('moved')
    need(isinstance(moved, list) and len(moved) < 5 and
         [x.get('version') for x in moved] == list(VERSIONS[:len(moved)]),
         'resume_move_order')
    return data, {x['version'] for x in moved}


def held_source(row, backup_fd, backup_identity):
    """Hold parent, app and executable across one exact renameat operation."""
    name = Path(row['app']).name
    need(stable_directory(os.fstat(backup_fd)) == backup_identity and
         stable_directory(BACKUPS.lstat()) == backup_identity,
         'backup_parent_generation_changed')
    app_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=backup_fd)
    need(generation(os.fstat(app_fd)) == row['_admitted_app_generation'],
         'backup_app_generation_changed')
    children = [app_fd]
    try:
        parent = app_fd
        for component in ('Contents', 'MacOS'):
            parent = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                             dir_fd=parent)
            children.append(parent)
        host_fd = os.open('aegis-ne-host', os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        children.append(host_fd)
        need(generation(os.fstat(host_fd)) == row['_admitted_host_generation'] and
             sha_fd(host_fd) == row['host_sha256'], 'held_host_changed_before_move')
        return children
    except Exception:
        for fd in reversed(children):
            os.close(fd)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--receipt', type=Path)
    parser.add_argument('--resume-receipt', type=Path)
    parser.add_argument('--resume-sha256')
    args = parser.parse_args()
    need(bool(args.resume_receipt) == bool(args.resume_sha256), 'resume_pair_required')
    need(not args.resume_receipt or args.execute and os.geteuid() == 0,
         'resume_requires_root_execute')
    old, already_moved = prior_receipt(args.resume_receipt, args.resume_sha256) if args.resume_receipt else (None, set())
    rows = admit(args.manifest, already_moved)
    expected_plan = plan(rows)
    if old is not None:
        need(old.get('plan') == expected_plan and
             old.get('moved') == [
                 {'version': row['version'], 'source_path': row['source_path'],
                  'quarantine_path': row['quarantine_path'],
                  'host_sha256': row['host_sha256']}
                 for row in expected_plan[:len(already_moved)]],
             'resume_receipt_plan_or_moves_changed')
    stopped()
    if not args.execute:
        print(json.dumps({'admitted': len(rows), 'versions': list(VERSIONS),
                          'manifest_sha256': MANIFEST_SHA256,
                          'quarantine': str(QUARANTINE), 'executed': False}, sort_keys=True))
        return 0
    need(os.geteuid() == 0 and args.receipt is not None and args.receipt.is_absolute(),
         'root_and_absolute_receipt_required')
    private_destination()
    need(set(p.name for p in QUARANTINE.iterdir()) ==
         {Path(row['app']).name for row in rows if row['version'] in already_moved},
         'quarantine_contents_mismatch')
    result = {'schema': 'aegis_weak_backup_quarantine_v1',
              'manifest_sha256': MANIFEST_SHA256, 'quarantine': str(QUARANTINE),
              'plan': expected_plan, 'resumed_from_sha256': args.resume_sha256,
              'moved': list(old['moved']) if old else [], 'failed': None}
    fd = os.open(args.receipt, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    backup_fd = os.open(BACKUPS, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    quarantine_fd = os.open(QUARANTINE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    backup_identity = stable_directory(os.fstat(backup_fd))
    quarantine_identity = stable_directory(os.fstat(quarantine_fd))
    def persist():
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        os.write(fd, (json.dumps(result, sort_keys=True, indent=2) + '\n').encode())
        os.fsync(fd)
    try:
        persist()
        for row in rows:
            if row['version'] in already_moved:
                continue
            src = Path(row['app'])
            dst = QUARANTINE / src.name
            need(not dst.exists() and not dst.is_symlink(), 'quarantine_target_exists')
            need(stable_directory(os.fstat(quarantine_fd)) == quarantine_identity and
                 stable_directory(QUARANTINE.lstat()) == quarantine_identity,
                 'quarantine_directory_changed')
            held = held_source(row, backup_fd, backup_identity)
            try:
                need(sha(Path(row['receipt'])) == row['receipt_sha256'] and
                     sha(Path(row['stapled_zip'])) == row['stapled_zip_sha256'],
                     'recovery_changed_before_move')
                os.rename(src.name, dst.name, src_dir_fd=backup_fd,
                          dst_dir_fd=quarantine_fd)
                os.fsync(backup_fd)
                os.fsync(quarantine_fd)
                need(generation(os.fstat(held[0]))[:6] == row['_admitted_app_generation'][:6] and
                     os.stat(dst.name, dir_fd=quarantine_fd, follow_symlinks=False).st_ino ==
                     row['_admitted_app_generation'][1] and
                     not src.exists() and not src.is_symlink() and
                     sha_fd(held[-1]) == row['host_sha256'] and
                     sha(dst / 'Contents/MacOS/aegis-ne-host') == row['host_sha256'] and
                     signature(dst) == row['cdhash'] and
                     sha(Path(row['receipt'])) == row['receipt_sha256'] and
                     sha(Path(row['stapled_zip'])) == row['stapled_zip_sha256'] and
                     stable_directory(BACKUPS.lstat()) == backup_identity and
                     stable_directory(QUARANTINE.lstat()) == quarantine_identity,
                     'quarantine_move_unverified')
                result['moved'].append({'version': row['version'],
                                        'source_path': str(src), 'quarantine_path': str(dst),
                                        'host_sha256': row['host_sha256']})
                persist()
            except Exception as exc:
                result['failed'] = {'version': row['version'], 'error_type': type(exc).__name__}
                raise
            finally:
                for hfd in reversed(held):
                    os.close(hfd)
    finally:
        persist()
        os.close(quarantine_fd)
        os.close(backup_fd)
        os.close(fd)
    print(json.dumps({'moved': len(result['moved']), 'quarantine': str(QUARANTINE),
                      'receipt': str(args.receipt)}, sort_keys=True))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print('quarantine refused:', type(exc).__name__, str(exc), file=sys.stderr)
        raise SystemExit(3)
