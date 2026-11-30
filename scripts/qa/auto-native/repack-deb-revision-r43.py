#!/usr/bin/python3
"""Create a second Debian revision from one exact, verified client payload.

Runs only inside an owned disposable Linux guest. No source compilation occurs.
Failed extraction/build trees are retained in the caller's private work root.
"""

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time

SCHEMA = 'aegis_one_build_deb_revision_r42'
NAME = re.compile(r'^aegis-(?:client|server)_(0\.3\.50-[1-9][0-9]*)_arm64\.deb$')


def sha(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            value.update(block)
    return value.hexdigest()


def fixed_file(path, maximum):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or info.st_mode & 0o022 or not 0 < info.st_size <= maximum):
        raise RuntimeError('fixed_root_file_required')
    return info


def private_root(path):
    if not path.is_absolute() or path.is_symlink() or path.resolve() != path:
        raise RuntimeError('private_absolute_root_required')
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise RuntimeError('private_root_mode_required')


def call(argv, timeout=120):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout,
                            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    if result.returncode:
        raise RuntimeError('command_failed_' + Path(argv[0]).name)
    if len(result.stdout) > 65536 or len(result.stderr) > 65536:
        raise RuntimeError('command_output_bound')
    return result.stdout.decode('utf-8', 'strict')


def entries(root):
    """Content, mode and owner identity for every data/control member."""
    result = {}
    for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
        for name in sorted(dirs + files):
            path = Path(current) / name
            rel = path.relative_to(root).as_posix()
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                kind, identity = 'dir', None
            elif stat.S_ISREG(info.st_mode):
                kind, identity = 'file', sha(path)
            elif stat.S_ISLNK(info.st_mode):
                kind, identity = 'symlink', os.readlink(path)
            else:
                raise RuntimeError('unexpected_package_member_type')
            result[rel] = (kind, stat.S_IMODE(info.st_mode), info.st_uid,
                           info.st_gid, identity)
    return result


def change_control_version(raw, old, new):
    lines = raw.decode('utf-8', 'strict').splitlines(keepends=True)
    positions = [i for i, line in enumerate(lines) if line.startswith('Version: ')]
    if len(positions) != 1 or lines[positions[0]] != f'Version: {old}\n':
        raise RuntimeError('old_control_version_not_exact')
    lines[positions[0]] = f'Version: {new}\n'
    result = ''.join(lines).encode()
    if result.replace(f'Version: {new}\n'.encode(),
                      f'Version: {old}\n'.encode(), 1) != raw:
        raise RuntimeError('control_changed_beyond_version')
    return result


def change_removal_version(raw, old, new):
    """Change only the generated hook's finite package-version binding."""
    tree = ast.parse(raw)
    rows = [node for node in tree.body if isinstance(node, ast.Assign) and
            len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and
            node.targets[0].id == 'EXPECTED']
    if len(rows) != 1:
        raise RuntimeError('single_removal_roster_required')
    value = rows[0].value
    if (not isinstance(value, ast.Call) or not isinstance(value.func, ast.Attribute) or
            not isinstance(value.func.value, ast.Name) or value.func.value.id != 'json' or
            value.func.attr != 'loads' or len(value.args) != 1 or value.keywords or
            not isinstance(value.args[0], ast.Constant) or type(value.args[0].value) is not str):
        raise RuntimeError('exact_removal_roster_literal_required')
    literal = value.args[0]
    def pairs(rows):
        result = dict(rows)
        if len(result) != len(rows):
            raise RuntimeError('duplicate_roster_key')
        return result
    payload = json.loads(literal.value, object_pairs_hook=pairs)
    if set(payload) != {'files', 'install_sha256', 'package_version'} or payload['package_version'] != old:
        raise RuntimeError('old_removal_version_not_exact')
    canonical = lambda data: json.dumps(data, sort_keys=True, separators=(',', ':'))
    if canonical(payload) != literal.value:
        raise RuntimeError('noncanonical_removal_roster')
    payload['package_version'] = new
    lines = raw.splitlines(keepends=True)
    start = sum(map(len, lines[:literal.lineno - 1])) + literal.col_offset
    end = sum(map(len, lines[:literal.end_lineno - 1])) + literal.end_col_offset
    if raw[start:end] != repr(literal.value).encode():
        raise RuntimeError('generated_removal_literal_changed')
    return raw[:start] + repr(canonical(payload)).encode() + raw[end:]


def adjacent_pair(old, new):
    left = re.fullmatch(r'0\.3\.50-([1-9][0-9]*)', old)
    right = re.fullmatch(r'0\.3\.50-([1-9][0-9]*)', new)
    return bool(left and right and int(right.group(1)) == int(left.group(1)) + 1
                and int(left.group(1)) <= 999999)


def self_test():
    old = b'Package: aegis-client\nVersion: 0.3.50-1\nArchitecture: arm64\n'
    updated = change_control_version(old, '0.3.50-1', '0.3.50-2')
    assert updated == b'Package: aegis-client\nVersion: 0.3.50-2\nArchitecture: arm64\n'
    for bad in (old.replace(b'0.3.50-1', b'0.3.50-3'),
                old + b'Version: 0.3.50-1\n'):
        try:
            change_control_version(bad, '0.3.50-1', '0.3.50-2')
        except RuntimeError:
            pass
        else:
            raise AssertionError('bad_control_admitted')
    payload = json.dumps({'files': {'fixed': {'sha256': 'a' * 64}},
                          'install_sha256': 'b' * 64, 'package_version': '0.3.50-100'},
                         sort_keys=True, separators=(',', ':'))
    hook = ('import json\nEXPECTED = json.loads(' + repr(payload) + ')\n# fixed executable body\n').encode()
    changed = change_removal_version(hook, '0.3.50-100', '0.3.50-101')
    assert change_removal_version(changed, '0.3.50-101', '0.3.50-100') == hook
    later = change_removal_version(hook, '0.3.50-100', '0.3.50-102')
    assert change_removal_version(later, '0.3.50-102', '0.3.50-103') != hook
    assert adjacent_pair('0.3.50-102', '0.3.50-103')
    assert not adjacent_pair('0.3.50-102', '0.3.50-104')
    assert not adjacent_pair('0.3.50-0102', '0.3.50-103')
    for bad in (hook + hook, hook.replace(b'0.3.50-100', b'0.3.50-102')):
        try:
            change_removal_version(bad, '0.3.50-100', '0.3.50-101')
        except RuntimeError:
            pass
        else:
            raise AssertionError('bad_removal_roster_admitted')
    print(json.dumps({'schema': SCHEMA, 'self_test': 'pass',
                      'package_commands': 0, 'release_acceptance': False}))


def run(args):
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise RuntimeError('disposable_linux_root_required')
    private_root(args.work)
    if args.source.parent == args.work or args.output.parent != args.work:
        raise RuntimeError('source_output_scope_refused')
    if args.source.name != f'aegis-{args.role}_{args.old_version}_arm64.deb' or not NAME.fullmatch(args.source.name):
        raise RuntimeError('old_package_name_refused')
    if args.output.name != f'aegis-{args.role}_{args.new_version}_arm64.deb' or not NAME.fullmatch(args.output.name):
        raise RuntimeError('new_package_name_refused')
    if not adjacent_pair(args.old_version, args.new_version):
        raise RuntimeError('adjacent_batch_revision_pair_required')
    if args.output.exists() or args.output.is_symlink():
        raise RuntimeError('unique_output_required')
    fixed_file(args.source, 1 << 30)
    fixed_file(args.verifier, 1 << 20)
    if sha(args.source) != args.source_sha256 or sha(args.verifier) != args.verifier_sha256:
        raise RuntimeError('exact_package_or_verifier_hash_refused')
    attempt = args.work / ('repack-' + str(time.time_ns()))
    attempt.mkdir(mode=0o700)
    stage, check = attempt / 'stage', attempt / 'check'
    call(['/usr/bin/dpkg-deb', '-R', str(args.source), str(stage)], timeout=120)
    before = entries(stage)
    control = stage / 'DEBIAN/control'
    fixed_file(control, 1 << 20)
    control_old_sha = sha(control)
    control.write_bytes(change_control_version(control.read_bytes(), args.old_version,
                                               args.new_version))
    control_new_sha = sha(control)
    allowed = {'DEBIAN/control'}
    if args.role == 'client':
        for name in ('prerm', 'postrm'):
            path = stage / 'DEBIAN' / name
            fixed_file(path, 1 << 20)
            original = path.read_bytes()
            updated = change_removal_version(original, args.old_version, args.new_version)
            if change_removal_version(updated, args.new_version, args.old_version) != original:
                raise RuntimeError('removal_changed_beyond_version')
            path.write_bytes(updated)
            allowed.add('DEBIAN/' + name)
    expected = entries(stage)
    if set(before) != set(expected) or {k: v for k, v in before.items() if k not in allowed} != {
            k: v for k, v in expected.items() if k not in allowed}:
        raise RuntimeError('staging_changed_beyond_version_identity')
    call(['/usr/bin/dpkg-deb', '--root-owner-group', '--build', '-Zxz',
          str(stage), str(args.output)], timeout=180)
    fixed_file(args.output, 1 << 30)
    call(['/usr/bin/python3', '-I', '-B', str(args.verifier), str(args.output)], timeout=60)
    call(['/usr/bin/dpkg-deb', '-R', str(args.output), str(check)], timeout=120)
    if entries(check) != expected:
        raise RuntimeError('repacked_package_member_mismatch')
    if call(['/usr/bin/dpkg-deb', '-f', str(args.output), 'Version']).strip() != args.new_version:
        raise RuntimeError('new_version_field_mismatch')
    if call(['/usr/bin/dpkg-deb', '-f', str(args.output), 'Architecture']).strip() != 'arm64':
        raise RuntimeError('new_architecture_field_mismatch')
    receipt = {'schema': SCHEMA, 'role':args.role, 'source_sha256': args.source_sha256,
               'output_sha256': sha(args.output), 'old_version': args.old_version,
               'new_version': args.new_version, 'member_count': len(expected),
               'scriptlets_same': all(name in before and before[name] == expected[name]
                                      for name in before if name.startswith('DEBIAN/') and name != 'DEBIAN/control'),
               'control_old_sha256': control_old_sha,
               'control_new_sha256': control_new_sha,
               'all_other_members_equal': True, 'owner_verifier_sha256': args.verifier_sha256,
               'changed_control_members': sorted(allowed),
               'scriptlet_mutation_scope': 'package_version_literal_only' if args.role == 'client' else 'none',
               'release_acceptance': False}
    target = attempt / 'receipt.json'
    with target.open('x') as output:
        json.dump(receipt, output, sort_keys=True)
        output.write('\n')
        output.flush()
        os.fsync(output.fileno())
    print(json.dumps({'status': 'repack_verified', 'receipt': str(target),
                      'source_sha256': args.source_sha256,
                      'output_sha256': receipt['output_sha256'],
                      'release_acceptance': False}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--role', choices=('client','server'))
    parser.add_argument('--source', type=Path)
    parser.add_argument('--source-sha256')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--old-version')
    parser.add_argument('--new-version')
    parser.add_argument('--work', type=Path)
    parser.add_argument('--verifier', type=Path)
    parser.add_argument('--verifier-sha256')
    args = parser.parse_args()
    if args.self_test:
        self_test()
    else:
        if any(value is None for name, value in vars(args).items() if name != 'self_test'):
            parser.error('all exact package arguments required')
        run(args)


if __name__ == '__main__':
    main()
