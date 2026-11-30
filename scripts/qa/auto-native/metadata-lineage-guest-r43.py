#!/usr/bin/python3
"""Disposable root-Linux metadata lineage control; never installs a DEB."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time

SOURCE = {
    'client': 'f821e77bd037529b6cfb9dec30e3172b9cace92cdf91eca79aac438923383e69',
    'server': '0c8c57e87a594d043c17c419cc1d9dbf2f045e27fa47284bb5d15f3b0d9168dd',
}
REPACKER_SHA = '9f200c443058431d36edbc5a00faa0f6ea0d86b8bc4570fe179f2fa6039e6df1'
REPORT = Path('/lineage-report.json')
EXECUTION = Path('/metadata-lineage-control-r43')
rows = []


def sha(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        while block := stream.read(1 << 20):
            value.update(block)
    return value.hexdigest()


def persist(complete=False, error=None):
    raw = (json.dumps({'schema': 'aegis_r11_deb_metadata_lineage_v1',
                       'source_commit': 'SOURCE_SHA', 'source_r11_commit':
                       '06f752157c2055459556b8bf7245006b243ee758',
                       'runtime': {'euid': os.geteuid(), 'sys_platform': sys.platform,
                                   'machine': os.uname().machine,
                                   'libc': os.confstr('CS_GNU_LIBC_VERSION')},
                       'repacker_sha256': REPACKER_SHA,
                       'verifier_sha256': 'VERIFIER_SHA',
                       'source_deb100_sha256': SOURCE, 'edges': rows,
                       'compiler_commands': 0, 'installed_acceptance': False,
                       'release_acceptance': False, 'complete': complete,
                       'error_class': error}, sort_keys=True,
                      separators=(',', ':')) + '\n').encode()
    temp = REPORT.with_name('lineage-report.pending')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temp, REPORT)
    directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def call(argv, label, timeout=180):
    started = time.monotonic()
    result = subprocess.run(argv, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=timeout,
                            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    if len(result.stdout) > 1 << 20 or len(result.stderr) > 1 << 20:
        raise RuntimeError(label + '_output_bound')
    if result.returncode:
        raise RuntimeError(label + '_failed_' + str(result.returncode))
    return round(time.monotonic() - started, 3)


def main():
    if (sys.platform != 'linux' or os.geteuid() != 0 or
            os.uname().machine != 'aarch64' or
            os.confstr('CS_GNU_LIBC_VERSION') != 'glibc 2.39'):
        raise RuntimeError('exact_linux_runtime_required')
    repacker = Path('/repacker.py')
    verifier = Path('/verifier.py')
    if sha(repacker) != REPACKER_SHA or sha(verifier) != 'VERIFIER_SHA':
        raise RuntimeError('source_helper_sha_refused')
    spec = importlib.util.spec_from_file_location('exact_repacker', repacker)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    EXECUTION.mkdir(mode=0o700)
    private = EXECUTION.lstat()
    if (private.st_uid != 0 or private.st_gid != 0 or
            private.st_mode & 0o7777 != 0o700):
        raise RuntimeError('fresh_private_execution_root_required')
    persist()
    for role in ('client', 'server'):
        source = Path(f'/aegis-{role}_0.3.50-100_arm64.deb')
        if sha(source) != SOURCE[role]:
            raise RuntimeError('source_deb100_sha_refused')
        for revision in (100, 101, 102):
            new_version = f'0.3.50-{revision + 1}'
            work = EXECUTION / f'{role}-{revision + 1}'
            work.mkdir(mode=0o700)
            output = work / f'aegis-{role}_{new_version}_arm64.deb'
            elapsed = call(['/usr/bin/python3', '-I', '-B', str(repacker),
                            '--role', role, '--source', str(source),
                            '--source-sha256', sha(source), '--output', str(output),
                            '--old-version', f'0.3.50-{revision}',
                            '--new-version', new_version, '--work', str(work),
                            '--verifier', str(verifier),
                            '--verifier-sha256', sha(verifier)],
                           f'repack_{role}_{revision}', 240)
            receipts = list(work.glob('repack-*/receipt.json'))
            if len(receipts) != 1:
                raise RuntimeError('exact_repack_receipt_required')
            receipt = json.loads(receipts[0].read_bytes())
            changed = (['DEBIAN/control', 'DEBIAN/postrm', 'DEBIAN/prerm']
                       if role == 'client' else ['DEBIAN/control'])
            if (receipt['schema'] != 'aegis_one_build_deb_revision_r42' or
                    receipt['role'] != role or
                    receipt['source_sha256'] != sha(source) or
                    receipt['output_sha256'] != sha(output) or
                    receipt['old_version'] != f'0.3.50-{revision}' or
                    receipt['new_version'] != new_version or
                    receipt['changed_control_members'] != changed or
                    receipt['all_other_members_equal'] is not True or
                    receipt['member_count'] <= 0 or
                    receipt['release_acceptance'] is not False):
                raise RuntimeError('repack_receipt_refused')
            rows.append({'role': role, 'old_revision': revision,
                         'new_revision': revision + 1,
                         'source_sha256': sha(source),
                         'output_sha256': sha(output),
                         'receipt_sha256': sha(receipts[0]),
                         'member_count': receipt['member_count'],
                         'changed_control_members': changed,
                         'elapsed_seconds': elapsed})
            persist()
            if revision == 102:
                old_tree = EXECUTION / f'compare-{role}-102'
                new_tree = EXECUTION / f'compare-{role}-103'
                call(['/usr/bin/dpkg-deb', '-R', str(source), str(old_tree)],
                     'extract_102', 120)
                call(['/usr/bin/dpkg-deb', '-R', str(output), str(new_tree)],
                     'extract_103', 120)
                old_members = module.entries(old_tree)
                new_members = module.entries(new_tree)
                if set(old_members) != set(new_members):
                    raise RuntimeError('reverse_member_roster_changed')
                allowed = set(changed)
                for name in old_members:
                    if name in allowed and old_members[name][:4] != new_members[name][:4]:
                        raise RuntimeError('reverse_control_metadata_changed')
                    if name not in allowed and old_members[name] != new_members[name]:
                        raise RuntimeError('reverse_payload_changed')
                old_control = (old_tree / 'DEBIAN/control').read_bytes()
                new_control = (new_tree / 'DEBIAN/control').read_bytes()
                if module.change_control_version(new_control, '0.3.50-103',
                                                 '0.3.50-102') != old_control:
                    raise RuntimeError('reverse_control_changed')
                if role == 'client':
                    for leaf in ('prerm', 'postrm'):
                        if module.change_removal_version(
                                (new_tree / 'DEBIAN' / leaf).read_bytes(),
                                '0.3.50-103', '0.3.50-102') != (
                                old_tree / 'DEBIAN' / leaf).read_bytes():
                            raise RuntimeError('reverse_scriptlet_changed')
                rows[-1]['reverse_103_to_102_exact'] = True
                persist()
            source = output
    if len(rows) != 6 or any(row['new_revision'] != row['old_revision'] + 1
                              for row in rows):
        raise RuntimeError('six_adjacent_edges_required')
    persist(True)


if __name__ == '__main__':
    try:
        main()
    except BaseException as exc:
        persist(False, type(exc).__name__)
        raise
