#!/usr/bin/env python3
"""Run six R11 DEB metadata edges in one disposable pinned Linux container."""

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
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time

REPO = Path('/private/tmp/aegis-reviewer_a-guard-20261029')
IMAGE = 'sha256:dad47ecf3724325ca3b28bf7acdf8b47e5dd59d54c32c45168251863c6dcc0c5'
DOCKER = '/opt/homebrew/bin/docker'
R11 = Path('/private/tmp/aegis-linux-delivery-execution-06f75215-r11')
R11_SHA = {
    'client': 'f821e77bd037529b6cfb9dec30e3172b9cace92cdf91eca79aac438923383e69',
    'server': '0c8c57e87a594d043c17c419cc1d9dbf2f045e27fa47284bb5d15f3b0d9168dd',
}
REPACKER_SHA = '9f200c443058431d36edbc5a00faa0f6ea0d86b8bc4570fe179f2fa6039e6df1'
SOURCE_NAMES = (
    'scripts/qa/auto-native/run-metadata-lineage-control-r43.py',
    'scripts/qa/auto-native/metadata-lineage-guest-r43.py',
    'scripts/qa/auto-native/repack-deb-revision-r43.py',
    'scripts/verify-deb-archive-ownership.py',
)


def sha(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        while block := stream.read(1 << 20):
            value.update(block)
    return value.hexdigest()


def git(*args):
    return subprocess.check_output(['git', *args], cwd=REPO, timeout=30)


def write_once(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(value)
        output.flush()
        os.fsync(output.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def fixed_source(path, relative, commit):
    if path.absolute() != REPO / relative:
        raise RuntimeError('source_path_refused')
    for parent in path.parents:
        if not stat.S_ISDIR(parent.lstat().st_mode):
            raise RuntimeError('source_parent_symlink_refused')
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or
            info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o644):
        raise RuntimeError('source_leaf_refused')
    raw = path.read_bytes()
    if git('show', commit + ':' + relative) != raw:
        raise RuntimeError('source_commit_mismatch')
    return raw


def main():
    if sys.flags.optimize:
        raise RuntimeError('optimized_python_refused')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--attempt', required=True)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    if (not re.fullmatch('[0-9a-f]{40}', args.source_commit) or
            not re.fullmatch('r[1-9][0-9]{0,2}', args.attempt) or
            args.output.parent != Path('/private/tmp') or
            not re.fullmatch(r'aegis-metadata-lineage-[a-z0-9-]{8,80}',
                             args.output.name)):
        raise RuntimeError('typed_args_refused')
    if args.output.exists() or args.output.is_symlink():
        raise RuntimeError('unique_output_required')
    if git('rev-parse', 'HEAD').decode().strip() != args.source_commit or git('status', '--porcelain', '--untracked-files=all'):
        raise RuntimeError('clean_exact_source_commit_required')
    source = {}
    for relative in SOURCE_NAMES:
        source[relative] = fixed_source(REPO / relative, relative, args.source_commit)
    if hashlib.sha256(source[SOURCE_NAMES[2]]).hexdigest() != REPACKER_SHA:
        raise RuntimeError('committed_repacker_hash_refused')
    for role, expected in R11_SHA.items():
        path = R11 / f'aegis-{role}_0.3.50-100_arm64.deb'
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                info.st_size <= 0 or info.st_size > 16 << 20 or sha(path) != expected):
            raise RuntimeError('r11_source_package_refused')
        sidecar = path.with_name(path.name + '.sha256')
        sidecar_info = sidecar.lstat()
        if (not stat.S_ISREG(sidecar_info.st_mode) or sidecar_info.st_nlink != 1
                or not 0 < sidecar_info.st_size <= 256):
            raise RuntimeError('r11_source_sidecar_type_refused')
        if sidecar.read_text().strip() != expected + '  ' + path.name:
            raise RuntimeError('r11_source_sidecar_refused')
    if any(Path(_aegis_fleet('${AEGIS_OWNER_HOME}/.aegis-lab/locks')).glob('timing-*')):
        raise RuntimeError('timing_lock_present')
    if shutil.disk_usage('/System/Volumes/Data').free < 35 << 30:
        raise RuntimeError('start_space_floor')
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    steps = []
    created = False
    create_attempted = False
    process = None
    error = None
    closure_error = None
    removed_on_pass = False
    name = 'reviewer_a-metadata-lineage-' + args.source_commit[:8] + '-' + args.attempt
    label = {'aegis.source': args.source_commit, 'aegis.attempt': args.attempt,
             'aegis.purpose': 'metadata-lineage-control'}
    source_hashes = {name: hashlib.sha256(raw).hexdigest()
                     for name, raw in source.items()}

    def docker(step, argv, timeout=90, required=True, input_bytes=None):
        with (args.output / (step + '.stdout')).open('xb') as stdout, (args.output / (step + '.stderr')).open('xb') as stderr:
            options = {'stdout': stdout, 'stderr': stderr, 'timeout': timeout}
            if input_bytes is None:
                options['stdin'] = subprocess.DEVNULL
            else:
                options['input'] = input_bytes
            result = subprocess.run([DOCKER, *argv], **options)
        steps.append({'step': step, 'returncode': result.returncode})
        if required and result.returncode:
            raise RuntimeError('docker_' + step + '_failed')
        return result

    try:
        verifier_sha = hashlib.sha256(source[SOURCE_NAMES[3]]).hexdigest()
        guest = source[SOURCE_NAMES[1]]
        if guest.count(b'SOURCE_SHA') != 1 or guest.count(b'VERIFIER_SHA') != 2:
            raise RuntimeError('guest_template_refused')
        guest = guest.replace(b'SOURCE_SHA', args.source_commit.encode()).replace(
            b'VERIFIER_SHA', verifier_sha.encode())
        write_once(args.output / 'guest-prepared.py', guest)
        inputs = [
            ('batch.py', args.output / 'guest-prepared.py', 0o500,
             hashlib.sha256(guest).hexdigest()),
            ('repacker.py', REPO / SOURCE_NAMES[2], 0o500,
             source_hashes[SOURCE_NAMES[2]]),
            ('verifier.py', REPO / SOURCE_NAMES[3], 0o500,
             source_hashes[SOURCE_NAMES[3]]),
        ]
        inputs += [(f'aegis-{role}_0.3.50-100_arm64.deb',
                    R11 / f'aegis-{role}_0.3.50-100_arm64.deb',
                    0o644, R11_SHA[role]) for role in ('client', 'server')]
        members = {}
        tar_stream = io.BytesIO()
        with tarfile.open(fileobj=tar_stream, mode='w',
                          format=tarfile.USTAR_FORMAT) as archive:
            for index, (member_name, path, mode, expected_sha) in enumerate(inputs):
                if index in (1, 2):
                    relative = SOURCE_NAMES[index + 1]
                    if fixed_source(path, relative, args.source_commit) != source[relative]:
                        raise RuntimeError('source_changed_before_archive')
                info = path.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                        not 0 < info.st_size <= 16 << 20):
                    raise RuntimeError('archive_input_type_refused')
                raw = path.read_bytes()
                if hashlib.sha256(raw).hexdigest() != expected_sha or len(raw) != info.st_size:
                    raise RuntimeError('archive_input_sha_refused')
                entry = tarfile.TarInfo(member_name)
                entry.size = len(raw)
                entry.uid = entry.gid = 0
                entry.uname = entry.gname = 'root'
                entry.mode = mode
                entry.mtime = 0
                archive.addfile(entry, io.BytesIO(raw))
                members[member_name] = {'sha256': expected_sha, 'bytes': len(raw),
                                 'mode': mode, 'uid': 0, 'gid': 0}
        archive_bytes = tar_stream.getvalue()
        if not 0 < len(archive_bytes) <= 32 << 20:
            raise RuntimeError('archive_size_refused')
        archive_sha = hashlib.sha256(archive_bytes).hexdigest()
        source_manifest = {'schema': 'aegis_metadata_lineage_source_manifest_v1',
                           'source_commit': args.source_commit,
                           'source_sha256': source_hashes,
                           'guest_prepared_sha256': sha(args.output / 'guest-prepared.py'),
                           'archive_sha256': archive_sha,
                           'archive_bytes': len(archive_bytes),
                           'archive_members': members,
                           'r11_source_commit': '06f752157c2055459556b8bf7245006b243ee758',
                           'r11_deb100_sha256': R11_SHA,
                           'image': IMAGE}
        write_once(args.output / 'source-file-manifest.json',
                   (json.dumps(source_manifest, sort_keys=True,
                               separators=(',', ':')) + '\n').encode())
        if name != ('reviewer_a-metadata-lineage-' + args.source_commit[:8] +
                    '-' + args.attempt):
            raise RuntimeError('container_name_changed_before_docker')
        absent = docker('absence', ['inspect', name], required=False)
        if absent.returncode == 0:
            raise RuntimeError('container_name_already_exists')
        absent_error = (args.output / 'absence.stderr').read_text().lower()
        if 'no such object' not in absent_error or name.lower() not in absent_error:
            raise RuntimeError('container_absence_unproven')
        docker('absence-daemon', ['version', '--format', '{{.Server.Version}}'])
        docker('image', ['image', 'inspect', IMAGE])
        info = json.loads((args.output / 'image.stdout').read_bytes())[0]
        if (info['Id'] != IMAGE or info['Architecture'] != 'arm64' or
                info['Os'] != 'linux' or info['Config'].get('User') != '0:0' or
                info['Config'].get('Entrypoint') not in (None, [])):
            raise RuntimeError('exact_image_refused')
        create_attempted = True
        docker('create', ['create', '--name', name, '--network', 'none',
                          '--cgroupns', 'private', '--cap-drop', 'ALL',
                          '--security-opt', 'no-new-privileges',
                          '--pids-limit', '128', '--memory', '2g', '--cpus', '2',
                          '--label', 'aegis.source=' + label['aegis.source'],
                          '--label', 'aegis.attempt=' + label['aegis.attempt'],
                          '--label', 'aegis.purpose=' + label['aegis.purpose'],
                          IMAGE, '/usr/bin/timeout', '-k10s', '1500s',
                          '/usr/bin/python3', '-I', '-B', '/batch.py'])
        docker('created-object', ['inspect', name])
        info = json.loads((args.output / 'created-object.stdout').read_bytes())[0]
        host_config = info['HostConfig']
        if (info['Name'] != '/' + name or info['Image'] != IMAGE or
                info['State']['Pid'] != 0 or info['State']['Status'] != 'created' or
                any(info['Config']['Labels'].get(k) != v for k, v in label.items()) or
                info['Config'].get('Cmd') != ['/usr/bin/timeout', '-k10s', '1500s',
                                              '/usr/bin/python3', '-I', '-B', '/batch.py'] or
                info['Config'].get('Entrypoint') not in (None, []) or
                info['Config'].get('User') != '0:0' or
                host_config['NetworkMode'] != 'none' or
                host_config.get('Binds') not in (None, []) or
                host_config.get('Mounts') not in (None, []) or
                info.get('Mounts') != [] or
                host_config['CgroupnsMode'] != 'private' or
                host_config['Privileged'] is not False or
                host_config['CapDrop'] != ['ALL'] or
                host_config['SecurityOpt'] != ['no-new-privileges'] or
                host_config['PidsLimit'] != 128 or
                host_config['Memory'] != 2 * 1024**3 or
                host_config['NanoCpus'] != 2 * 10**9):
            raise RuntimeError('created_identity_refused')
        created = True
        for index, (leaf, path, _mode, expected_sha) in enumerate(inputs):
            if index in (1, 2):
                relative = SOURCE_NAMES[index + 1]
                if fixed_source(path, relative, args.source_commit) != source[relative]:
                    raise RuntimeError('source_changed_before_copy')
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                    sha(path) != expected_sha):
                raise RuntimeError('copy_input_sha_changed')
        if hashlib.sha256(archive_bytes).hexdigest() != archive_sha:
            raise RuntimeError('archive_changed_before_copy')
        docker('copy-owned-tar', ['cp', '--archive', '-', name + ':/'],
               timeout=180, input_bytes=archive_bytes)
        for leaf, _path, mode, expected_sha in inputs:
            probe = subprocess.run([DOCKER, 'cp', name + ':/' + leaf, '-'],
                                   stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=90)
            if (probe.returncode or len(probe.stdout) > 20 << 20 or
                    len(probe.stderr) > 4096):
                raise RuntimeError('staged_member_probe_failed')
            with tarfile.open(fileobj=io.BytesIO(probe.stdout), mode='r:*') as staged:
                entries = staged.getmembers()
                if (len(entries) != 1 or entries[0].name not in
                        (leaf, './' + leaf) or not entries[0].isfile() or
                        entries[0].uid != 0 or entries[0].gid != 0 or
                        entries[0].mode != mode or
                        entries[0].size != members[leaf]['bytes'] or
                        hashlib.sha256(staged.extractfile(entries[0]).read()).hexdigest() !=
                        expected_sha):
                    raise RuntimeError('staged_member_identity_refused')
            steps.append({'step': 'probe-' + leaf, 'returncode': 0,
                          'sha256': expected_sha, 'mode': mode, 'uid': 0, 'gid': 0})
        started = time.monotonic()
        with (args.output / 'run.stdout').open('xb') as stdout, (args.output / 'run.stderr').open('xb') as stderr:
            process = subprocess.Popen([DOCKER, 'start', '-a', name], stdin=subprocess.DEVNULL,
                                       stdout=stdout, stderr=stderr)
            while process.poll() is None:
                if shutil.disk_usage('/System/Volumes/Data').free < 30 << 30:
                    raise RuntimeError('data_floor_during_run')
                if time.monotonic() - started > 1800:
                    raise TimeoutError('lineage_container_bound')
                time.sleep(2)
        steps.append({'step': 'run', 'returncode': process.returncode})
        docker('copy-report', ['cp', name + ':/lineage-report.json',
                               str(args.output / 'lineage-report.json')], required=False)
        if not (args.output / 'lineage-report.json').is_file():
            raise RuntimeError('lineage_report_missing')
        if not 0 < (args.output / 'lineage-report.json').stat().st_size <= 128 << 10:
            raise RuntimeError('lineage_report_size_refused')
        report = json.loads((args.output / 'lineage-report.json').read_bytes())
        edges = report['edges']
        if (report['schema'] != 'aegis_r11_deb_metadata_lineage_v1' or
                report['source_commit'] != args.source_commit or
                report['source_r11_commit'] != '06f752157c2055459556b8bf7245006b243ee758' or
                report['runtime'] != {'euid': 0, 'sys_platform': 'linux',
                                      'machine': 'aarch64', 'libc': 'glibc 2.39'} or
                report['repacker_sha256'] != REPACKER_SHA or
                report['verifier_sha256'] != verifier_sha or
                report['source_deb100_sha256'] != R11_SHA or
                report['compiler_commands'] != 0 or report['complete'] is not True or
                report['error_class'] is not None or len(edges) != 6 or
                report['installed_acceptance'] is not False or
                report['release_acceptance'] is not False or process.returncode != 0):
            raise RuntimeError('lineage_report_refused')
        for role in ('client', 'server'):
            role_edges = [row for row in edges if row['role'] == role]
            if (len(role_edges) != 3 or
                    [(row['old_revision'], row['new_revision']) for row in role_edges] !=
                    [(100, 101), (101, 102), (102, 103)] or
                    role_edges[0]['source_sha256'] != R11_SHA[role] or
                    any(role_edges[i]['output_sha256'] != role_edges[i + 1]['source_sha256']
                        for i in (0, 1)) or
                    role_edges[-1].get('reverse_103_to_102_exact') is not True):
                raise RuntimeError('lineage_edges_refused')
    except BaseException as exc:
        error = {'class': type(exc).__name__, 'reason': str(exc)[:160]}
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
        if create_attempted:
            try:
                probe = docker('closure-probe', ['inspect', name], required=False)
                if probe.returncode:
                    stderr = (args.output / 'closure-probe.stderr').read_text().lower()
                    if ('no such object' not in stderr or name.lower() not in stderr or
                            docker('closure-daemon', ['version', '--format', '{{.Server.Version}}'], required=False).returncode):
                        raise RuntimeError('ambiguous_container_after_create')
                else:
                    info = json.loads((args.output / 'closure-probe.stdout').read_bytes())[0]
                    if (info['Name'] != '/' + name or info['Image'] != IMAGE or
                            any(info['Config']['Labels'].get(k) != v for k, v in label.items())):
                        raise RuntimeError('foreign_named_container_refused')
                    created = True
                    docker('stop', ['stop', '--time', '5', name], required=False)
                    docker('state', ['inspect', '--format', '{{json .State}}', name])
                    state = json.loads((args.output / 'state.stdout').read_bytes())
                    if state['Pid'] != 0 or state['Status'] not in ('exited', 'created'):
                        raise RuntimeError('container_not_stopped_pid0')
                    if not (args.output / 'lineage-report.json').exists():
                        docker('copy-partial', ['cp', name + ':/lineage-report.json',
                                                 str(args.output / 'lineage-report.json')],
                               required=False)
                    if error is None:
                        docker('remove', ['rm', name])
                        removed_on_pass = True
            except BaseException as exc:
                closure_error = {'class': type(exc).__name__, 'reason': str(exc)[:160]}
        summary = {'schema': 'aegis_r11_metadata_lineage_control_host_v1',
                   'source_commit': args.source_commit, 'source_r11_commit':
                   '06f752157c2055459556b8bf7245006b243ee758',
                   'source_sha256': {k: hashlib.sha256(v).hexdigest()
                                     for k, v in source.items()},
                   'source_file_manifest_sha256':
                   sha(args.output / 'source-file-manifest.json')
                   if (args.output / 'source-file-manifest.json').is_file() else None,
                   'r11_deb100_sha256': R11_SHA, 'image': IMAGE,
                   'guest_prepared_sha256': sha(args.output / 'guest-prepared.py')
                   if (args.output / 'guest-prepared.py').is_file() else None,
                   'container': name, 'steps': steps, 'error': error,
                   'closure_error': closure_error,
                   'lineage_report_sha256': sha(args.output / 'lineage-report.json')
                   if (args.output / 'lineage-report.json').is_file() else None,
                   'failed_container_retained_stopped': error is not None and
                   closure_error is None and created,
                   'container_removed_on_pass': removed_on_pass,
                   'compiler_commands': 0, 'docker_host_mounts': 0,
                   'installed_acceptance': False, 'release_acceptance': False,
                   'control_complete': error is None and closure_error is None and
                   removed_on_pass}
        write_once(args.output / 'summary.json',
                   (json.dumps(summary, sort_keys=True, separators=(',', ':')) + '\n').encode())
    return 0 if summary['control_complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
