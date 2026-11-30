#!/usr/bin/env python3
"""Recover finished A4 outputs from the stopped, failed collector container.

This operator never starts the container or executes code inside it. Its output
is a component artifact receipt, not an installed or release acceptance.
"""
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

if sys.flags.optimize:
    raise SystemExit('optimized_python_refused')
os.umask(0o077)
REPO = Path('/private/tmp/aegis-reviewer_a-guard-20261029')
SOURCE = '9a4f79030413af201ccc5042b086bac59d708a85'
REVIEW = Path('/private/tmp/aegis-a4-cold-source-independent-r1/review.json')
REVIEW_SHA = '88b1c0deae57db6e122ab16c230dfa9fcd70a75179f95f00264358346da580bf'
B = Path('/private/tmp/aegis-linux-delivery-build-9a4f7903-r1')
X = Path('/private/tmp/aegis-linux-delivery-input-execution-9a4f7903-r1')
OUT = Path('/private/tmp/aegis-linux-delivery-execution-9a4f7903-recovery-r2')
META = Path('/private/tmp/aegis-linux-lifecycle-metadata-execution-9a4f7903-recovery-r2')
R = Path('/private/tmp/aegis-a4-artifact-recovery-9a4f7903-r2')
ORIGINAL_SUMMARY_SHA = '6e0fc6e58453563d1cfed7585068841b7feedb844159e2ad0be596e172c441da'
HELPER_SHA = 'a0a6362d25bbf863711c613dbd3155bc5b6e341ccbf2a6ab9923e944b5478d4f'
SOURCE_MANIFEST_SHA = '3be72e100cf5327c9328cee08e90319d88f548f62502177150f049b0e6d14b0a'
CONTAINER_ID = '196c25af01711f1a599ce8877434c5888f7033c0c8cc0edb89e105a89f67b44a'
NAME = '/reviewer_a-linux-release-9a4f7903-r1'
IMAGE = 'sha256:dad47ecf3724325ca3b28bf7acdf8b47e5dd59d54c32c45168251863c6dcc0c5'
UPSTREAM = '0.3.50'
DOCKER = '/opt/homebrew/bin/docker'
CREATED_RECOVERY = False
DATA_ROOT_MTIME = {'client': (1793498829, 1793498933),
                   'server': (1793498821, 1793498939)}
EXPECTED_SUITES = (
    'test_installer_auto_v2', 'test_installer_auto_v2_boot',
    'test_installer_guardian_loader', 'test_installer_prepare_handoff',
    'test_installer_fresh_prebind_recovery', 'test_installer_fresh_passive_abort',
    'test_auto_guardian_live_inspection', 'test_auto_guardian_stop_inverse_fd',
    'test_auto_guardian_launch_identity', 'test_auto_uninstall_orchestration',
    'test_auto_uninstall_journal', 'test_auto_passive_package_uninstall',
    'test_auto_guard_policy', 'test_auto_guard_upgrade',
    'test_terminal_pre_a_custody', 'test_split_deb_upgrade_hooks',
    'test_admin_research_helper_inventory', 'test_terminal_cold_context',
    'test_terminal_cold_flock', 'test_terminal_cold_guard_barrier',
    'test_terminal_cold_preinst', 'test_terminal_cold_quiesce_source',
    'test_terminal_cold_rollover_current_head',
    'test_terminal_cold_rollover_publication',
    'test_terminal_cold_rollover_resolver', 'test_terminal_cold_site_prefix',
    'test_terminal_cold_transition_consumption',
    'test_terminal_cold_preinst_parent',
    'test_terminal_cold_archive_operator',
    'test_terminal_cold_archive_retired',
    'test_auto_bind_runtime_diagnostic', 'test_auto_start_diagnostics',
    'test_auto_terminal_stock_preflight', 'test_auto_host_bind_source_role')

def need(ok, reason):
    if not ok:
        raise RuntimeError(reason)

def sha_bytes(raw):
    return hashlib.sha256(raw).hexdigest()

def digest(path, limit=512 << 20):
    for parent in reversed(path.parents):
        entry = parent.lstat()
        need(stat.S_ISDIR(entry.st_mode) and not stat.S_ISLNK(entry.st_mode),
             'file_parent_alias')
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
         before.st_uid == os.getuid() and 0 < before.st_size <= limit,
         'file_type_owner_size')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        held = os.fstat(fd)
        keys = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        need(all(getattr(before, k) == getattr(held, k) for k in keys),
             'open_generation_changed')
        h = hashlib.sha256()
        while block := os.read(fd, 1 << 20):
            h.update(block)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    named = path.lstat()
    need(all(getattr(before, k) == getattr(after, k) == getattr(named, k)
             for k in keys), 'read_generation_changed')
    return h.hexdigest()

def j(path, pin=None):
    raw = path.read_bytes()
    need(len(raw) <= 1 << 20 and sha_bytes(raw) == digest(path, 1 << 20),
         'json_generation_changed')
    if pin:
        need(sha_bytes(raw) == pin, 'pinned_receipt_changed')
    return json.loads(raw)

def run(argv, timeout=30):
    p = subprocess.run(argv, capture_output=True, timeout=timeout)
    need(p.returncode == 0 and len(p.stdout) <= 8 << 20 and
         len(p.stderr) <= 1 << 20, 'bounded_command_failed')
    return p.stdout

def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def private_root(path):
    need(path.parent == Path('/private/tmp'), 'execution_root_parent')
    for parent in (Path('/'), Path('/private'), Path('/private/tmp')):
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode),
             'execution_parent_alias')
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode) and
         info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
         'execution_root_not_private')

def write_json_once(path, payload):
    raw = (json.dumps(payload, sort_keys=True, indent=2) + '\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(path.parent)
    return sha_bytes(raw)

def inspect():
    data = json.loads(run([DOCKER, 'inspect', '--type', 'container', CONTAINER_ID], 30))
    need(len(data) == 1, 'container_count')
    row = data[0]
    need(row['Id'] == CONTAINER_ID and row['Name'] == NAME and
         row['Image'] == IMAGE and row['State']['Status'] == 'exited' and
         row['State']['Pid'] == 0 and row['State']['ExitCode'] == 0 and
         row['Config']['Labels']['aegis.source'] == SOURCE and
         row['Config']['Labels']['aegis.attempt'] == '9a4f7903-r1' and
         row['HostConfig']['NetworkMode'] == 'none' and
         row['HostConfig']['CgroupnsMode'] == 'private' and
         not row['HostConfig']['Privileged'] and
         row['HostConfig'].get('Binds') in (None, []), 'container_identity_or_closure')
    need(all(m['Type'] == 'tmpfs' and m['Destination'] in ('/run', '/run/lock')
             for m in row['Mounts']), 'container_mounts')
    return sha_bytes(json.dumps(row, sort_keys=True).encode())

def deb(path):
    raw = path.read_bytes()
    need(raw.startswith(b'!<arch>\n'), 'deb_magic')
    offset = 8
    members = {}
    while offset < len(raw):
        head = raw[offset:offset + 60]
        need(len(head) == 60 and head[-2:] == b'`\n', 'deb_header')
        name = head[:16].decode('ascii').strip().rstrip('/')
        count = int(head[48:58])
        body = raw[offset + 60:offset + 60 + count]
        need(count > 0 and len(body) == count and name not in members, 'deb_member')
        members[name] = body
        offset += 60 + count + count % 2
    need(offset == len(raw) and list(members) ==
         ['debian-binary', 'control.tar.xz', 'data.tar.xz'] and
         members['debian-binary'] == b'2.0\n', 'deb_roster')
    def rows(blob):
        result = {}
        with tarfile.open(fileobj=io.BytesIO(blob), mode='r:xz') as archive:
            for item in archive:
                key = item.name.removeprefix('./')
                need(key not in result and item.uid == item.gid == 0,
                     'tar_duplicate_or_owner')
                content = sha_bytes(archive.extractfile(item).read()) if item.isfile() else None
                result[key] = (content, item.mode, item.type, item.uid, item.gid,
                               item.mtime, item.linkname, item.uname, item.gname,
                               item.devmajor, item.devminor, item.pax_headers)
        return result
    return sha_bytes(members['data.tar.xz']), rows(members['data.tar.xz']), rows(members['control.tar.xz'])

def main():
    global CREATED_RECOVERY
    need(len(sys.argv) == 2 and re.fullmatch('[0-9a-f]{40}', sys.argv[1]),
         'operator_commit_arg')
    op = sys.argv[1]
    need(run(['/usr/bin/git', '-C', str(REPO), 'rev-parse', 'HEAD']).decode().strip() == op and
         not run(['/usr/bin/git', '-C', str(REPO), 'status', '--porcelain']),
         'operator_not_clean_exact')
    rel = Path(__file__).resolve().relative_to(REPO).as_posix()
    need(Path(__file__).read_bytes() ==
         run(['/usr/bin/git', '-C', str(REPO), 'show', op + ':' + rel]),
         'operator_not_committed')
    review = j(REVIEW, REVIEW_SHA)
    original = j(B / 'summary.json', ORIGINAL_SUMMARY_SHA)
    helper = j(B / 'helper-contracts.json', HELPER_SHA)
    source = j(B / 'source-file-manifest.json', SOURCE_MANIFEST_SHA)
    need(review['source_commit'] == SOURCE and review['review_status'] == 'source_only_go' and
         review['debian_revision'] == 112 and review['filtered_member_count'] == 2897 and
         len(review['package_root_assets']) == 9, 'review_scope')
    need(original['source_commit'] == SOURCE and
         original['review_manifest_sha256'] == REVIEW_SHA and
         original['error'] == {'kind': 'AssertionError',
                               'reason': 'a4_native_regression_refused'} and
         original['closure_error'] is None and
         original['container_stopped_pid0'] is True and
         original['image'] == IMAGE and original['container'] == NAME.lstrip('/') and
         original['metadata_compiler_commands'] == 0 and
         original['debian_revision'] == 112 and
         original['metadata_successor_revision'] == 113 and
         original['source_manifest_sha256'] == SOURCE_MANIFEST_SHA and
         original['helper_contracts_sha256'] == HELPER_SHA,
         'exact_collector_failure')
    steps = {row['label']: row['returncode'] for row in original['steps']}
    need(len(steps) == len(original['steps']) and
         all(steps.get(k) == 0 for k in ('run', 'copy-helper-contracts',
              'copy-ancestry-regression', 'copy-native-archive.stdout',
              'copy-native-pin.stdout', 'copy-native-terminal.stdout',
              'copy-native-host-bind.stdout', 'closure-object', 'stop', 'state')) and
         'copy-delivery' not in steps and 'copy-metadata' not in steps,
         'exact_collector_cut')
    need(helper['schema'] == 'aegis_linux_a4_helper_contracts_v1' and
         helper['source_commit'] == SOURCE and helper['runtime'] ==
         {'euid': 0, 'sys_platform': 'linux', 'machine': 'aarch64',
          'libc': 'glibc 2.39', 'run_distinct_from_varlib': True,
          'dac_read_search': True} and
         helper['suite_count'] == len(helper['suite_names']) == len(helper['suites']) == 34 and
         tuple(helper['suite_names']) == EXPECTED_SUITES and
         tuple(x['name'] for x in helper['suites']) == EXPECTED_SUITES and
         helper['tests_run'] == sum(x['tests_run'] for x in helper['suites']) == 414 and
         all(x['tests_run'] > 0 and x['skipped'] == x['errors'] ==
             x['failures'] == 0 and x['load_error'] is None
             for x in helper['suites']) and
         helper['skipped'] == helper['errors'] == helper['failures'] == 0 and
         helper['complete'] is True and
         helper['installed_acceptance'] is False and
         helper['native39_acceptance'] is False, 'helper_contracts')
    need(source['source_commit'] == SOURCE and
         source['archive_sha256'] == original['source_archive_sha256'] and
         source['filtered_git_roster_sha256'] == review['filtered_git_roster_sha256'] and
         source['source_tree_oid'] == review['source_tree_oid'] and
         len(source['files']) == 2897 and
         digest(X / 'source.tar', 2 << 30) == source['archive_sha256'] and
         digest(X / 'source.pack', 2 << 30) == original['source_pack_sha256'],
         'source_archive_and_roster')
    source_files = {x['path']: x['sha256'] for x in source['files']}
    need(len(source_files) == 2897 and
         all(source_files[k] == v for k, v in review['terminal_assets_sha256'].items()),
         'terminal_source_assets')
    log = (B / 'run.stderr').read_text()
    need('Finished `dev` profile' in log and 'Finished `release` profile' in log and
         'error: could not compile' not in log, 'compiler_receipt')
    native = {}
    for name, selector in (
            ('archive', b'optional_archive_refuses_present_malformed_evidence ... ok'),
            ('pin', b'begin_capture_pin_refusal_has_only_the_closed_pin_coordinate ... ok'),
            ('terminal', b'terminal_registrar_failures_cross_the_actual_worker_response_boundary ... ok'),
            ('host-bind', b'v2_handoff_requires_exact_authenticated_host_source_proof ... ok')):
        raw = (B / ('native-' + name + '.stdout')).read_bytes()
        need(0 < len(raw) <= 1 << 20 and selector in raw and
             len(re.findall(rb'^test result: ', raw, re.M)) == 1 and
             re.search(rb'test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out;', raw),
             'native_selected_' + name)
        native[name] = sha_bytes(raw)
    ancestry = (B / 'source-a-ancestry-regression.txt').read_bytes()
    need(0 < len(ancestry) <= 1 << 20 and
         b'later_successor_does_not_select_archived_boot_ancestry ... ok' in ancestry and
         len(re.findall(rb'^test result: ', ancestry, re.M)) == 1 and
         re.search(rb'test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out;', ancestry),
         'ancestry_selected')
    before = inspect()
    need(not OUT.exists() and not META.exists() and not R.exists(),
         'recovery_path_reuse')
    need(shutil.disk_usage('/System/Volumes/Data').free >= 35 << 30,
         'recovery_start_space_floor')
    R.mkdir(mode=0o700)
    CREATED_RECOVERY = True
    fsync_dir(R.parent)
    OUT.mkdir(mode=0o700)
    META.mkdir(mode=0o700)
    for root_path in (R, OUT, META):
        fsync_dir(root_path.parent)
        private_root(root_path)
    copies = []
    for source_path, destination in (('/execution/delivery-final/.', OUT),
                                     ('/execution/lifecycle-metadata-final/.', META)):
        p = subprocess.run([DOCKER, 'cp', CONTAINER_ID + ':' + source_path,
                            str(destination)], capture_output=True, timeout=120)
        need(p.returncode == 0 and len(p.stdout) <= 1 << 20 and
             len(p.stderr) <= 1 << 20, 'recovery_copy_failed')
        copied_root = destination.lstat()
        need(stat.S_ISDIR(copied_root.st_mode) and not stat.S_ISLNK(copied_root.st_mode) and
             copied_root.st_uid == os.getuid(), 'recovery_destination_not_directory')
        destination.chmod(0o700)
        private_root(destination)
        need(shutil.disk_usage('/System/Volumes/Data').free >= 30 << 30,
             'recovery_copy_space_floor')
        fsync_dir(destination)
        copies.append({'source': source_path, 'destination': str(destination),
                       'returncode': p.returncode})
    after = inspect()
    need(before == after, 'container_changed_during_readback')
    bundle = OUT / f'aegis-{UPSTREAM}-linux-aarch64'
    root = OUT / f'aegis-package-root-{UPSTREAM}-linux-aarch64/rootfs'
    bm = j(bundle / 'bundle.manifest.json')
    build = j(bundle / 'client-build-record.json')
    prm = j(root.parent / 'package-root.manifest.json')
    ms = j(META / 'summary.json')
    need(bm['git_sha'] == build['source_revision'] == prm['git_sha'] ==
         ms['source_sha'] == SOURCE and bm['version'] == UPSTREAM and
         bm['target_triple'] == build['target_triple'] == 'aarch64-unknown-linux-gnu' and
         build['default_features'] is True and
         build['requested_features'] == ['chrome-like-quic', 'chrome-like-tls', 'raw-socket'] and
         set(build['resolved_root_features']) ==
         {'default', 'chrome-like-quic', 'chrome-like-tls', 'raw-socket'} and
         ms['compiler_commands'] == 0 and ms['versions'] ==
         ['0.3.50-112', '0.3.50-113'] and ms['roles'] == ['client', 'server'],
         'build_and_metadata_scope')
    need(len(bm['helper_scripts']) == 55 and len(set(bm['helper_scripts'])) == 55 and
         len(bm['files']) == len(set(bm['files'])) == 168 and
         len(prm['files']) == len(set(prm['files'])) == 133,
         'bundle_roster')
    sums = {}
    for line in (bundle / 'SHA256SUMS').read_text().splitlines():
        m = re.fullmatch(r'([0-9a-f]{64})  ([^\n]+)', line)
        need(m and m.group(2) not in sums, 'sums_syntax_or_duplicate')
        sums[m.group(2)] = m.group(1)
    need(set(sums) == set(bm['files']) - {'SHA256SUMS'}, 'sums_roster')
    for rel, pin in sums.items():
        need(digest(bundle / rel, 512 << 20) == pin, 'sums_content')
    for rel in bm['helper_scripts']:
        need(source_files[rel] == digest(bundle / rel, 1 << 20),
             'helper_source_bundle')
    for rel in ('LICENSE-APACHE', 'LICENSE-MIT', 'NOTICE', 'THIRD-PARTY-NOTICES'):
        need(source_files[rel] == digest(bundle / rel, 1 << 20), 'license_source')
    for rel in ('third-party/h2/LICENSE', 'third-party/tungstenite/LICENSE-APACHE',
                'third-party/tungstenite/LICENSE-MIT'):
        need(rel in sums and (bundle / rel).stat().st_size > 0, 'license_third_party')
    client_elf = digest(bundle / 'bin/aegis-client')
    server_elf = digest(bundle / 'bin/aegis-server')
    admin_elf = digest(bundle / 'bin/aegis-measure')
    need(client_elf == build['binary_sha256'] ==
         digest(OUT / f'aegis-client-{UPSTREAM}-linux-aarch64/bin/aegis-client'),
         'client_elf_binding')
    assets = {}
    for key, row in review['package_root_assets'].items():
        path = root / row['path']
        for parent in (root, *path.parents):
            if parent == root.parent:
                break
            st = parent.lstat()
            need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode),
                 'rootfs_parent_alias')
        st = path.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
             stat.S_IMODE(st.st_mode) == row['mode'] and
             digest(path, 1 << 20) == row['sha256'], 'rootfs_terminal_asset')
        assets[key] = row
    packages = {}
    for role, elf in (('client', client_elf), ('server', server_elf)):
        old = OUT / f'aegis-{role}_{UPSTREAM}-112_arm64.deb'
        new = META / 'revision-113' / f'aegis-{role}_{UPSTREAM}-113_arm64.deb'
        old_hash, new_hash = digest(old), digest(new)
        old_data_sha, od, oc = deb(old)
        new_data_sha, nd, nc = deb(new)
        need(old_data_sha != new_data_sha and set(od) == set(nd) and
             set(oc) == set(nc) and
             od[f'usr/local/bin/aegis-{role}'][0] == elf and
             ms['admission']['112']['package_sha256'] ==
             (old_hash if role == 'client' else ms['admission']['112']['package_sha256']) and
             ms['admission']['113']['package_sha256'] ==
             (new_hash if role == 'client' else ms['admission']['113']['package_sha256']),
             'package_data_or_admission')
        need(od['.'][2] == nd['.'][2] == tarfile.DIRTYPE and
             od['.'][0] is nd['.'][0] is None and
             od['.'][1] == nd['.'][1] == 0o755 and
             od['.'][3:5] == nd['.'][3:5] == (0, 0) and
             (od['.'][5], nd['.'][5]) == DATA_ROOT_MTIME[role] and
             od['.'][:5] == nd['.'][:5] and
             od['.'][6:] == nd['.'][6:] and
             all(od[key] == nd[key] for key in od if key != '.'),
             'data_members_changed_beyond_root_mtime')
        expected = ['DEBIAN/control', 'DEBIAN/postrm', 'DEBIAN/prerm'] if role == 'client' else ['DEBIAN/control']
        changed = ['DEBIAN/' + k for k in oc if oc[k] != nc[k]]
        need(set(changed) == set(expected), 'control_only_delta')
        need(all(ac[1:5] == bc[1:5] and ac[6:] == bc[6:] and
                 (ac[5], bc[5]) == DATA_ROOT_MTIME[role]
                 for key in oc if key in {name.removeprefix('DEBIAN/') for name in expected}
                 for ac, bc in ((oc[key], nc[key]),)),
             'control_metadata_changed_beyond_allowed_mtime')
        for rel, row in od.items():
            pin, mode, kind = row[:3]
            if kind != tarfile.REGTYPE and kind != tarfile.AREGTYPE:
                continue
            src = rel.replace('usr/share/doc/aegis-' + role + '/',
                              'usr/share/doc/aegis/', 1) if rel.startswith('usr/share/doc/aegis-' + role + '/') else rel
            p = root / src
            need(p.is_file() and digest(p, 512 << 20) == pin and
                 stat.S_IMODE(p.stat().st_mode) == mode, 'rootfs_deb_member')
        for key, row in review['package_root_assets'].items():
            if role == 'client':
                need(od[row['path']][0:2] == (row['sha256'], row['mode']) and
                     od[row['path']][3:5] == (0, 0),
                     'deb_terminal_asset')
        receipts = [p for p in (META / 'revision-113').glob('repack-*/receipt.json')
                    if j(p)['role'] == role]
        need(len(receipts) == 1, 'repack_role_count')
        rec = j(receipts[0])
        need(rec['source_sha256'] == old_hash and rec['output_sha256'] == new_hash and
             rec['all_other_members_equal'] is True and rec['member_count'] > 0 and
             rec['old_version'] == '0.3.50-112' and rec['new_version'] == '0.3.50-113' and
             rec['changed_control_members'] == expected and
             rec['scriptlet_mutation_scope'] ==
             ('package_version_literal_only' if role == 'client' else 'none'),
             'repack_receipt')
        packages[role] = {'112': old_hash, '113': new_hash,
                          'repack_receipt_sha256': digest(receipts[0], 1 << 20),
                          'data_members': len(od),
                          'data_tar_sha256': {'112': old_data_sha,
                                              '113': new_data_sha},
                          'data_root_mtime': {'112': od['.'][5],
                                               '113': nd['.'][5]}}
    need(ms['admission']['112']['production_signed_client_package'] is True and
         ms['admission']['113']['production_signed_client_package'] is True,
         'metadata_admission')
    need(shutil.disk_usage('/System/Volumes/Data').free >= 30 << 30,
         'recovery_final_space_floor')
    identities = {'schema': 'aegis_source_a4_artifact_identities_v1',
                  'source_commit': SOURCE, 'source_review_sha256': REVIEW_SHA,
                  'platform': 'ubuntu-noble-arm64-glibc2.39',
                  'client_features': ['chrome-like-quic', 'chrome-like-tls',
                                      'raw-socket'],
                  'client_elf_sha256': client_elf,
                  'server_elf_sha256': server_elf,
                  'admin_elf_sha256': admin_elf,
                  'revisions': {revision: {role: rows[revision]
                                           for role, rows in packages.items()}
                                for revision in ('112', '113')},
                  'embedded_elf_verified': {
                      'client': {'112': client_elf, '113': client_elf},
                      'server': {'112': server_elf, '113': server_elf}},
                  'package_root_terminal_assets': assets,
                  'metadata_successor_distinct_code': False}
    identities_sha = write_json_once(R / 'artifact-identities.json', identities)
    receipt = {'schema': 'aegis_a4_artifact_recovery_v1', 'source_commit': SOURCE,
               'operator_commit': op, 'original_failed_summary_sha256': ORIGINAL_SUMMARY_SHA,
               'source_review_sha256': REVIEW_SHA, 'helper_contracts_sha256': HELPER_SHA,
               'source_manifest_sha256': SOURCE_MANIFEST_SHA,
               'native_selected_four_sha256': native,
               'ancestry_selected_sha256': sha_bytes(ancestry),
               'container_id': CONTAINER_ID, 'container_inspect_sha256': after,
               'copies': copies, 'metadata_summary_sha256': digest(META / 'summary.json', 1 << 20),
               'artifact_identities_sha256': identities_sha,
               'client_elf_sha256': client_elf, 'server_elf_sha256': server_elf,
               'admin_elf_sha256': admin_elf, 'packages': packages,
               'package_root_terminal_assets': assets,
               'helper_tests': 414, 'metadata_compiler_commands': 0,
               'artifact_component_verified': True,
               'installed_acceptance': False, 'native39_acceptance': False,
               'release_acceptance': False}
    receipt_sha = write_json_once(R / 'artifact-recovery.json', receipt)
    print(json.dumps({'receipt': str(R / 'artifact-recovery.json'),
                      'sha256': receipt_sha, 'artifact_component_verified': True},
                     sort_keys=True))

if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        if CREATED_RECOVERY and R.is_dir() and not (R / 'artifact-recovery.json').exists() and not (R / 'refusal.json').exists():
            write_json_once(R / 'refusal.json', {
                'schema': 'aegis_a4_artifact_recovery_refusal_v1',
                'source_commit': SOURCE,
                'original_failed_summary_sha256': ORIGINAL_SUMMARY_SHA,
                'error_class': type(exc).__name__,
                'error_code': str(exc) if str(exc) in (
                    'recovery_copy_failed', 'recovery_destination_not_directory',
                    'container_changed_during_readback', 'container_identity_or_closure',
                    'rootfs_terminal_asset', 'package_data_or_admission',
                    'repack_receipt', 'sums_content', 'helper_source_bundle')
                    else 'closed_refusal',
                'artifact_component_verified': False,
                'installed_acceptance': False,
                'release_acceptance': False})
        raise
