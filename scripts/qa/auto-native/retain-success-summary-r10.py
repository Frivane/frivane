#!/usr/bin/env python3
"""Retain only the exact current-run native summary, never raw test output."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess


def read_regular(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise RuntimeError('bounded_regular_receipt_required')
        raw = stream.read(limit + 1)
        if len(raw) != info.st_size:
            raise RuntimeError('receipt_generation_changed')
    return raw


def record(path):
    return json.loads(read_regular(path, 128 * 1024))


def sha_file(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= maximum:
            raise RuntimeError('bounded_native_artifact_required')
        sha = hashlib.sha256()
        size = 0
        while chunk := os.read(fd, 1 << 20):
            size += len(chunk)
            if size > maximum:
                raise RuntimeError('native_artifact_size_changed')
            sha.update(chunk)
        after = os.fstat(fd)
        if size != info.st_size or (info.st_dev, info.st_ino, info.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_mtime_ns):
            raise RuntimeError('native_artifact_generation_changed')
        return sha.hexdigest(), info
    finally:
        os.close(fd)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--attempt', required=True)
    parser.add_argument('--destination', required=True)
    args = parser.parse_args()
    if not re.fullmatch(r'[0-9]{1,20}', args.run_id) or not re.fullmatch(r'[0-9]{1,5}', args.attempt):
        raise RuntimeError('numeric_current_run_required')
    prefix = '/tmp/aegis-auto-' + args.run_id + '-' + args.attempt
    build = Path(prefix + '-build')
    native = Path(prefix + '-native')
    provision = Path(prefix + '-provision')
    for root in (build, native, provision):
        info = root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
            raise RuntimeError('private_current_run_directory_required')
    built = record(build / 'build-record.json')
    server_manifest = record(build / 'server-source-closure.json')
    installed = record(build / 'provision-receipt.json')
    stage = record(native / 'lane-stage-complete.json')
    install_stage = record(provision / 'lane-stage-complete.json')
    raw = read_regular(native / 'exact-root-filesystem39.stdout', 128 * 1024)
    lines = raw.splitlines()
    if len(lines) != 1:
        raise RuntimeError('single_controller_aggregate_required')
    aggregate = json.loads(lines[0])
    identities = ((built.get('head'), 40), (built.get('binary_sha256'), 64),
                  (built.get('client_binary_sha256'), 64),
                  (built.get('server_binary_sha256'), 64),
                  (built.get('selection_sha256'), 64))
    for value, length in identities:
        if not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{' + str(length) + r'}', value):
            raise RuntimeError('source_or_artifact_identity_refused')
    if (built.get('schema') != 1 or installed.get('schema') != 1
            or not (built.get('head') == installed.get('head') == aggregate.get('head'))
            or built.get('source_pins') != installed.get('source_pins')
            or built.get('binary_sha256') != installed.get('binary_sha256')
            or built.get('client_binary_sha256') != installed.get('client_binary_sha256')
            or built.get('server_binary_sha256') != installed.get('server_binary_sha256')
            or built.get('binary_sha256') != aggregate.get('binary_sha256')
            or aggregate.get('schema') != 1 or aggregate.get('status') != 'pass_filesystem_only'
            or type(aggregate.get('test_count')) is not int
            or aggregate['test_count'] != 39
            or type(aggregate.get('passed')) is not int
            or aggregate['passed'] != 39
            or aggregate.get('release_acceptance') is not False
            or built.get('native_target') not in ('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu')
            or built.get('cargo_features') != 'all-features'
            or built.get('server_features') != 'no-default-features'
            or stage != {'status': 'pass_scoped_native', 'release_acceptance': False}
            or install_stage != {'status': 'pass_scoped_provision', 'release_acceptance': False}):
        raise RuntimeError('exact_native_success_binding_refused')
    source = Path('scripts/security/installer-auto-native-selection-r10.json')
    selection = read_regular(source, 32768)
    if hashlib.sha256(selection).hexdigest() != built.get('selection_sha256'):
        raise RuntimeError('selected_source_generation_changed')
    selected = json.loads(selection)
    tests = selected.get('tests')
    ignored = selected.get('include_ignored')
    if (not isinstance(tests, list) or len(tests) != 39
            or any(not isinstance(name, str) for name in tests)
            or len(set(tests)) != 39
            or not isinstance(ignored, list) or len(ignored) != 4
            or any(not isinstance(name, str) for name in ignored)
            or len(set(ignored)) != 4 or not set(ignored).issubset(tests)):
        raise RuntimeError('exact_selected_method_roster_refused')
    if (aggregate.get('relay_pid1_stopped') is not True
            or aggregate.get('capture_topology_pid1_stopped') is not True
            or aggregate.get('qa_relay_lease_continuous') is not True
            or not isinstance(aggregate.get('qa_relay_receipt_sha256'), str)
            or re.fullmatch(r'[0-9a-f]{64}', aggregate['qa_relay_receipt_sha256']) is None
            or aggregate['qa_relay_receipt_sha256'] != installed.get('relay_install_receipt_sha256')
            or aggregate.get('fulltun_stage_rechecked') is not True
            or type(aggregate.get('capture_topology_main_pid')) is not int
            or aggregate['capture_topology_main_pid'] <= 1
            or type(aggregate.get('capture_topology_netns_ino')) is not int
            or aggregate['capture_topology_netns_ino'] <= 0
            or type(aggregate.get('active_test_index')) is not int
            or aggregate['active_test_index'] != 38
            or aggregate.get('active_test_name') != tests[-1]
            or not isinstance(aggregate.get('relay_unit'), str)
            or re.fullmatch(r'aegis-auto-capture-relay-[0-9a-f]{32}\.service',
                            aggregate['relay_unit']) is None
            or aggregate.get('relay_unit') != installed.get('relay_unit')
            or type(aggregate.get('relay_pid1_main_pid')) is not int
            or aggregate['relay_pid1_main_pid'] <= 1
            or type(aggregate.get('relay_netns_ino')) is not int
            or aggregate['relay_netns_ino'] != aggregate['capture_topology_netns_ino']):
        raise RuntimeError('final_native_relay_or_method_completion_refused')
    closure = built.get('server_source_closure')
    if (not isinstance(closure, dict) or closure.get('file_count', 0) < 100
            or closure.get('sha256') != selected.get('server_source_closure_sha256')):
        raise RuntimeError('server_source_closure_binding_changed')
    if (server_manifest.get('schema') != 1 or server_manifest.get('head') != built['head']
            or server_manifest.get('sha256') != closure['sha256']
            or server_manifest.get('file_count') != closure['file_count']):
        raise RuntimeError('server_source_manifest_changed')
    expected_sources = set(selected['source_pins']) | {
        'scripts/security/run-installer-auto-native-ci-r10.py',
        'scripts/security/installer-auto-native-selection-r10.json'}
    if set(built['source_pins']) != expected_sources:
        raise RuntimeError('final_source_roster_changed')
    head = subprocess.run(['git', 'rev-parse', 'HEAD'], check=True, capture_output=True,
                          timeout=10).stdout.decode('ascii').strip()
    if head != built['head']:
        raise RuntimeError('final_head_changed')
    for name, expected in built['source_pins'].items():
        if (not isinstance(name, str) or name.startswith('/') or '..' in Path(name).parts
                or not isinstance(expected, str) or not re.fullmatch(r'[0-9a-f]{64}', expected)):
            raise RuntimeError('source_pin_shape_refused')
        if sha_file(Path(name), 4 * 1024 * 1024)[0] != expected:
            raise RuntimeError('final_source_generation_changed')
    controller = runpy.run_path('scripts/security/run-installer-auto-native-ci-r10.py')
    controller['admitted_installed_client'](build, built, built['source_pins'])
    current_server = controller['server_closure']()
    if current_server != {key: value for key, value in server_manifest.items() if key not in ('schema', 'head')}:
        raise RuntimeError('final_server_source_generation_changed')
    root = Path(installed['public_payload_root']).parent
    candidate = Path(installed['candidate_binary'])
    worker = Path(installed['installed_binary'])
    relay = Path(installed['installed_relay_binary'])
    coordinator = Path(installed['installed_coordinator_binary'])
    if (root.parent != Path('/opt') or not root.name.startswith('aegis-auto-native-qa-')
            or candidate != root / 'bundle/bin/aegis-client'
            or worker != root / 'installed/aegis-client'
            or relay != root / 'relay/aegis-server'
            or coordinator != root / 'coordinator/aegis-client-test'
            or record(root / 'provision-receipt.json') != installed):
        raise RuntimeError('installed_native_layout_changed')
    for parent in (Path('/opt'), root, root / 'bundle', root / 'bundle/bin',
                   root / 'installed', root / 'relay', root / 'coordinator'):
        info = parent.lstat()
        expected_mode = 0o755 if parent in (root, root / 'installed') else (
            None if parent == Path('/opt') else 0o700)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022
                or expected_mode is not None
                and stat.S_IMODE(info.st_mode) != expected_mode):
            raise RuntimeError('installed_native_parent_changed')
    identities = []
    for path, expected in ((candidate, built['client_binary_sha256']),
                           (worker, built['client_binary_sha256']),
                           (relay, built['server_binary_sha256']),
                           (coordinator, built['binary_sha256'])):
        value, info = sha_file(path, 512 * 1024 * 1024)
        expected_mode = 0o555 if path == worker else 0o500
        if (value != expected or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != expected_mode):
            raise RuntimeError('installed_native_artifact_changed')
        identities.append((info.st_dev, info.st_ino))
    if len(set(identities)) != 4:
        raise RuntimeError('installed_native_identity_collapsed')
    summary = {'schema': 1, 'status': 'pass_filesystem_only',
        'head': built['head'], 'source_pins': built['source_pins'],
        'selection_sha256': built['selection_sha256'],
        'native_target': built['native_target'], 'cargo_features': built['cargo_features'],
        'test_binary_sha256': built['binary_sha256'],
        'installed_client_sha256': built['client_binary_sha256'],
        'installed_relay_sha256': built['server_binary_sha256'],
        'server_source_closure': closure,
        'selected_methods': 39, 'passed': 39,
        'included_ignored_methods': ignored,
        'relay_pid1_stopped': True,
        'capture_topology_pid1_stopped': True,
        'qa_relay_lease_continuous': aggregate['qa_relay_lease_continuous'],
        'qa_relay_receipt_sha256': aggregate['qa_relay_receipt_sha256'],
        'fulltun_stage_rechecked': True,
        'relay_unit': aggregate['relay_unit'],
        'relay_pid1_main_pid': aggregate['relay_pid1_main_pid'],
        'relay_netns_ino': aggregate['relay_netns_ino'],
        'controller_aggregate_sha256': hashlib.sha256(raw).hexdigest(),
        'release_acceptance': False}
    destination = Path(args.destination)
    destination.mkdir(mode=0o700, exist_ok=False)
    with (destination / 'native39-success.json').open('x', encoding='utf-8') as output:
        json.dump(summary, output, sort_keys=True)
        output.write('\n')
        output.flush()
        os.fsync(output.fileno())
    with (destination / 'server-source-closure.json').open('x', encoding='utf-8') as output:
        json.dump(server_manifest, output, sort_keys=True)
        output.write('\n')
        output.flush()
        os.fsync(output.fileno())
    print(json.dumps({'status': summary['status'], 'head': summary['head'],
        'passed': 39, 'release_acceptance': False}))


if __name__ == '__main__':
    main()
