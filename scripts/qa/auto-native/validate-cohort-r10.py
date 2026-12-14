#!/usr/bin/env python3
"""Static R10 proposal custody check; never admits native execution."""
import ast
import hashlib
import json
import runpy
import re
import stat
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
QA = ROOT / 'scripts/qa/auto-native'
SEC = ROOT / 'scripts/security'

R37_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r37.py', 'initrd-normal-boot-profile-r37.py', 'rebind-operator-r37.py', 'run-initrd-normal-boot-r37.py', 'test-initrd-normal-boot-guest-r37.py', 'test-initrd-normal-boot-profile-r37.py', 'test-rebind-operator-r37.py', 'test-run-initrd-normal-boot-r37.py', 'test-product-cardinality-r37.py'))
R38_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r38.py', 'initrd-normal-boot-profile-r38.py', 'rebind-operator-r38.py', 'run-initrd-normal-boot-r38.py', 'test-initrd-normal-boot-guest-r38.py', 'test-initrd-normal-boot-profile-r38.py', 'test-rebind-operator-r38.py', 'test-run-initrd-normal-boot-r38.py', 'test-product-cardinality-r38.py'))
R39_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r39.py', 'initrd-normal-boot-profile-r39.py', 'rebind-operator-r39.py', 'run-initrd-normal-boot-r39.py', 'test-initrd-normal-boot-guest-r39.py', 'test-initrd-normal-boot-profile-r39.py', 'test-rebind-operator-r39.py', 'test-run-initrd-normal-boot-r39.py', 'test-product-cardinality-r39.py'))
R40_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r40.py', 'initrd-normal-boot-profile-r40.py', 'rebind-operator-r40.py', 'run-initrd-normal-boot-r40.py', 'test-initrd-normal-boot-guest-r40.py', 'test-initrd-normal-boot-profile-r40.py', 'test-rebind-operator-r40.py', 'test-run-initrd-normal-boot-r40.py', 'test-product-cardinality-r40.py'))
R41_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r41.py', 'initrd-normal-boot-profile-r41.py', 'rebind-operator-r41.py', 'run-initrd-normal-boot-r41.py', 'test-initrd-normal-boot-guest-r41.py', 'test-initrd-normal-boot-profile-r41.py', 'test-rebind-operator-r41.py', 'test-run-initrd-normal-boot-r41.py', 'test-product-cardinality-r41.py', 'test-native-bootstrap-helpers.py'))
R42_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r42.py', 'initrd-normal-boot-profile-r42.py', 'rebind-operator-r42.py', 'run-initrd-normal-boot-r42.py', 'test-initrd-normal-boot-guest-r42.py', 'test-initrd-normal-boot-profile-r42.py', 'test-rebind-operator-r42.py', 'test-run-initrd-normal-boot-r42.py', 'test-product-cardinality-r42.py'))|frozenset(('scripts/tests/test_auto_stop_assessment_reservation.py',))
R43_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r43.py', 'initrd-normal-boot-profile-r43.py', 'rebind-operator-r43.py', 'run-initrd-normal-boot-r43.py', 'test-initrd-normal-boot-guest-r43.py', 'test-initrd-normal-boot-profile-r43.py', 'test-rebind-operator-r43.py', 'test-run-initrd-normal-boot-r43.py', 'test-product-cardinality-r43.py'))|frozenset(('scripts/tests/test_auto_stop_assessment_reservation.py',))
R44_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r44.py', 'initrd-normal-boot-profile-r44.py', 'rebind-operator-r44.py', 'run-initrd-normal-boot-r44.py', 'test-initrd-normal-boot-guest-r44.py', 'test-initrd-normal-boot-profile-r44.py', 'test-rebind-operator-r44.py', 'test-run-initrd-normal-boot-r44.py', 'test-product-cardinality-r44.py', 'cloud-init-marker-profile-r44.py', 'test-cloud-init-marker-profile-r44.py'))|frozenset(('scripts/tests/test_auto_stop_assessment_reservation.py',))
BATCH_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('run-local-batch-observer.py', 'test-local-batch-observer.py', 'prevm-kit-gate-r10.py', 'test-prevm-kit-gate-r10.py', 'test-cloud-init-marker-profile-r21.py', 'test-cloud-init-marker-profile-r44.py'))

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def read_json(path):
    return json.loads(path.read_text())

def semantic(selection):
    keys = ('tests', 'include_ignored', 'expected_count', 'bounded_fifo_parent', 'internal_worker')
    value = {key: selection[key] for key in keys}
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()

def accepted_file(item):
    assert type(item) is dict and set(item) == {'path', 'sha256'}
    name, expected = item['path'], item['sha256']
    assert type(name) is str and type(expected) is str
    assert len(expected) == 64 and all(c in '0123456789abcdef' for c in expected)
    relative = Path(name)
    assert (not relative.is_absolute() and len(relative.parts) >= 3
            and relative.parts[:2] == ('artifacts', 'testing')
            and name == relative.as_posix()
            and all(part not in ('', '.', '..') for part in relative.parts))
    current = ROOT
    for part in relative.parts:
        current /= part
        assert not current.is_symlink()
    info = current.stat()
    assert stat.S_ISREG(info.st_mode) and info.st_size <= 128 * 1024
    assert digest(current) == expected
    subprocess.run(['git', 'ls-files', '--error-unmatch', '--', name],
                   cwd=ROOT, check=True, capture_output=True, timeout=10)
    return current

def verify_native_admission(custody, selection, selection_path, controller_path):
    evidence = custody.get('accepted_native_evidence')
    if custody.get('dispatch_admitted') is False:
        assert evidence is None
        return
    assert custody.get('dispatch_admitted') is True
    assert type(evidence) is dict and set(evidence) == {
        'summary', 'aggregate', 'build_record', 'independent_review'}
    summary = read_json(accepted_file(evidence['summary']))
    aggregate_path = accepted_file(evidence['aggregate'])
    aggregate = read_json(aggregate_path)
    build = read_json(accepted_file(evidence['build_record']))
    review = read_json(accepted_file(evidence['independent_review']))
    assert set(summary) == {
        'schema', 'status', 'head', 'source_pins', 'selection_sha256',
        'native_target', 'cargo_features', 'test_binary_sha256',
        'installed_client_sha256', 'installed_relay_sha256',
        'server_source_closure', 'selected_methods', 'passed',
        'included_ignored_methods', 'relay_pid1_stopped',
        'capture_topology_pid1_stopped', 'qa_relay_lease_continuous',
        'qa_relay_receipt_sha256', 'fulltun_stage_rechecked', 'relay_unit',
        'relay_pid1_main_pid', 'relay_netns_ino',
        'controller_aggregate_sha256', 'release_acceptance'}
    assert summary['schema'] == 1 and summary['status'] == 'pass_filesystem_only'
    assert type(summary['head']) is str and len(summary['head']) == 40
    assert all(c in '0123456789abcdef' for c in summary['head'])
    assert summary['selected_methods'] == summary['passed'] == 39
    assert summary['included_ignored_methods'] == selection['include_ignored']
    assert summary['native_target'] in ('x86_64-unknown-linux-gnu',
                                        'aarch64-unknown-linux-gnu')
    assert summary['cargo_features'] == 'all-features'
    assert summary['relay_pid1_stopped'] is True
    assert summary['capture_topology_pid1_stopped'] is True
    assert summary['qa_relay_lease_continuous'] is True
    assert type(summary['qa_relay_receipt_sha256']) is str and re.fullmatch(
        r'[0-9a-f]{64}', summary['qa_relay_receipt_sha256'])
    assert summary['fulltun_stage_rechecked'] is True
    assert type(summary['relay_unit']) is str and re.fullmatch(
        r'aegis-auto-capture-relay-[0-9a-f]{32}\.service', summary['relay_unit'])
    assert type(summary['relay_pid1_main_pid']) is int and summary['relay_pid1_main_pid'] > 1
    assert type(summary['relay_netns_ino']) is int and summary['relay_netns_ino'] > 0
    assert summary['release_acceptance'] is False
    for key in ('selection_sha256', 'test_binary_sha256',
                'installed_client_sha256', 'installed_relay_sha256',
                'controller_aggregate_sha256'):
        value = summary[key]
        assert type(value) is str and len(value) == 64
        assert all(c in '0123456789abcdef' for c in value)
    # The pre-admission run has its own HEAD and recipe bytes. The later
    # admission commit changes those bytes, while the 95 product-source pins
    # and complete server closure must remain exactly the tested generation.
    assert type(summary['source_pins']) is dict
    assert set(summary['source_pins']) == set(selection['source_pins']) | {
        controller_path.relative_to(ROOT).as_posix(),
        selection_path.relative_to(ROOT).as_posix()}
    assert all(summary['source_pins'][name] == value
               for name, value in selection['source_pins'].items())
    assert summary['selection_sha256'] == summary['source_pins'][
        selection_path.relative_to(ROOT).as_posix()]
    assert all(type(value) is str and re.fullmatch(r'[0-9a-f]{64}', value)
               for value in summary['source_pins'].values())
    assert summary['server_source_closure']['sha256'] == selection['server_source_closure_sha256']
    assert type(summary['server_source_closure']['file_count']) is int
    assert summary['server_source_closure']['file_count'] >= 100
    assert build['schema'] == 1 and build['head'] == summary['head']
    assert build['source_pins'] == summary['source_pins']
    assert build['selection_sha256'] == summary['selection_sha256']
    assert build['server_source_closure'] == summary['server_source_closure']
    assert build['server_build_environment'] == {
        'schema': 1, 'cargo_config': 'absent', 'rustup_override': 'absent',
        'toolchain_file_sha256': digest(ROOT / 'rust-toolchain.toml')}
    assert build['binary_sha256'] == summary['test_binary_sha256']
    assert build['client_binary_sha256'] == summary['installed_client_sha256']
    assert build['server_binary_sha256'] == summary['installed_relay_sha256']
    assert build['native_target'] == build['explicit_cargo_target'] == summary['native_target']
    assert build['cargo_features'] == 'all-features'
    assert build['server_features'] == 'no-default-features' and build['locked'] is True
    assert build['requested_build_profile'] == {
        'test_debug': '0', 'dev_debug': '0', 'incremental': '0'}
    profile = build['compiler_artifact_profile']
    assert type(profile) is dict and profile['test'] is True
    assert type(profile['debuginfo']) is int and profile['debuginfo'] == 0
    assert profile['opt_level'] == '0'
    target = summary['native_target']
    assert build['test_build_command'] == [
        'cargo', 'test', '--locked', '-p', 'aegis-client', '--bin', 'aegis-client',
        '--all-features', '--target', target, '--no-run', '--message-format=json']
    assert build['client_build_command'] == [
        'cargo', 'build', '--locked', '-p', 'aegis-client', '--bin', 'aegis-client',
        '--all-features', '--target', target, '--message-format=json']
    assert build['server_build_command'] == [
        'cargo', 'build', '--locked', '-p', 'aegis-server', '--bin', 'aegis-server',
        '--no-default-features', '--target', target, '--message-format=json']
    assert digest(aggregate_path) == summary['controller_aggregate_sha256']
    assert aggregate['schema'] == 1 and aggregate['status'] == 'pass_filesystem_only'
    assert aggregate['head'] == summary['head']
    assert aggregate['binary_sha256'] == summary['test_binary_sha256']
    assert type(aggregate['test_count']) is int and aggregate['test_count'] == 39
    assert type(aggregate['passed']) is int and aggregate['passed'] == 39
    assert type(aggregate['active_test_index']) is int and aggregate['active_test_index'] == 38
    assert aggregate['active_test_name'] == selection['tests'][-1]
    assert aggregate['relay_pid1_stopped'] is True
    assert aggregate['capture_topology_pid1_stopped'] is True
    assert aggregate['qa_relay_lease_continuous'] is True
    assert aggregate['qa_relay_receipt_sha256'] == summary['qa_relay_receipt_sha256']
    assert aggregate['fulltun_stage_rechecked'] is True
    assert type(aggregate['capture_topology_main_pid']) is int
    assert aggregate['capture_topology_main_pid'] > 1
    assert type(aggregate['capture_topology_netns_ino']) is int
    assert aggregate['capture_topology_netns_ino'] > 0
    assert aggregate['relay_netns_ino'] == aggregate['capture_topology_netns_ino']
    assert aggregate['capture_topology_pid1_stopped'] == summary['capture_topology_pid1_stopped']
    assert aggregate['fulltun_stage_rechecked'] == summary['fulltun_stage_rechecked']
    assert not any(key.startswith('failure_') or key.endswith('_failure_log_sha256')
                   for key in aggregate)
    for key in ('relay_unit', 'relay_pid1_main_pid', 'relay_netns_ino'):
        assert aggregate[key] == summary[key]
    assert type(aggregate['fulltun_stage']) is dict
    assert aggregate['fulltun_stage']['schema'] == 'aegis_auto_native_fulltun_stage_readback_v1'
    assert aggregate['fulltun_stage']['manager_status_real'] is True
    assert aggregate['fulltun_stage']['runtime_activated'] is False
    assert aggregate['fulltun_stage']['internet_probes_passed'] is False
    assert aggregate['fulltun_stage']['release_acceptance'] is False
    assert re.fullmatch(r'[0-9a-f]{64}',
                        aggregate['fulltun_stage']['semantic_policy_sha256'])
    assert aggregate['release_acceptance'] is False
    pin_set = hashlib.sha256(json.dumps(selection['source_pins'], sort_keys=True,
                                        separators=(',', ':')).encode()).hexdigest()
    assert set(review) == {
        'schema', 'verdict', 'reviewer', 'scope', 'summary_sha256',
        'aggregate_sha256', 'build_record_sha256', 'source_pin_set_sha256',
        'server_source_closure_sha256', 'release_acceptance'}
    assert review['schema'] == 'aegis_auto_native_r10_independent_review_v1'
    assert review['verdict'] == 'accepted_filesystem39'
    assert review['reviewer'] == '/root/independent_native_recipe_review'
    assert review['scope'] == 'filesystem39' and review['release_acceptance'] is False
    assert review['summary_sha256'] == evidence['summary']['sha256']
    assert review['aggregate_sha256'] == evidence['aggregate']['sha256']
    assert review['build_record_sha256'] == evidence['build_record']['sha256']
    assert review['source_pin_set_sha256'] == pin_set
    assert review['server_source_closure_sha256'] == selection['server_source_closure_sha256']

def verify():
    old_selection_path = SEC / 'installer-auto-native-selection.json'
    old_cohort_path = QA / 'cohort-source-binding-r9.json'
    selection_path = SEC / 'installer-auto-native-selection-r10.json'
    cohort_path = QA / 'cohort-source-binding-r10.json'
    composition_path = QA / 'source-composition-r10.json'
    controller_path = SEC / 'run-installer-auto-native-ci-r10.py'
    list_path = QA / 'compiled-list-controls-r10.py'
    lane_path = QA / 'run-lane-r10.py'
    custody_path = QA / 'recipe-source-custody-r10.json'
    assert digest(old_selection_path) == '90cff3871dcfeff01d9c53888332a87030e39a7d43fc526777eff20333e00058'
    assert digest(old_cohort_path) == '55ae6262e1b472306e243066b3d5c88e42c6da3204f1361e74eed60d90ab2e3b'
    old, new = read_json(old_selection_path), read_json(selection_path)
    cohort, composition, custody = map(read_json, (cohort_path, composition_path, custody_path))
    assert semantic(old) == '602a57383f35c7120bc8c2fb562595ae4654947af1225b8ca83b8938fd7e51d5'
    assert semantic(new) == 'c88ba657465ee83ea4c883086a40fe9a2791ef3729ffd7463ba7435c27a28969'
    assert len(old['tests']) == len(new['tests']) == len(set(new['tests'])) == 39
    changed = [(i, a, b) for i, (a, b) in enumerate(zip(old['tests'], new['tests']), 1) if a != b]
    assert changed == [(3,
        'profile_auto_transaction::durable::tests::descriptor_custody_survives_path_substitution_but_reentry_refuses',
        'profile_auto_transaction::durable::tests::mutation_refuses_stage_path_substitution_and_reentry_refuses')]
    for key in ('include_ignored', 'expected_count', 'bounded_fifo_parent', 'internal_worker'):
        assert old[key] == new[key]
    assert len(new['include_ignored']) == 4
    assert new['schema'] == 'aegis_installer_auto_native_selection_r10_v1'
    assert new['cohort_schema'] == 'aegis_auto_native_r10_source_binding_v1'
    assert cohort['schema'] == 'aegis_auto_native_r10_coherent_source_receipt_v1'
    assert new['cohort_receipt_sha256'] == digest(cohort_path)
    assert cohort['prepared_coherent_receipt_sha256'] == digest(composition_path)
    assert cohort['previous_cohort_receipt_sha256'] == digest(old_cohort_path)
    assert cohort['historical_source_base_head'] == composition['historical_source_base_head'] == '79b5d1b8613ccb6b3140b9cd28f323811a3a562a'
    assert cohort['base_is_not_release_identity'] is True
    # Content-address only the exact pinned candidate source set. The old
    # baseline commit is historical; neither field claims final release ID.
    candidate = hashlib.sha256(json.dumps(new['source_pins'], sort_keys=True,
                                    separators=(',', ':')).encode()).hexdigest()
    assert composition['candidate_source_pin_set_sha256'] == cohort['candidate_source_pin_set_sha256'] == candidate
    assert composition['review_status'] == cohort['review_status'] == 'selector_3_migration_independently_reviewed_and_owner_approved_dispatch_closed'
    assert not cohort['native_acceptance'] and cohort['tests_executed_by_this_receipt'] == composition['native_methods_executed'] == 0
    assert composition['original_r9_selection_sha256'] == digest(old_selection_path)
    assert composition['original_r9_cohort_sha256'] == digest(old_cohort_path)
    assert composition['original_r9_semantic_selector_sha256'] == semantic(old)
    assert composition['proposed_r10_semantic_selector_sha256'] == semantic(new)
    assert composition['selector_migration'] == {'index_one_based': 3, 'old': changed[0][1], 'new': changed[0][2], 'unchanged_methods': 38}
    for path in (controller_path, list_path, lane_path, QA / 'original-r3-supervisor.py'):
        ast.parse(path.read_text(), filename=str(path))
    controller = runpy.run_path(str(controller_path))
    listing = runpy.run_path(str(list_path))
    names = set(controller['MODULES'])
    actual_names = {p.stem for p in (ROOT / 'aegis-client/src').glob('profile_auto*.rs')}
    assert names == actual_names and len(names) == cohort['module_count'] == composition['module_count'] == 37
    extras = {
    'aegis-boot-policy/src/linux_fs.rs',
    'aegis-boot-policy/src/linux_fs/tests.rs',
    'aegis-boot-policy/src/debian13/data/editions/files.jsonl',
    'aegis-boot-policy/src/debian13/data/editions/header.json',
    'aegis-boot-policy/src/debian13/data/editions/modules.jsonl',
    'aegis-boot-policy/src/debian13/editions.rs',
    'aegis-boot-policy/src/debian13/tests/edition_tests.rs',
    'aegis-boot-policy/src/debian13/data/libc_editions.json',
    'aegis-boot-policy/src/debian13/libc_editions.rs',
    'aegis-boot-policy/src/debian13/tests/libc_edition_tests.rs',
    'aegis-boot-policy/src/dracut_editions.json',
    'scripts/tests/public_initrd_fixtures.py',
    'aegis-boot-policy/src/cloud_inert/owned_boot.rs',
    'scripts/tests/test_initrd_classic_predecessor.py',
        'Cargo.lock', 'Cargo.toml', 'aegis-boot-policy/Cargo.toml', 'aegis-boot-policy/src/actors.rs', 'aegis-boot-policy/src/bin/aegis-debian13.rs', 'aegis-boot-policy/src/debian13/archive/dependencies.rs', 'aegis-boot-policy/src/debian13/archive/elf.rs', 'aegis-boot-policy/src/debian13/archive/mod.rs', 'aegis-boot-policy/src/debian13/archive/newc.rs', 'aegis-boot-policy/src/debian13/archive/parent.rs', 'aegis-boot-policy/src/debian13/archive/roles.rs', 'aegis-boot-policy/src/debian13/boot.rs', 'aegis-boot-policy/src/debian13/cloud.rs', 'aegis-boot-policy/src/debian13/cmdline.rs', 'aegis-boot-policy/src/debian13/command.rs',
        'aegis-boot-policy/src/debian13/command_linux.rs', 'aegis-boot-policy/src/debian13/data/catalog.json', 'aegis-boot-policy/src/debian13/data/cloud.json', 'aegis-boot-policy/src/debian13/data/initramfs.json', 'aegis-boot-policy/src/debian13/data/publisher/files.jsonl', 'aegis-boot-policy/src/debian13/data/publisher/header.json', 'aegis-boot-policy/src/debian13/data/publisher/modules.jsonl', 'aegis-boot-policy/src/debian13/error.rs', 'aegis-boot-policy/src/debian13/gate.rs', 'aegis-boot-policy/src/debian13/host.rs', 'aegis-boot-policy/src/debian13/mod.rs', 'aegis-boot-policy/src/debian13/modules.rs', 'aegis-boot-policy/src/debian13/modules/index.rs', 'aegis-boot-policy/src/debian13/policy/authority.rs', 'aegis-boot-policy/src/debian13/policy/boot.rs',
        'aegis-boot-policy/src/debian13/policy/cli.rs', 'aegis-boot-policy/src/debian13/policy/engine.rs', 'aegis-boot-policy/src/debian13/policy/host.rs', 'aegis-boot-policy/src/debian13/policy/mod.rs', 'aegis-boot-policy/src/debian13/policy/owned.rs', 'aegis-boot-policy/src/debian13/policy/owner.rs', 'aegis-boot-policy/src/debian13/policy/recovery.rs', 'aegis-boot-policy/src/debian13/policy/release.rs', 'aegis-boot-policy/src/debian13/policy/store.rs', 'aegis-boot-policy/src/debian13/process.rs', 'aegis-boot-policy/src/debian13/publisher.rs', 'aegis-boot-policy/src/debian13/reader.rs', 'aegis-boot-policy/src/debian13/sources.rs', 'aegis-boot-policy/src/debian13/tests/archive_tests.rs', 'aegis-boot-policy/src/debian13/tests/cmdline_tests.rs',
        'aegis-boot-policy/src/debian13/tests/command_tests.rs', 'aegis-boot-policy/src/debian13/tests/elf_fixture.rs', 'aegis-boot-policy/src/debian13/tests/fixture.rs', 'aegis-boot-policy/src/debian13/tests/gate_tests.rs', 'aegis-boot-policy/src/debian13/tests/host_tests.rs', 'aegis-boot-policy/src/debian13/tests/module_tests.rs', 'aegis-boot-policy/src/debian13/tests/policy_tests.rs', 'aegis-boot-policy/src/debian13/tests/process_tests.rs', 'aegis-boot-policy/src/debian13/tests/reader_tests.rs', 'aegis-boot-policy/src/debian13/tests/source_tests.rs', 'aegis-boot-policy/src/debian13/tests/tool_tests.rs', 'aegis-boot-policy/src/debian13/tool.rs', 'aegis-boot-policy/src/files.rs', 'aegis-boot-policy/src/guard.rs', 'aegis-boot-policy/src/inherited.rs',
        'aegis-boot-policy/src/lease.rs', 'aegis-boot-policy/src/lexical.rs', 'aegis-boot-policy/src/classic_editions.rs', 'aegis-boot-policy/src/lib.rs', 'aegis-boot-policy/src/profile.rs', 'aegis-boot-policy/src/runtime/elf.rs', 'aegis-boot-policy/src/runtime/execute.rs', 'aegis-boot-policy/src/runtime/held.rs', 'aegis-boot-policy/src/runtime/io.rs', 'aegis-boot-policy/src/runtime/mod.rs', 'aegis-boot-policy/src/runtime/owner.rs', 'aegis-boot-policy/src/runtime/receipt.rs', 'aegis-boot-policy/src/runtime/tests/debian_tests.rs', 'aegis-boot-policy/src/runtime/tests/dracut_tests.rs', 'aegis-boot-policy/src/runtime/tests/elf_tests.rs', 'aegis-boot-policy/src/runtime/tests/execute_tests.rs',
        'aegis-boot-policy/src/runtime/tests/held_tests.rs', 'aegis-boot-policy/src/runtime/tests/helper_tests.rs', 'aegis-boot-policy/src/runtime/tests/inherited_tests.rs', 'aegis-boot-policy/src/runtime/tests/internal_crash_tests.rs', 'aegis-boot-policy/src/runtime/tests/mod.rs', 'aegis-boot-policy/src/runtime/tests/owner_tests.rs', 'aegis-boot-policy/src/runtime/tests/receipt_tests.rs', 'aegis-boot-policy/src/runtime/tests/source_race_tests.rs', 'aegis-boot-policy/src/runtime/tests/store_tests.rs', 'aegis-boot-policy/src/runtime/unsupported.rs', 'aegis-boot-policy/src/runtime/writer/mod.rs', 'aegis-boot-policy/src/runtime/writer/process.rs', 'aegis-boot-policy/src/runtime/writer/proof.rs', 'aegis-boot-policy/src/runtime/writer/tests.rs', 'aegis-boot-policy/src/state.rs',
        'aegis-boot-policy/src/tests/actor_tests.rs', 'aegis-boot-policy/src/tests/file_tests.rs', 'aegis-boot-policy/src/tests/guard_tests.rs', 'aegis-boot-policy/src/tests/lease_tests.rs', 'aegis-boot-policy/src/tests/mod.rs', 'aegis-boot-policy/src/tests/state_tests.rs', 'aegis-boot-policy/src/tests/systemd_tests.rs', 'aegis-boot-policy/tests/client_cli.rs', 'aegis-boot-policy/tests/debian13_cli.rs', 'aegis-boot-policy/tests/debian13_profile.rs', 'aegis-boot-policy/tests/fixtures/debian13/etc/initramfs-tools/initramfs.conf', 'aegis-boot-policy/tests/fixtures/debian13/initramfs-tools-core-copyright', 'aegis-boot-policy/tests/fixtures/debian13/publisher/README.md', 'aegis-boot-policy/tests/fixtures/debian13/publisher/cloud-initramfs-growroot-copyright', 'aegis-boot-policy/tests/fixtures/debian13/publisher/dmsetup-copyright',
        'aegis-boot-policy/tests/fixtures/debian13/publisher/fixture-paths.json', 'aegis-boot-policy/tests/fixtures/debian13/publisher/host-paths.json', 'aegis-boot-policy/tests/fixtures/debian13/publisher/udev-copyright', 'aegis-boot-policy/tests/fixtures/debian13/publisher/usr/share/initramfs-tools/hooks/dmsetup', 'aegis-boot-policy/tests/fixtures/debian13/publisher/usr/share/initramfs-tools/hooks/growroot', 'aegis-boot-policy/tests/fixtures/debian13/publisher/usr/share/initramfs-tools/scripts/init-bottom/udev', 'aegis-boot-policy/tests/fixtures/debian13/publisher/usr/share/initramfs-tools/scripts/init-top/udev', 'aegis-boot-policy/tests/fixtures/debian13/publisher/usr/share/initramfs-tools/scripts/local-bottom/growroot', 'aegis-boot-policy/tests/fixtures/debian13/usr/sbin/mkinitramfs', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/hook-functions', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/hooks/fsck', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/hooks/keymap', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/hooks/resume', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/hooks/thermal', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/init',
        'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/modules', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/scripts/functions', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/scripts/init-top/all_generic_ide', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/scripts/init-top/blacklist', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/scripts/init-top/keymap', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/scripts/local', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/scripts/local-premount/resume', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/scripts/nfs', 'aegis-client/Cargo.toml', 'aegis-client/src/config.rs', 'aegis-client/src/ingress/wide/linux.rs', 'aegis-client/src/main.rs', 'aegis-client/src/profile.rs', 'aegis-client/src/profile_auto_transaction/installer_v2_boot.rs', 'aegis-client/src/profile_auto_transaction/installer_v2_generation.rs',
        'aegis-core/Cargo.toml', 'aegis-core/src/config_types.rs', 'aegis-server/Cargo.toml', 'aegis-server/build.rs', 'aegis-server/src/config.rs', 'aegis-server/src/lib.rs', 'aegis-server/src/main.rs', 'aegis-web-carrier/Cargo.toml', 'aegis-web-carrier/src/lib.rs', 'install.sh', 'packaging/env/aegis-client.env.example', 'packaging/systemd/aegis-auto-capture-topology.service', 'packaging/systemd/aegis-auto-clean-shutdown.service', 'packaging/systemd/aegis-auto-config.service', 'packaging/systemd/aegis-auto-guardian-watchdog.service',
        'packaging/systemd/aegis-auto-guardian.service', 'packaging/systemd/aegis-auto-terminal-a@.service', 'packaging/systemd/aegis-auto-terminal-b@.service', 'packaging/systemd/aegis-auto-terminal-observer.service', 'packaging/systemd/aegis-auto-terminal-transition.service', 'packaging/systemd/aegis-auto-trace-rollback-actor.service', 'packaging/systemd/aegis-auto-trace-rollback.service', 'packaging/systemd/aegis-auto-trace-rollback.timer', 'packaging/systemd/aegis-auto-witness-topology.service', 'packaging/systemd/aegis-client.service', 'packaging/systemd/aegis-device-dhcp-refresh.service', 'packaging/systemd/aegis-device-dhcp-refresh.timer', 'packaging/systemd/aegis-foreign-policy-monitor.service', 'packaging/systemd/system-shutdown/aegis-auto-terminal-hook', 'scripts/aegis-device-egress-guard.sh', 'scripts/lib/aegis-device-guard-ruleset-settle.sh',
        'scripts/aegis-ubuntu-uninstall.sh', 'scripts/build-package-root.sh', 'scripts/build-release-bundle.sh', 'scripts/build-split-deb-packages.sh', 'scripts/lib/aegis_auto_boot_transition.py', 'scripts/lib/aegis_auto_capture.py', 'scripts/lib/aegis_auto_capture_topology.py', 'scripts/lib/aegis_auto_endpoint.py', 'scripts/lib/aegis_auto_foreign_monitor.py', 'scripts/lib/aegis_auto_foreign_policy.py', 'scripts/lib/aegis_auto_guard_policy.py', 'scripts/lib/aegis_auto_guardian.py', 'scripts/lib/aegis_auto_guardian_watchdog.py', 'scripts/lib/aegis_auto_launch.py', 'scripts/lib/aegis_auto_native_witness.py',
        'scripts/lib/aegis_auto_sink.py', 'scripts/lib/aegis_auto_terminal_boot_store.py', 'scripts/lib/aegis_auto_terminal_register.py', 'scripts/lib/aegis_auto_terminal_witness.py', 'scripts/lib/aegis_auto_trace_rollback.py', 'scripts/lib/aegis_auto_ufw_pins.json', 'scripts/lib/aegis_auto_uninstall_journal.py', 'scripts/lib/aegis_auto_witness_topology.py', 'scripts/lib/aegis_initrd_classic.py', 'scripts/lib/aegis_initrd_classic_editions.json', 'scripts/tests/test_initrd_classic_editions.py', 'scripts/lib/aegis_initrd_policy.py', 'scripts/lib/aegis_installer_auto_v2.py', 'scripts/lib/root-state.sh', 'scripts/lib/aegis-ubuntu-manual-purge.sh', 'scripts/purge-installed-aegis.sh', 'scripts/qa/auto-native/create-fulltun-v2-inputs.sh', 'tools/measure/src/release_artifacts.rs',
        'aegis-boot-policy/src/cloud_inert/README.md',
        'aegis-boot-policy/src/cloud_inert/boot.rs',
        'aegis-boot-policy/src/cloud_inert/config.rs',
        'aegis-boot-policy/src/cloud_inert/frozen.rs',
        'aegis-boot-policy/src/cloud_inert/factory.rs',
        'aegis-boot-policy/src/cloud_inert/host_boot.rs',
        'aegis-boot-policy/src/cloud_inert/frozen_tests.rs',
        'aegis-boot-policy/src/cloud_inert/gate.rs',
        'aegis-boot-policy/src/cloud_inert/collect.rs',
        'aegis-boot-policy/src/cloud_inert/command.rs',
        'aegis-boot-policy/src/cloud_inert/mod.rs',
        'aegis-boot-policy/src/cloud_inert/mounts.rs',
        'aegis-boot-policy/src/cloud_inert/packages.rs',
        'aegis-boot-policy/src/cloud_inert/parser_tests.rs',
        'aegis-boot-policy/src/cloud_inert/tests.rs',
        'aegis-boot-policy/src/cloud_inert/unit.rs',
        'scripts/tests/test_public_boot_cloud_absence.py',
        'scripts/tests/test_initrd_policy.py',
        'scripts/test-device-boot-assessment-contract.sh',
        'scripts/test-device-dracut-assessment-contract.sh',
        'scripts/test-installer-auto-first-arm-contract.py',
    }
    expected = {'aegis-client/src/' + name + '.rs' for name in names} | extras
    assert set(new['source_pins']) == set(cohort['source_pins']) == set(composition['source_pins']) == expected
    assert len(expected) == 272
    assert controller['SERVER_CLOSURE_ROOTS'] == (
        'aegis-server', 'aegis-core', 'aegis-web-carrier', 'aegis-chrome-profile',
        'aegis-browser-profile', 'aegis-family-chromium', 'aegis-browser-catalog',
        'aegis-geneva', 'third_party/h2', 'third_party/quinn-proto', 'third_party/tungstenite',
        'aegis-own-server-policy', 'aegis-explain')
    assert controller['SERVER_CLOSURE_FILES'] == (
        'Cargo.toml', 'Cargo.lock', 'LICENSE-MIT', 'LICENSE-APACHE',
        'NOTICE', 'THIRD-PARTY-NOTICES', 'rust-toolchain.toml')
    closure = controller['server_closure']()
    assert closure['file_count'] >= 100
    assert new['server_source_closure_sha256'] == closure['sha256']
    controller['clean_server_inputs']()
    assert new['source_pins'] == cohort['source_pins'] == composition['source_pins']
    assert all(digest(ROOT / name) == expected_hash for name, expected_hash in new['source_pins'].items())
    assert len(controller['SOURCES']) == len(set(controller['SOURCES']))
    assert set(controller['SOURCES']) == expected | {'scripts/security/run-installer-auto-native-ci-r10.py',
             'scripts/security/installer-auto-native-selection-r10.json'}
    assert controller['SELECTION_SHA256'] == listing['SELECTION_SHA256'] == digest(selection_path)
    assert controller['COHORT_RECEIPT_SHA256'] == digest(cohort_path)
    assert listing['RUNNER_SHA256'] == digest(controller_path)
    lane = lane_path.read_text()
    for name in ('recipe-source-custody-r10.json', 'cohort-source-binding-r10.json',
                 'compiled-list-controls-r10.py', 'run-installer-auto-native-ci-r10.py',
                 'installer-auto-native-selection-r10.json'):
        assert name in lane
    assert custody['schema'] == 1
    assert custody['existing_ci_workflow_sha256'] == digest(ROOT / '.github/workflows/installer-auto-native-qa.yml')
    assert R37_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']), 'r37_recipe_custody_incomplete'
    assert R38_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']), 'r38_recipe_custody_incomplete'
    assert R39_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']), 'r39_recipe_custody_incomplete'
    assert R40_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']), 'r40_recipe_custody_incomplete'
    assert R41_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']), 'r41_recipe_custody_incomplete'
    assert R42_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']), 'r42_recipe_custody_incomplete'
    assert R43_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']), 'r43_recipe_custody_incomplete'
    assert R44_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']), 'r44_recipe_custody_incomplete'
    assert BATCH_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']), 'batch_recipe_custody_incomplete'
    for name, expected_hash in custody['frozen_recipe_sha256'].items():
        assert digest(ROOT / name) == expected_hash, name
    assert not any('r9.json' in name or name.endswith('/run-lane.py') for name in custody['frozen_recipe_sha256'])
    verify_native_admission(custody, new, selection_path, controller_path)
    print('PASS: R10 conditional static custody; 37 AUTO modules, 272 pins (original 96 retained), 38+1 selector, 39 unique, four ignored; zero methods in source receipt')

if __name__ == '__main__':
    verify()
