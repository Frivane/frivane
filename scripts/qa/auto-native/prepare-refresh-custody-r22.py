#!/usr/bin/env python3
"""Prepare a reviewable, closed R10 recipe for the two R22 DHCP unit pins.

This is an exact source migration from the reviewed r21 recipe, not an
admission or review verdict. It never launches native/hosted tests or VMs.
The independent validator and all installed/independent gates remain required.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import tempfile

BASE = '8376e511b44a87ca08509960c75b8e275ad10469'
QA = 'scripts/qa/auto-native/'
CONTROLLER = 'scripts/security/run-installer-auto-native-ci-r10.py'
VALIDATOR = QA + 'validate-cohort-r10.py'
RENEW = QA + 'renew-pins-r10.py'
CUSTODY = QA + 'recipe-source-custody-r10.json'
PRE = QA + 'run-local-preadmission-r10.py'
PRE_TEST = QA + 'test_local_preadmission_r10.py'
UNITS = ('packaging/systemd/aegis-device-dhcp-refresh.service',
         'packaging/systemd/aegis-device-dhcp-refresh.timer')


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def replace(raw, old, new):
    need(raw.count(old) == 1, 'exact reviewed source edit missing or duplicated')
    return raw.replace(old, new, 1)


def migrate(root, receipt):
    root = root.resolve()
    branch = subprocess.check_output(['git', 'branch', '--show-current'], cwd=root, text=True).strip()
    need(branch.startswith('degree/b02-r22-'), 'own r22 integration branch required')
    def original(name):
        return subprocess.check_output(['git', 'show', BASE + ':' + name], cwd=root, timeout=15)
    def read(name):
        path = root / name
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
             info.st_uid == os.getuid(), 'regular owned source required')
        return path.read_bytes()
    def add_units(raw, indent):
        marker = indent + "'packaging/systemd/aegis-auto-clean-shutdown.service',\n"
        return replace(raw, marker, marker + ''.join(indent + repr(unit) + ',\n' for unit in UNITS))
    old_custody = json.loads(original(CUSTODY))
    need(old_custody['dispatch_admitted'] is False and
         old_custody.get('accepted_native_evidence') is None,
         'migration cannot reopen admitted evidence')
    need(read(CUSTODY) == original(CUSTODY), 'exact closed r21 custody required')
    for name in (QA + 'source-composition-r10.json', QA + 'cohort-source-binding-r10.json',
                 'scripts/security/installer-auto-native-selection-r10.json'):
        need(read(name) == original(name), 'exact unrenewed r21 source receipt required')
    expected = {}
    source = original(CONTROLLER).decode()
    source = add_units(source, '    ')
    expected[CONTROLLER] = replace(source,
        'len(expected_cohort) != 93 or len(SOURCES) != 95',
        'len(expected_cohort) != 95 or len(SOURCES) != 97').encode()
    source = add_units(original(VALIDATOR).decode(), '              ')
    for old, new in (('the 93 product-source pins', 'the 95 product-source pins'),
                     ('assert len(expected) == 93', 'assert len(expected) == 95'),
                     ('36 AUTO modules, 93 pins', '36 AUTO modules, 95 pins')):
        source = replace(source, old, new)
    expected[VALIDATOR] = source.encode()
    expected[PRE] = replace(original(PRE).decode(),
        "len(selection['source_pins']) != 93", "len(selection['source_pins']) != 95").encode()
    expected[PRE_TEST] = replace(original(PRE_TEST).decode(),
        "len(selection['source_pins']), 93", "len(selection['source_pins']), 95").encode()
    source = add_units(original(RENEW).decode(), '          ')
    source = replace(source, 'len(expected) == 93', 'len(expected) == 95')
    source = replace(source, 'R19_ADDED = frozenset({\n',
        'R22_REFRESH_ADDED = frozenset({\n' +
        ''.join('    ' + repr(unit) + ',\n' for unit in UNITS) +
        '})\nR19_ADDED = frozenset({\n')
    source = replace(source,
        "    # The prior 91-file roster may grow only by the two manually reviewed r19\n"
        "    # members: the actual stderr-drainer module and clean-shutdown unit.\n"
        "    old_expected = expected - A10_ADDED\n"
        "    interim_expected = expected - {'scripts/aegis-ubuntu-uninstall.sh'}\n"
        "    pre_r19_expected = expected - R19_ADDED\n"
        "    require(set(composition['source_pins']) in (old_expected, interim_expected,\n"
        "                                               pre_r19_expected, expected)\n",
        "    # R22 adds only the two installed DHCP-refresh templates. Historical\n"
        "    # rosters remain explicit, with their original reviewed member identities.\n"
        "    pre_refresh = expected - R22_REFRESH_ADDED\n"
        "    old_expected = pre_refresh - A10_ADDED\n"
        "    interim_expected = pre_refresh - {'scripts/aegis-ubuntu-uninstall.sh'}\n"
        "    pre_r19_expected = pre_refresh - R19_ADDED\n"
        "    require(set(composition['source_pins']) in (old_expected, interim_expected,\n"
        "                                               pre_r19_expected, pre_refresh, expected)\n")
    expected[RENEW] = source.encode()
    for name, raw in expected.items():
        need(read(name) == raw, 'unreviewed source delta: ' + name)
    # All executable edits above are exact transformations of the fixed base.
    helper = runpy.run_path(str(root / RENEW))
    custody = copy.deepcopy(old_custody)
    for name in (CONTROLLER, VALIDATOR, PRE, PRE_TEST):
        custody['frozen_recipe_sha256'][name] = hashlib.sha256(expected[name]).hexdigest()
    for name in (VALIDATOR, PRE, PRE_TEST):
        source = replace(source, helper['FROZEN_EXACT'][name],
                         custody['frozen_recipe_sha256'][name])
    normalized = helper['normalized_python'](expected[CONTROLLER],
        ('SELECTION_SHA256', 'COHORT_RECEIPT_SHA256'))
    source = replace(source, helper['FROZEN_TEMPLATE'][CONTROLLER], hashlib.sha256(normalized).hexdigest())
    reviewed = copy.deepcopy(custody)
    for name in helper['FROZEN_TEMPLATE']:
        if name != CUSTODY:
            del reviewed['frozen_recipe_sha256'][name]
    source = replace(source, helper['FROZEN_TEMPLATE'][CUSTODY],
                     hashlib.sha256(helper['canonical_json'](reviewed)).hexdigest())
    updates = {RENEW: source.encode(),
               CUSTODY: (json.dumps(custody, indent=2, sort_keys=True) + '\n').encode()}
    originals = {name: read(name) for name in updates}
    proof = {'schema': 'aegis_r22_refresh_recipe_migration_v1', 'base_commit': BASE,
        'source_edits_sha256': {name: hashlib.sha256(raw).hexdigest() for name, raw in expected.items()},
        'updated_sha256': {name: hashlib.sha256(raw).hexdigest() for name, raw in updates.items()},
        'added_product_pins': list(UNITS), 'product_pin_count': 95,
        'rust_module_count': 36, 'native_selectors': 39, 'ignored_selectors': 4,
        'dispatch_admitted': False, 'native_methods_executed': 0,
        'independent_review': 'required', 'installed_acceptance': False}
    need(not receipt.exists(), 'fresh receipt required')
    def atomic(name, raw):
        path = root / name
        mode = stat.S_IMODE(path.stat().st_mode)
        fd, temporary = tempfile.mkstemp(prefix='.r22-custody-', dir=path.parent)
        try:
            with os.fdopen(fd, 'wb') as output:
                os.fchmod(output.fileno(), mode)
                output.write(raw); output.flush(); os.fsync(output.fileno())
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary): os.unlink(temporary)
    changed = []
    try:
        for name, raw in updates.items():
            atomic(name, raw); changed.append(name)
        with receipt.open('x') as output:
            json.dump(proof, output, sort_keys=True); output.write('\n')
            output.flush(); os.fsync(output.fileno())
    except BaseException:
        for name in reversed(changed): atomic(name, originals[name])
        raise
    print(json.dumps(proof, sort_keys=True))



def migrate_hook_seed(root, receipt):
    """Align only the native seed with the already admitted late TUN hook."""
    root = root.resolve()
    base = 'e8713339786c7be646d2fc4e8a1797c38c1ce049'
    branch = subprocess.check_output(['git', 'branch', '--show-current'], cwd=root, text=True).strip()
    need(branch.startswith('degree/b02-r22-'), 'own r22 integration branch required')
    def original(name):
        return subprocess.check_output(['git', 'show', base + ':' + name], cwd=root, timeout=15)
    def read(name):
        path = root / name
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
             info.st_uid == os.getuid(), 'regular owned source required')
        return path.read_bytes()
    custody = json.loads(original(CUSTODY))
    need(custody['dispatch_admitted'] is False and
         custody.get('accepted_native_evidence') is None,
         'migration cannot reopen admitted evidence')
    need(read(CUSTODY) == original(CUSTODY) and read(RENEW) == original(RENEW),
         'exact closed r22 pre-hook recipe required')
    needle = '                f"ExecStartPre=/bin/bash {guard_helper} bind\\n"\n'
    expected = replace(original(CONTROLLER).decode(), needle,
                       needle + '                f"ExecStartPost=/bin/bash {guard_helper} capture-bind-legacy\\n"\n').encode()
    need(read(CONTROLLER) == expected, 'unreviewed native seed delta')
    helper = runpy.run_path(str(root / RENEW))
    normalized = helper['normalized_python'](expected, ('SELECTION_SHA256', 'COHORT_RECEIPT_SHA256'))
    renew = replace(read(RENEW).decode(), helper['FROZEN_TEMPLATE'][CONTROLLER],
                    hashlib.sha256(normalized).hexdigest()).encode()
    custody['frozen_recipe_sha256'][CONTROLLER] = hashlib.sha256(expected).hexdigest()
    reviewed = copy.deepcopy(custody)
    for name in helper['FROZEN_TEMPLATE']:
        if name != CUSTODY: del reviewed['frozen_recipe_sha256'][name]
    need(hashlib.sha256(helper['canonical_json'](reviewed)).hexdigest() ==
         helper['FROZEN_TEMPLATE'][CUSTODY], 'custody semantics changed')
    updates = {RENEW: renew,
               CUSTODY: (json.dumps(custody, indent=2, sort_keys=True) + '\n').encode()}
    originals = {name: read(name) for name in updates}
    proof = {'schema': 'aegis_r22_late_capture_seed_migration_v1', 'base_commit': base,
             'native_seed_delta': 'exact production capture-bind-legacy ExecStartPost',
             'updated_sha256': {name: hashlib.sha256(raw).hexdigest() for name, raw in updates.items()},
             'dispatch_admitted': False, 'native_methods_executed': 0,
             'independent_review': 'required', 'installed_acceptance': False}
    need(not receipt.exists(), 'fresh receipt required')
    def atomic(name, raw):
        path = root / name
        fd, temporary = tempfile.mkstemp(prefix='.r22-seed-', dir=path.parent)
        try:
            with os.fdopen(fd, 'wb') as output:
                os.fchmod(output.fileno(), stat.S_IMODE(path.stat().st_mode))
                output.write(raw); output.flush(); os.fsync(output.fileno())
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary): os.unlink(temporary)
    changed = []
    try:
        for name, raw in updates.items(): atomic(name, raw); changed.append(name)
        with receipt.open('x') as output:
            json.dump(proof, output, sort_keys=True); output.write('\n')
            output.flush(); os.fsync(output.fileno())
    except BaseException:
        for name in reversed(changed): atomic(name, originals[name])
        raise
    print(json.dumps(proof, sort_keys=True))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    parser.add_argument('--hook-seed', action='store_true')
    args = parser.parse_args()
    (migrate_hook_seed if args.hook_seed else migrate)(args.root, args.receipt)


if __name__ == '__main__':
    main()
