"""Real Linux metadata regression for the native AUTO first-arm seed.

Run only in a disposable container with separate tmpfs mounts at both fixed
systemd and environment roots. This test never writes a host installation.
"""

import hashlib
import json
import os
from pathlib import Path
import runpy
import stat


ROOT = Path(__file__).resolve().parents[3]
UNIT_ROOT = Path('/etc/systemd/system')
ENV_ROOT = Path('/etc/default')


def require_isolated_roots():
    if os.geteuid() != 0 or os.environ.get('AEGIS_AUTO_ISOLATED_STAGE_SEED_TEST') != '1':
        raise RuntimeError('isolated_root_container_required')
    mounts = {}
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        left, right = line.split(' - ', 1)
        mounts[left.split()[4]] = right.split()[0]
    if mounts.get(str(UNIT_ROOT)) != 'tmpfs' or mounts.get(str(ENV_ROOT)) != 'tmpfs':
        raise RuntimeError('isolated_tmpfs_roots_required')


def rejected(call, code):
    try:
        call()
    except RuntimeError as error:
        if str(error) != code:
            raise AssertionError((code, str(error))) from None
    else:
        raise AssertionError(f'expected {code}')


def main():
    require_isolated_roots()
    namespace = runpy.run_path(str(ROOT / 'scripts/security/run-installer-auto-native-ci-r10.py'))
    seed = namespace['native_fixed_seed']
    postarm = namespace['native_postarm_seed_shape']
    guard_body = namespace['native_guard_dropin_expected']()
    sha = lambda data: hashlib.sha256(data).hexdigest()
    unit = UNIT_ROOT / 'aegis-client.service'
    environment = ENV_ROOT / 'aegis-client'
    unit_bytes = b'[Service]\nType=notify\n'
    environment_bytes = b'AEGIS_TEST=1\n'
    for path, data in ((unit, unit_bytes), (environment, environment_bytes)):
        path.write_bytes(data)
        path.chmod(0o644)
    account = {'unit_sha256': sha(unit_bytes),
               'environment_sha256': sha(environment_bytes)}
    original = seed(account)
    assert namespace['native_initial_seed_shape'](original, account)
    checks = ['prearm_fixed_seed']

    prior_umask = os.umask(0o077)
    try:
        dropins = UNIT_ROOT / 'aegis-client.service.d'
        dropins.mkdir(mode=0o755)
    finally:
        os.umask(prior_umask)
    assert stat.S_IMODE(dropins.lstat().st_mode) == 0o700
    leaf = dropins / '30-device-egress-guard.conf'
    leaf.write_bytes(guard_body)
    leaf.chmod(0o644)
    guarded = seed(account, guarded=True)
    assert postarm(guarded, original, account)
    original_fixed = namespace['native_role_projection'](original, physical=True)
    guarded_fixed = namespace['native_role_projection'](guarded, physical=True)
    assert [item for item in original_fixed if item[0] != 'dropins'] == [
        item for item in guarded_fixed if item[0] != 'dropins']
    checks.append('real_umask_077_arm_and_physical_seed')

    dropins.chmod(0o755)
    rejected(lambda: seed(account, guarded=True), 'native_guard_dropin_directory_changed')
    checks.append('directory_0755_refused')
    dropins.chmod(0o777)
    rejected(lambda: seed(account, guarded=True), 'native_guard_dropin_directory_changed')
    checks.append('directory_0777_refused')
    dropins.chmod(0o700)
    foreign = dropins / '99-foreign.conf'
    foreign.write_bytes(b'[Service]\nUser=root\n')
    rejected(lambda: seed(account, guarded=True), 'native_guard_dropin_directory_changed')
    checks.append('foreign_member_refused')
    foreign.unlink()
    leaf.unlink()
    leaf.symlink_to(unit)
    rejected(lambda: seed(account, guarded=True), 'native_guard_dropin_source_changed')
    checks.append('symlink_member_refused')
    leaf.unlink()
    leaf.write_bytes(guard_body + b'# drift\n')
    leaf.chmod(0o644)
    rejected(lambda: seed(account, guarded=True), 'native_guard_dropin_source_changed')
    checks.append('changed_guard_bytes_refused')
    leaf.write_bytes(guard_body)
    leaf.chmod(0o600)
    rejected(lambda: seed(account, guarded=True), 'native_guard_dropin_source_changed')
    checks.append('changed_guard_mode_refused')
    leaf.chmod(0o644)
    unit.write_bytes(unit_bytes + b'# drift\n')
    rejected(lambda: seed(account, guarded=True), 'native_seed_fixed_generation_changed')
    checks.append('changed_base_unit_refused')
    unit.write_bytes(unit_bytes)
    environment.write_bytes(environment_bytes + b'# drift\n')
    rejected(lambda: seed(account, guarded=True), 'native_seed_fixed_generation_changed')
    checks.append('changed_environment_refused')
    environment.write_bytes(environment_bytes)
    assert namespace['native_role_projection'](seed(account, guarded=True)) == (
        namespace['native_role_projection'](guarded))
    checks.append('restored_exact_seed')

    altered_mode = [dict(node) for node in guarded]
    next(node for node in altered_mode if node['kind'] == 'directory')['mode'] = (
        stat.S_IFDIR | 0o755)
    assert not postarm(altered_mode, original, account)
    checks.append('postarm_mode_drift_refused')
    altered_inode = [dict(node) for node in guarded]
    next(node for node in altered_inode if node['role'] == 'base-unit')['inode'] += 1
    assert not postarm(altered_inode, original, account)
    checks.append('postarm_physical_base_swap_refused')
    altered_leaf = [dict(node) for node in guarded]
    next(node for node in altered_leaf if node['path'] == str(leaf))['sha256'] = '0' * 64
    assert not postarm(altered_leaf, original, account)
    checks.append('postarm_guard_hash_drift_refused')

    # The stage locator is not proof. Once the installed inspector has supplied
    # authenticated role snapshots, chronology needs exact physical continuity
    # even where two successive stages use the same Socks mode.
    prior = namespace['native_role_projection'](guarded, physical=True)
    first_candidate = None
    first_group = None
    for index in (35, 36, 38):
        candidates = []
        for ordinal, mode in enumerate(namespace['NATIVE_STAGE_MODES'][index]):
            final = list(prior)
            base_index = next(i for i, item in enumerate(final) if item[0] == 'base-unit')
            changed = list(final[base_index])
            changed[3] = f'{index + ordinal:064x}'
            changed[-1] += 1
            final[base_index] = tuple(changed)
            final.sort()
            candidate = (f'/isolated/stage-{index}-{ordinal}',
                         {'stage': {'mode': mode}}, prior, final)
            candidates.append(candidate)
            if first_candidate is None:
                first_candidate = candidate
            prior = final
        start = candidates[0][2]
        if index == 35:
            first_group = candidates
        ordered, end = namespace['native_order_inspections'](
            list(reversed(candidates)), start, index)
        assert ordered == candidates and end == prior
        checks.append(f'ordered_stage_chain_{index}')
    same_bytes_new_inode = list(first_candidate[2])
    base_index = next(i for i, item in enumerate(same_bytes_new_inode)
                      if item[0] == 'base-unit')
    changed = list(same_bytes_new_inode[base_index])
    changed[-1] += 1
    same_bytes_new_inode[base_index] = tuple(changed)
    same_bytes_new_inode.sort()
    forged = (first_candidate[0], first_candidate[1], same_bytes_new_inode,
              first_candidate[3])
    rejected(lambda: namespace['native_order_inspections'](
        [forged, *first_group[1:]], first_candidate[2], 35),
        'native_stage_order_or_original_changed')
    checks.append('same_bytes_physical_boundary_swap_refused')
    print(json.dumps({'schema': 'aegis_auto_native_stage_seed_local_control_v1',
                      'passed': len(checks), 'checks': checks,
                      'native_acceptance': False, 'release_acceptance': False},
                     sort_keys=True))


if __name__ == '__main__':
    main()
