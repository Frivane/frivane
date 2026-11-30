#!/usr/bin/env python3
"""Keep native stage readback outside the live monitor's guard lease."""
import ast
import json
from pathlib import Path
import runpy

root = Path(__file__).resolve().parents[3]
controller_path = root / 'scripts/security/run-installer-auto-native-ci-r10.py'
guardian_path = root / 'scripts/lib/aegis_auto_guardian.py'
controller = controller_path.read_text()
guardian = guardian_path.read_text()


def function(source, name):
    matches = [node for node in ast.parse(source).body
               if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
               and node.name == name]
    assert len(matches) == 1, name
    return matches[0]


stage = ast.get_source_segment(controller, function(controller,
    'stage_source_built_fulltun_guard'))
assert stage is not None
assert 'fcntl.flock(' not in stage
assert 'LOCK_EX' not in stage
assert "'manager-status'" not in stage
assert "'read-guard-policy'" in stage
assert "source['scripts/lib/aegis_auto_guardian.py']" in stage
assert "readback_suffix = '-recheck' if verify_only else ''" in stage
assert "guardian_readback('fulltun-v2-guardian-readback-before' + readback_suffix)" in stage
assert "guardian_readback('fulltun-v2-guardian-readback-after' + readback_suffix)" in stage
before = stage.index("before_guardian = guardian_readback(")
semantic = stage.index('guard_policy.verify_expected_policy(')
policy = stage.index("policy = json.loads(protected(policy_path")
after = stage.index("after_guardian = guardian_readback(")
assert before < semantic < policy < after
assert "before_guardian != after_guardian" in stage
assert "after_guardian['manager_binding_sha256']" in stage
assert "client_path.exists() or client_path.is_symlink()" in stage
assert "(current_lock.st_dev, current_lock.st_ino)" in stage
assert "handles != stage.get('nft_rule_handles')" in stage
assert "projection != confirmed" in stage
assert "source['scripts/lib/aegis_auto_foreign_monitor.py']" in stage
assert "source['packaging/systemd/aegis-foreign-policy-monitor.service']" in stage
assert "monitor.get('ActiveState') != 'active'" in stage
assert "fulltun_stage_monitor_sticky_drift" in stage

guard = ast.get_source_segment(guardian, function(guardian, 'read_guard_policy'))
assert guard is not None
assert 'fcntl.flock(' not in guard and 'LOCK_EX' not in guard
assert '_semantic_policy_readback(' in guard
assert '_no_client_grant(projection)' in guard
assert '_manager_live_facts(' in guard
assert 'state_sha256' in guard and 'policy_sha256' in guard
assert 'manager_binding_sha256' in guard

# The first arm installs this exact client drop-in before native_fixed_seed.
# Compare against the production heredoc so an installer ordering change cannot
# silently turn a complete arm into a 0/39 seed refusal.
installer = (root / 'install.sh').read_text()
opening = ('install_atomic_write "${SYSTEMD_DIR}/aegis-client.service.d/'
           '30-device-egress-guard.conf" 0644 strict <<EOF || return 1\n')
assert installer.count(opening) == 1
body = installer.split(opening, 1)[1].split('\nEOF', 1)[0] + '\n'
for variable, value in {
    '${state}': '/var/lib/aegis-install/client/device-guard.conf',
    '${helper}': '/usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh',
    '${startup_timeout}': '60',
}.items():
    body = body.replace(variable, value)
assert '${' not in body
expected = runpy.run_path(str(controller_path))['native_guard_dropin_expected']()
assert body.encode('ascii') == expected
assert body.replace(' ufw.service', '').encode('ascii') != expected

print(json.dumps({'schema': 'aegis_auto_fulltun_stage_readback_lease_contract_v1',
                  'checks': 26, 'passed': 26, 'native_acceptance': False,
                  'release_acceptance': False}, sort_keys=True))
