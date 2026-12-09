#!/usr/bin/env python3
"""(b) The explicit device role's capture changes netfilter only under the
device guard lock, only through its persistent unit."""
from pathlib import Path
import os
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SETUP = (ROOT / 'scripts/setup-wide-linux-redirect.sh').read_text()
INSTALL = (ROOT / 'install.sh').read_text()
LOCK = '/var/lib/aegis-install/client/device-guard.conf.lock'


def function(text, name):
    start = text.index('\n%s() {\n' % name) + 1
    return text[start:text.index('\n}\n', start) + 2]


class CaptureLock(unittest.TestCase):
    def test_capture_holds_the_device_guard_lock_before_any_firewall_change(self):
        block = SETUP.index('if [[ ( "${ACTION}" == apply || "${ACTION}" == teardown ) && -n "${AEGIS_DEVICE_GUARD_LOCK:-}" ]]; then')
        dispatch = SETUP.index('case "${ACTION}" in\n  cgroup-path)')
        self.assertLess(block, dispatch)
        lock = SETUP[block:dispatch]
        self.assertIn('[[ "${AEGIS_DEVICE_GUARD_LOCK}" == %s &&' % LOCK, lock)
        self.assertIn("\"$(stat -c '%u %a %h' \"${AEGIS_DEVICE_GUARD_LOCK}\")\" == '0 600 1'", lock)
        self.assertIn('exec 7<"${AEGIS_DEVICE_GUARD_LOCK}" || exit 1', lock)
        self.assertIn('flock -w 50 -x 7 ||', lock)
        # The lock covers only netfilter work; a failed device apply rolls back.
        apply = SETUP[SETUP.index('  apply)\n    normalize_management_ports'):SETUP.index('  teardown)\n')]
        self.assertLess(apply.index('trap device_apply_rollback EXIT'), apply.index('create_output_chain'))
        self.assertLess(apply.index('hook_chain'), apply.index('release_device_guard_lock'))
        self.assertLess(apply.index('release_device_guard_lock'), apply.index('networkmanager_dns_hold'))
        # The reviewer review Low: the rollback stays armed until the resolver work is done.
        self.assertLess(apply.index('DEVICE_RESOLVER_SAVED=1'), apply.index('trap - EXIT'))
        self.assertLess(apply.index('RESOLV\n'), apply.index('trap - EXIT'))
        rollback = SETUP[SETUP.index('device_apply_rollback() {'):SETUP.index('\n}\n', SETUP.index('device_apply_rollback() {'))]
        for step in ('flock -w "$wait" -x 7', 'teardown_chain', 'release_device_guard_lock',
                     'networkmanager_dns_release', 'aegis_root_resolver_restore'):
            self.assertIn(step, rollback)
        self.assertLess(rollback.index('teardown_chain'), rollback.index('release_device_guard_lock'))
        teardown = SETUP[SETUP.index('  teardown)\n'):SETUP.index('  status)\n')]
        self.assertLess(teardown.index('teardown_chain'), teardown.index('release_device_guard_lock'))
        self.assertLess(teardown.index('release_device_guard_lock'), teardown.index('networkmanager_dns_release'))
        # No firewall command runs before the dispatch below the lock.
        prefix = SETUP[:block]
        body_start = prefix.index('# Authenticate rollback files before any firewall or resolver change.')
        self.assertIsNone(re.search(r'^\s*(iptables|ip6tables|nft)\s', prefix[body_start:], re.M))

    def _rollback(self, lock_ok):
        start = SETUP.index('device_apply_rollback() {')
        body = SETUP[start:SETUP.index('\n}\n', start) + 3]
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, 'log')
            script = '\n'.join([
                'set -u', 'LOG=%s' % log,
                'AEGIS_DEVICE_GUARD_LOCK=%s/lock; : > "$AEGIS_DEVICE_GUARD_LOCK"' % tmp,
                'AEGIS_WIDE_RESOLVER_SNAPSHOT=%s/snap; : > "$AEGIS_WIDE_RESOLVER_SNAPSHOT"' % tmp,
                'DEVICE_RESOLVER_SAVED=1; DEVICE_GUARD_LOCK_HELD=0',
                'flock() { echo "flock $*" >> "$LOG"; return %d; }' % (0 if lock_ok else 1),
                'teardown_chain() { echo teardown >> "$LOG"; }',
                'networkmanager_dns_release() { echo dns-release >> "$LOG"; }',
                'aegis_root_resolver_restore() { echo resolver-restore >> "$LOG"; }',
                'systemctl() { echo "systemctl $*" >> "$LOG"; }',
                body, 'trap device_apply_rollback EXIT', 'exit 3', ''])
            run = subprocess.run(['bash', '-c', script], capture_output=True, text=True)
            self.assertEqual(run.returncode, 3, run.stderr)
            return Path(log).read_text().splitlines(), run.stderr

    def test_failed_apply_rollback_restores_dns_even_without_the_lock(self):
        # Review r24 Medium 3: the DNS hold and resolver need no lock; only
        # netfilter does. Without the lock the exact capture is left as is.
        steps, err = self._rollback(lock_ok=True)
        self.assertEqual([s.split()[0] for s in steps],
                         ['flock', 'teardown', 'dns-release', 'resolver-restore', 'systemctl'])
        steps, err = self._rollback(lock_ok=False)
        self.assertEqual([s.split()[0] for s in steps],
                         ['flock', 'dns-release', 'resolver-restore', 'systemctl'])
        self.assertIn('lock', err)

    def test_device_capture_unit_carries_the_lock_and_is_the_only_apply(self):
        unit = function(INSTALL, 'install_wide_tun_boot_unit')
        self.assertIn('device_lock="${16:-}"', unit)
        self.assertIn('[[ "$device_lock" == %s ]] || return 1' % LOCK, unit)
        self.assertIn('device_lock_env="Environment=AEGIS_DEVICE_GUARD_LOCK=${device_lock}"', unit)
        self.assertIn('${device_lock_env}\nExecStart=/bin/bash ${setup} apply\nExecStop=/bin/bash ${setup} teardown', unit)
        # The reviewer review Medium 3 (mitigation): the device capture is bound to the client.
        self.assertIn("device_binds='BindsTo=aegis-client.service'", unit)
        self.assertIn('PartOf=aegis-client.service\n${device_binds}\n', unit)
        device = function(INSTALL, 'activate_device_full_wide_capture')
        self.assertNotRegex(device, r'bash "\$capture" apply')
        self.assertIn('install_wide_tun_boot_unit "$capture" 15080 0 0 0 1 1 aegis-tun0 15081 \'\' 1 \'\' 1 '
                      'aegis-client.service "$cgroup" \\\n         %s' % LOCK, device)
        self.assertIn('systemctl disable --now aegis-wide-tun-firewall.service >/dev/null 2>&1 || true\n'
                      '    device_full_wide_arm_failure "$guard" "$state"; return 1', device)
        # Legacy (non-device) callers keep their unit without the device lock.
        for call in re.findall(r'install_wide_tun_boot_unit "\$persisted"[^\n]*(?:\\\n[^\n]*)*', INSTALL):
            self.assertNotIn(LOCK, call)

    def test_arm_failure_refreshes_the_block_through_pid1(self):
        # A direct installer flock after the monitor is up is an unrecognized
        # holder. The monitor then publishes sticky drift and the client bind
        # cannot recover. The refresh has to be the admitted oneshot.
        fn = function(INSTALL, 'device_full_wide_arm_failure')
        self.assertNotIn('AEGIS_DEVICE_GUARD_STATE="$state" bash "$guard" block', fn)
        self.assertIn('--unit=aegis-device-guard-block', fn)
        self.assertIn('--service-type=oneshot', fn)
        self.assertIn('-p TimeoutStartSec=360s -p TimeoutStartFailureMode=kill '
                      '-p KillMode=control-group \\\n       -- /bin/bash "$guard" block', fn)
        self.assertIn('systemctl stop aegis-client.service', fn)

    def test_retry_preflight_uses_the_admitted_oneshot_while_the_monitor_is_live(self):
        # Assessment preflight and the guard-unit install both flock the guard
        # lock. On a retry the monitor is already active, so only the PID1
        # oneshot is an admitted writer. The installer shell is not.
        admitted = function(INSTALL, 'device_guard_admitted_action')
        self.assertIn("monitor_state=\"$(systemctl is-active aegis-foreign-policy-monitor.service 2>/dev/null || true)\"", admitted)
        self.assertIn('[[ "$monitor_state" == active || "$monitor_state" == activating || "$monitor_state" == reloading ]]', admitted)
        self.assertIn('--unit=aegis-device-guard-block --service-type=oneshot \\\n'
                      '      -p "Environment=AEGIS_DEVICE_GUARD_STATE=${state}" \\\n'
                      '      --setenv="AEGIS_ROOT_STATE_CLIENT=${client}" \\\n'
                      '      -p TimeoutStartSec=360s -p TimeoutStartFailureMode=kill -p KillMode=control-group \\\n'
                      '      -- /bin/bash "$helper" "$action"', admitted)
        units = function(INSTALL, 'install_device_egress_guard_units')
        self.assertIn('device_guard_admitted_action preflight "$candidate" "$helper" "$client" "$phase"', units)
        self.assertIn('device_guard_admitted_action prepare-nm-policy "$candidate" "$helper" "$client" "$phase"', units)
        role = function(INSTALL, 'install_device_full_wide_role')
        self.assertIn('device_guard_admitted_action preflight "$stage/assessment.conf"', role)
        self.assertIn('bash "$ROOT/scripts/aegis-device-egress-guard.sh" preflight || return 1', role)


if __name__ == '__main__':
    unittest.main()
