#!/usr/bin/env python3
"""Inert recover -> real wide-disable transaction; no installed client required.

Administrative paths are rebased, metadata and PID1/netlink are recording seams.
ExecStop recursion is simulated, not an installed-system/PID1 acceptance test.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
GUARD = (ROOT / 'scripts/aegis-device-egress-guard.sh').read_text()
DISABLE = (ROOT / 'scripts/aegis-wide-disable.sh').read_text()
MODE = 'aegis_guard_recover_intent run '
STATE_LIB = (ROOT / 'scripts/lib/root-state.sh').read_text()
INTENT = STATE_LIB[STATE_LIB.index('aegis_guard_recover_intent() {'):]


def function(name):
    start = GUARD.index('\n' + name + '() {\n') + 1
    return GUARD[start:GUARD.index('\n}\n', start) + 3]


TOOLS = {
    'systemctl': r'''#!/bin/bash
if [[ "$1" == show ]]; then printf 'LoadState=loaded\nActiveState=active\nInvocationID=%032d\n' 1; exit 0; fi
echo "systemctl $*" >> "$CALLS"
case "$1" in
  restart)
    echo stop >> "$CLIENT_CALLS"
    echo start >> "$CLIENT_CALLS"
    [[ "$FAIL_START" == 0 ]] || exit 1
    touch "$HOST/client-active" ;;
  stop)
    case "$2" in
      aegis-wide.service)
        if [[ "$RECURSE" == 1 ]]; then
          # PID1 does not inherit the outer helper's environment. Model the
          # generated unit's fixed Environment=...FROM_UNIT=1 and ExecStop.
          echo '0::/system.slice/aegis-wide.service' > "$HOST/cgroup"
          env -u AEGIS_WIDE_DISABLE_CLIENT_ACTION RECURSE=0 \
            AEGIS_WIDE_DISABLE_FROM_UNIT=1 /bin/bash "$LIB/aegis-wide-disable.sh" || exit 1
          echo '0::/user.slice/ordinary.scope' > "$HOST/cgroup"
        fi ;;
      aegis-client|aegis-client.service)
        echo stop >> "$CLIENT_CALLS"
        [[ "$FAIL_STOP" == 0 ]] || exit 1
        rm -f "$HOST/client-active" "$HOST/tun" ;;
      aegis-client-capture.service) rm -f "$HOST/tun" ;;
    esac ;;
  is-active)
    case "${@: -1}" in
      aegis-client|aegis-client.service) [[ -e "$HOST/client-active" ]]; exit $? ;;
      *) echo inactive; exit 3 ;;
    esac ;;
esac
exit 0
''',
    'ip': r'''#!/bin/bash
case "$*" in
  'link show aegis-tun0') [[ -e "$HOST/tun" ]]; exit $? ;;
  '-o link show'|'-6 route show') [[ ! -e "$HOST/tun" ]] || echo aegis-tun0 ;;
esac
exit 0
''',
    'iptables': '#!/bin/bash\nexit 1\n',
    'ip6tables': '#!/bin/bash\nexit 1\n',
    'iptables-save': '#!/bin/bash\n[[ "$RESIDUE" == 0 ]] || echo AEGIS_WIDE_OUT\n',
    'ip6tables-save': '#!/bin/bash\nexit 0\n',
    'nft': r'''#!/bin/bash
echo "nft $*" >> "$CALLS"
[[ "$1" == delete ]] || exit 1
rm -f "$HOST/device-table"
''',
    'sysctl': '#!/bin/bash\nexit 0\n',
    'flock': '#!/bin/bash\nexit 0\n',
}

METADATA = r'''
aegis_root_network_preflight() {
  AEGIS_WIDE_RESOLVER_SNAPSHOT="$HOST/var/lib/aegis-install/client/resolver-original.json"
}
aegis_root_read() { cat -- "$1"; }
aegis_root_remove() { rm -f -- "$1"; }
aegis_root_write() { cat > "$1"; chmod "${2:-0600}" "$1"; }
aegis_root_trusted_executable() { :; }
'''


class RecoverStop(unittest.TestCase):
    def run_recover(self, *, baseline=False, privsep=False, fail_stop=False,
                    fail_start=False, residue=False, armed=True, helper_only=False,
                    from_unit=False, config=True, action=None, recurse=False,
                    invalid_intent=False):
        with tempfile.TemporaryDirectory(prefix='guard-recover-stop-') as tmp:
            base = Path(tmp).resolve()
            host, lib, tools = base / 'host', base / 'lib', base / 'bin'
            for path in (host / 'etc/systemd/system/aegis-client.service.d',
                         host / 'etc/aegis/client', host / 'var/lib/aegis-install/client',
                         host / 'run', lib / 'lib', tools):
                path.mkdir(parents=True, exist_ok=True)

            def put(name, text):
                path = host / name
                path.write_text(text)
                path.chmod(0o600)

            state = host / 'var/lib/aegis-install/client/device-guard.conf'
            put(str(state.relative_to(host)), 'schema=aegis_device_guard_v2\narmed=%d\n' % armed)
            put('journal', 'existing uninstall journal: do not alter\n')
            put('device-table', 'deny all\n')
            put('client-active', '')
            if config:
                put('etc/aegis/client/aegis.toml',
                    '[ingress]\nprimary = "wide"\n\n[ingress.wide]\nenabled = true\nipv6_tun_carried = true\n')
            for name in ('aegis-wide.service', 'aegis-wide-tun-firewall.service',
                         'aegis-device-egress-guard.service', 'aegis-foreign-policy-monitor.service'):
                put('etc/systemd/system/' + name, '[Service]\n')
            put('etc/systemd/system/aegis-client.service.d/30-device-egress-guard.conf', 'guard\n')
            put('run/aegis-wide-confirmed', '')
            if privsep:
                put('etc/systemd/system/aegis-client.service.d/15-capture-privsep.conf', 'capture\n')
                put('etc/systemd/system/aegis-client-capture.service', 'owner\n')
                put('tun', '')
            text = DISABLE
            for prefix in ('/etc/', '/var/lib/', '/run/'):
                text = text.replace(prefix, str(host) + prefix)
            helper = lib / 'aegis-wide-disable.sh'
            helper.write_text(text)
            helper.chmod(0o755)
            # Real intent writer/reader, with only host identity seams: this
            # macOS fixture has no /proc, root UID, or PID1 cgroup. Actual live
            # process ancestry/start identity is queried via ps instead.
            identity_start = INTENT.index('def process_identity(pid):')
            identity_end = INTENT.index('\n\ndef boot():', identity_start)
            intent = INTENT[:identity_start] + '''def process_identity(pid):
    fields = subprocess.check_output(['ps', '-p', str(pid), '-o', 'ppid=,uid=,lstart='],
                                     text=True).split()
    parent = 1 if pid == os.getppid() and os.environ.get('AEGIS_WIDE_DISABLE_FROM_UNIT') == '1' else int(fields[0])
    return parent, ' '.join(fields[2:]), 0
''' + INTENT[identity_end:]
            intent = intent.replace("'/run/aegis-guard-recover'", repr(str(host / 'run/aegis-guard-recover')))
            intent = intent.replace("'/proc/sys/kernel/random/boot_id'", repr(str(host / 'boot-id')))
            intent = intent.replace("'/proc/self/cgroup'", repr(str(host / 'cgroup')))
            intent = intent.replace('os.geteuid() == 0', 'os.geteuid() == os.getuid()')
            intent = intent.replace('metadata.st_uid == 0', 'metadata.st_uid in (0, os.getuid())')
            intent = intent.replace('stat.S_IMODE(metadata.st_mode) & 0o022 == 0',
                                    '(stat.S_IMODE(metadata.st_mode) & 0o022 == 0 or metadata.st_mode & stat.S_ISVTX)')
            put('boot-id', '00000000-0000-0000-0000-000000000001\n')
            put('cgroup', '0::/user.slice/ordinary.scope\n')
            if invalid_intent:
                (host / 'run/aegis-guard-recover').mkdir(mode=0o700)
                put('run/aegis-guard-recover/intent.json', '{"schema":"foreign"}')
            (lib / 'lib/root-state.sh').write_text(METADATA + intent)
            for name, body in TOOLS.items():
                path = tools / name
                path.write_text(body)
                path.chmod(0o755)
            calls, client_calls = base / 'calls', base / 'client-calls'
            env = {**os.environ, 'HOST': str(host), 'CALLS': str(calls),
                   'CLIENT_CALLS': str(client_calls), 'PATH': str(tools) + ':' + os.environ['PATH'],
                   'AEGIS_WIDE_SKIP_ROOT_CHECK': '1', 'FAIL_STOP': str(int(fail_stop)),
                   'FAIL_START': str(int(fail_start)), 'RESIDUE': str(int(residue)),
                   'RECURSE': str(int(recurse)),
                   'AEGIS_WIDE_DISABLE_FROM_UNIT': str(int(from_unit))}
            env.pop('AEGIS_WIDE_DISABLE_CLIENT_ACTION', None)
            if action is not None:
                env['AEGIS_WIDE_DISABLE_CLIENT_ACTION'] = action
            body = function('recover_native')
            if baseline:
                # Same recover and helper, with the old default call site.
                body = body.replace(MODE + '"$helper"', '"$helper"')
            script = r'''
set -uo pipefail
. "$LIB/lib/root-state.sh"
fail() { echo "$*" >&2; exit 1; }
lease_split_mark() { echo capture-recovery-in-progress-v1 > "$STATE.auto-lease-split"; }
lease_split_check_if_present() { :; }
lease_split_exact() { :; }
lease_split_clear_if_present() { rm -f "$STATE.auto-lease-split"; }
lock_guard() { :; }
remove_guard_ownership() {
  rm -f "$HOST/etc/systemd/system/aegis-device-egress-guard.service" \
    "$HOST/etc/systemd/system/aegis-foreign-policy-monitor.service" \
    "$HOST/etc/systemd/system/aegis-client.service.d/30-device-egress-guard.conf"
  systemctl daemon-reload
}
stop_foreign_policy_monitor() { systemctl stop aegis-foreign-policy-monitor.service; }
table_present() { [[ -e "$HOST/device-table" ]]; }
STATE="$HOST/var/lib/aegis-install/client/device-guard.conf"
state_text="$(cat "$STATE")"
schema=aegis_device_guard_v2
service=aegis-client.service
TABLE=aegis_device_guard
AEGIS_GUARD_DIR="$LIB"
'''
            env.update(LIB=str(lib), armed=str(int(armed)))
            command = ['/bin/bash', str(helper)] if helper_only else [
                '/bin/bash', '-c', script + body + '\nrecover_native\n']
            result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=15)
            snapshot = {str(p.relative_to(host)): (p.read_bytes(), p.stat().st_mode & 0o777)
                        for p in host.rglob('*') if p.is_file()}
            return (result, calls.read_text().splitlines() if calls.exists() else [],
                    client_calls.read_text().splitlines() if client_calls.exists() else [], snapshot)

    def test_recover_omits_start_with_identical_final_state(self):
        for privsep in (False, True):
            for fail_start in (False, True):
                with self.subTest(privsep=privsep, fail_start=fail_start):
                    old, old_calls, old_client, old_files = self.run_recover(
                        baseline=True, privsep=privsep, fail_start=fail_start)
                    new, new_calls, new_client, new_files = self.run_recover(
                        privsep=privsep, fail_start=fail_start)
                    self.assertEqual((old.returncode, new.returncode), (0, 0), new.stderr)
                    self.assertIn('start', old_client)
                    self.assertNotIn('start', new_client)
                    self.assertEqual(new_client, [c for c in old_client if c != 'start'])
                    self.assertEqual(new_calls, [
                        c.replace('systemctl restart aegis-client', 'systemctl stop aegis-client')
                        for c in old_calls])
                    self.assertEqual(new_files, old_files)
                    self.assertIn(b'armed=0\n', new_files['var/lib/aegis-install/client/device-guard.conf'][0])

    def test_stop_failure_and_residue_retain_block_receipt_and_journal(self):
        for failure in ({'fail_stop': True}, {'residue': True},
                        {'fail_stop': True, 'privsep': True}):
            with self.subTest(failure=failure):
                old, _, _, old_files = self.run_recover(baseline=True, **failure)
                new, _, client, files = self.run_recover(**failure)
                self.assertEqual((old.returncode, new.returncode), (1, 1))
                self.assertNotIn('start', client)
                # PID1 state is not an administrative file. On residue refusal
                # the old helper has already restarted the client; the new one
                # leaves it stopped. Neither path disarms/releases the block.
                self.assertEqual({k: v for k, v in files.items() if k != 'client-active'},
                                 {k: v for k, v in old_files.items() if k != 'client-active'})
                self.assertIn('device-table', files)
                self.assertIn(b'armed=1\n', files['var/lib/aegis-install/client/device-guard.conf'][0])
                self.assertIn('var/lib/aegis-install/client/device-guard.conf.auto-lease-split', files)
                self.assertEqual(files['journal'][0], b'existing uninstall journal: do not alter\n')

    def test_other_callers_keep_restart_including_unit_driven_disable(self):
        for from_unit in (False, True):
            for invalid_intent in (False, True):
                result, calls, client, _ = self.run_recover(
                    helper_only=True, from_unit=from_unit, invalid_intent=invalid_intent)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('systemctl restart aegis-client', calls)
                self.assertEqual(client, ['stop', 'start'])

    def test_disarmed_retry_and_missing_config_do_not_start_client(self):
        for options in ({'armed': False}, {'config': False}):
            old, _, _, old_files = self.run_recover(baseline=True, **options)
            new, _, client, files = self.run_recover(**options)
            self.assertEqual((old.returncode, new.returncode), (0, 0), new.stderr)
            self.assertNotIn('start', client)
            self.assertEqual(files, old_files)

    def test_invalid_mode_refuses_before_mutations(self):
        result, calls, client, files = self.run_recover(helper_only=True, action='typo')
        self.assertEqual(result.returncode, 2)
        self.assertEqual((calls, client), ([], []))
        self.assertIn(b'primary = "wide"', files['etc/aegis/client/aegis.toml'][0])

    def test_active_generic_persistence_execstop_also_must_not_start_client(self):
        # The environment request is stripped and ancestry breaks at PID1;
        # only the verified invocation+cgroup path can authorize nested stop.
        for options in ({}, {'privsep': True}, {'fail_stop': True}, {'residue': True}):
            with self.subTest(options=options):
                result, _, client, files = self.run_recover(recurse=True, **options)
                failed = options.get('fail_stop') or options.get('residue')
                self.assertEqual(result.returncode, 1 if failed else 0, result.stderr)
                self.assertNotIn('start', client)
                self.assertNotIn('run/aegis-guard-recover/intent.json', files)
                if failed:
                    self.assertIn('device-table', files)
                    self.assertIn(b'armed=1\n', files['var/lib/aegis-install/client/device-guard.conf'][0])

    def test_environment_stop_without_custody_refuses_before_mutation(self):
        result, calls, client, files = self.run_recover(helper_only=True, action='stop')
        self.assertEqual(result.returncode, 1)
        self.assertEqual((calls, client), ([], []))
        self.assertIn(b'primary = "wide"', files['etc/aegis/client/aegis.toml'][0])

    def test_nested_final_state_is_byte_identical_to_old_restart(self):
        for privsep in (False, True):
            old, old_calls, _, old_files = self.run_recover(baseline=True, recurse=True, privsep=privsep)
            new, new_calls, client, files = self.run_recover(recurse=True, privsep=privsep)
            self.assertEqual((old.returncode, new.returncode), (0, 0), new.stderr)
            self.assertNotIn('start', client)
            self.assertEqual(new_calls, [c.replace('systemctl restart aegis-client',
                                                   'systemctl stop aegis-client') for c in old_calls])
            self.assertEqual(files, old_files)

    def test_removed_refresh_service_file_does_not_strand_the_retry(self):
        # Guest, DEB 0.3.50-16236, dpkg --purge, SIGKILL 21: rm was killed after
        # it removed the service file. The retry stopped a unit systemd no
        # longer loads, refused, and every later removal refused the same way.
        tool = r'''#!/bin/bash
echo "systemctl $*" >> "$CALLS"
case "$1" in
  show) cat "$HOST/service-state" ;;
  stop)
    shift
    for unit; do
      [[ "$unit" != *.service || -e "$HOST/etc/systemd/system/$unit" ||
         "$(cat "$HOST/service-state")" == active ]] || exit 5
      [[ "$unit" != "$REFUSE" ]] || exit 1
    done ;;
esac
'''
        timer, service = ('aegis-device-dhcp-refresh.' + kind for kind in ('timer', 'service'))
        for present, state, refuse, expected in (
                (False, 'inactive', '', 0), (False, 'failed', '', 0), (False, 'active', '', 0),
                (True, 'inactive', '', 0), (False, 'active', service, 1), (False, 'inactive', timer, 1),
                (True, 'active', service, 1)):
            with self.subTest(present=present, state=state, refuse=refuse), \
                    tempfile.TemporaryDirectory() as tmp:
                host = Path(tmp).resolve()
                units = host / 'etc/systemd/system'
                units.mkdir(parents=True)
                (units / timer).write_text('[Timer]\n')
                if present:
                    (units / service).write_text('[Service]\n')
                (host / 'service-state').write_text(state + '\n')
                (host / 'systemctl').write_text(tool)
                (host / 'systemctl').chmod(0o755)
                body = function('remove_guard_ownership')
                if '\nstop_dhcp_refresh() {\n' in GUARD:
                    body = function('stop_dhcp_refresh') + body
                body = body.replace('/etc/', str(host) + '/etc/').replace(
                    '/var/lib/', str(host) + '/var/lib/')
                result = subprocess.run(
                    ['/bin/bash', '-c', 'set -uo pipefail\nfail() { echo "$*" >&2; exit 1; }\n'
                     'aegis_root_remove() { rm -f -- "$1"; }\nstop_detached_guard() { :; }\n'
                     'schema=legacy manager=x STATE=$HOST/state\n' + body + '\nremove_guard_ownership\n'],
                    env={**os.environ, 'HOST': str(host), 'CALLS': str(host / 'calls'), 'REFUSE': refuse,
                         'PATH': str(host) + ':' + os.environ['PATH']},
                    capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertEqual((units / timer).exists(), bool(expected))
                calls = (host / 'calls').read_text()
                self.assertEqual(state == 'active' or present,
                                 service in ' '.join(line for line in calls.splitlines()
                                                     if ' stop ' in line) if refuse != timer else present)


if __name__ == '__main__':
    unittest.main()
