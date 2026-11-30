#!/usr/bin/env python3
"""r24 matrix defects in the explicit (non-AUTO, non-device) wide installs:
D3 full-wide-tun never armed its guard and left an uncaptured active client,
D1 the client restarted after the capture bound its service cgroup, D2 the
redirect config omitted ipv6_tun_carried, and an identical DEB helper made
the installer refuse without --force. r24 Low 1: an installer exit during the
activation (an asset refusal, set -e, a signal) left the started client running
without capture; Low 2: a failure after capture was applied claimed that
capture never activated."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
INSTALL = (ROOT / 'install.sh').read_text()


def function(name):
    start = INSTALL.index('\n%s() {\n' % name) + 1
    return INSTALL[start:INSTALL.index('\n}\n', start) + 3]


SYSTEMCTL = '''systemctl() {
  echo "systemctl $*" >> "$CALLS"
  case "$1" in
    disable) [[ "$*" == *--now* ]] && CLIENT=inactive; return 0;;
    is-active) [[ "$CLIENT" == active ]]; return;;
    show) echo "${SVC_USER:-aegis}";;
    restart) echo "RESTART $*" >> "$CALLS";;
  esac
  return 0
}
chown() { echo "chown $*" >> "$CALLS"; }
chmod() { echo "chmod $*" >> "$CALLS"; }
'''


class ExplicitActivation(unittest.TestCase):
    def run_activation(self, product, rc, user='aegis', extra=''):
        with tempfile.TemporaryDirectory() as tmp:
            calls = Path(tmp) / 'calls'
            script = '\n'.join([
                'CALLS=%s; CLIENT=active; TEST_EUID=0; SVC_USER=%s; PRODUCT_MODE=%s' % (calls, user, product),
                'AEGIS_WIDE_LIB_DIR=/usr/local/lib/aegis',
                SYSTEMCTL, extra,
                'activate_wide_capture() { echo "activate lib=$AEGIS_WIDE_LIB_DIR mode=$2" >> "$CALLS"; return %d; }' % rc,
                function('stop_client_after_failed_activation'),
                function('activate_explicit_wide_capture').replace('${EUID}', '${TEST_EUID}'),
                'activate_explicit_wide_capture /etc/aegis/client/aegis-client.toml mode-x /usr/local/lib/aegis/helpers',
                'echo "rc=$? client=$CLIENT" >> "$CALLS"', ''])
            done = subprocess.run(['bash', '-c', script], capture_output=True, text=True)
            return (calls.read_text() if calls.exists() else '') + done.stderr

    def test_failed_activation_leaves_no_active_client(self):
        for product in ('full-wide-tun', 'wide-redirect-safe'):
            with self.subTest(product=product):
                out = self.run_activation(product, 1)
                self.assertIn('systemctl disable --now aegis-client.service', out)
                self.assertIn('rc=1 client=inactive', out)

    def test_full_wide_tun_arms_its_guard_from_the_installed_helpers(self):
        self.assertIn('activate lib=/usr/local/lib/aegis/helpers', self.run_activation('full-wide-tun', 0))
        self.assertIn('activate lib=/usr/local/lib/aegis mode', self.run_activation('wide-redirect-safe', 0))
        # The guard admits exactly the helper copy and the privileged ports.
        guard = function('install_legacy_tun_guard_unit')
        self.assertIn('"$setup" == /usr/local/lib/aegis/helpers/setup-wide-linux-redirect.sh', guard)

    def test_success_repairs_config_access_without_restarting_the_client(self):
        out = self.run_activation('wide-redirect-safe', 0)
        self.assertIn('chown root:aegis /etc/aegis/client/aegis-client.toml', out)
        self.assertIn('chmod 0640 /etc/aegis/client/aegis-client.toml', out)
        self.assertNotIn('RESTART', out)
        self.assertNotIn('disable --now', out)
        self.assertIn('rc=0 client=active', out)

    def test_a_failure_after_capture_was_applied_says_so(self):
        # Review r24 Low 2: capture rules, resolver and boot unit stay after a
        # post-capture failure; the message must not claim it never activated.
        out = self.run_activation('wide-redirect-safe', 0, extra='chown() { return 1; }')
        self.assertIn('rc=1 client=inactive', out)
        self.assertIn('wide config ownership repair failed', out)
        self.assertNotIn('did not activate', out)
        self.assertIn('Wide capture was applied and left in place', out)
        out = self.run_activation('wide-redirect-safe', 1)
        self.assertIn('wide capture did not activate', out)
        self.assertNotIn('was applied', out)

    def test_install_flow_uses_the_explicit_activation(self):
        flow = INSTALL[INSTALL.index('    client-wide-redirect|client-wide-tproxy|client-wide-nfqueue-observer|client-ipv6-tun-smoltcp)\n      if ! activate'):]
        flow = flow[:flow.index('      ;;')]
        self.assertIn('activate_explicit_wide_capture "${config_path}" "${OPERATOR_MODE}" "${helper_dir}"', flow)
        self.assertNotIn('restart_systemd_unit_checked', flow)


def optional(name):
    return function(name) if '\n%s() {\n' % name in INSTALL else ''


class InstallerExitDuringActivation(unittest.TestCase):
    """Review r24 Low 1: the explicit flow starts aegis-client before capture
    binds its cgroup/TUN. activate_wide_capture can leave the installer by
    `exit` (require_asset, install_copy_file without --force), set -e or a
    signal; none of these may leave that client running without capture."""

    def flow(self, capture):
        with tempfile.TemporaryDirectory() as tmp:
            calls, temp = Path(tmp) / 'calls', Path(tmp) / 'temp-path'
            temp.write_text('x')
            src, dst = Path(tmp) / 'root-state.sh', Path(tmp) / 'installed-root-state.sh'
            src.write_text('new\n')
            dst.write_text('other\n')
            start = INSTALL.index('  # Do not publish the base unit or reach activation after a required UID policy fails.\n')
            end = INSTALL.index('  if [[ "${AUTO_PROFILE}" == "1" ]]; then\n', start)
            script = '\n'.join([
                'set -euo pipefail',
                'CALLS=%s; CLIENT=inactive; TEST_EUID=0; SVC_USER=aegis' % calls,
                'PRODUCT_MODE=wide-redirect-safe; OPERATOR_MODE=client-wide-redirect; FORCE=0',
                'config_path=/etc/aegis/client/aegis-client.toml; helper_dir=/usr/local/lib/aegis/helpers',
                'bin_path=/usr/local/bin/aegis-client; state_dir=/var/lib/aegis; runtime_events_path=/x',
                'TEMP_PATHS=(%s)' % temp,
                function('cleanup_temp_paths'),
                'trap cleanup_temp_paths EXIT',
                SYSTEMCTL,
                'install_client_service_assets() { :; }',
                'remove_wide_cgroup_rebind_dropin() { :; }',
                'activate_systemd_unit() { CLIENT=active; echo "start $1" >> "$CALLS"; }',
                'require_asset() { :; }', 'install_atomic_write() { :; }',
                function('install_copy_file'),
                'activate_wide_capture() { %s; echo captured >> "$CALLS"; }' % capture.replace('SRC', str(src)).replace('DST', str(dst)),
                optional('explicit_capture_exit_guard'),
                optional('begin_explicit_capture_window'),
                optional('end_explicit_capture_window'),
                'EXPLICIT_CAPTURE_PENDING=0',
                function('stop_client_after_failed_activation'),
                function('activate_explicit_wide_capture').replace('${EUID}', '${TEST_EUID}'),
                'flow() {', INSTALL[start:end], '}',
                'flow', 'echo "flow rc=$? client=$CLIENT" >> "$CALLS"', ''])
            done = subprocess.run(['bash', '-c', script], capture_output=True, text=True)
            return done.returncode, (calls.read_text() if calls.exists() else '') + done.stderr, temp.exists()

    def test_refused_asset_exit_stops_the_started_client(self):
        rc, out, temp = self.flow('install_copy_file SRC DST 0755')
        self.assertNotEqual(rc, 0)
        self.assertIn('Refusing to overwrite existing file without --force', out)
        self.assertNotIn('captured', out)
        self.assertIn('start aegis-client.service', out)
        self.assertIn('systemctl disable --now aegis-client.service', out)
        self.assertIn('installer exited before wide capture was confirmed', out)
        # The regular temporary-path cleanup still runs on that exit.
        self.assertFalse(temp)

    def test_signal_during_activation_stops_the_started_client(self):
        rc, out, temp = self.flow('kill -TERM $$; sleep 2')
        self.assertNotEqual(rc, 0)
        self.assertIn('systemctl disable --now aegis-client.service', out)
        self.assertFalse(temp)

    def test_successful_activation_disarms_the_exit_guard(self):
        rc, out, temp = self.flow('true')
        self.assertEqual(rc, 0, out)
        self.assertIn('flow rc=0 client=active', out)
        self.assertNotIn('disable --now', out)
        self.assertFalse(temp)


class ExplicitConfig(unittest.TestCase):
    def test_every_wide_profile_states_its_ipv6_tun_contract(self):
        activation = function('activate_wide_capture')
        self.assertIn('if [[ "${mode}" != "client-ipv6-tun-smoltcp" ]]; then\n'
                      '    # Every wide profile', activation)
        self.assertIn('set_client_config_ipv6_tun "$cfg" false', activation)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / 'c.toml'
            cfg.write_text('[ingress.wide]\nenabled = true\nlisten = "127.0.0.1:15080"\n')
            subprocess.run(['bash', '-c', function('set_client_config_ipv6_tun') +
                            'set_client_config_ipv6_tun "%s" false' % cfg], check=True)
            self.assertIn('ipv6_tun_carried = false', cfg.read_text())

    def test_wrapper_cgroup_capture_adds_no_relay_ip_exclusion(self):
        activation = function('activate_wide_capture')
        strict = activation.index('elif [[ "$used_wrapper" == 1 ]]; then')
        excludes = activation.index('done < <(relay_excludes_from_config "$cfg")')
        self.assertLess(strict, excludes)


class IdenticalAsset(unittest.TestCase):
    def copy(self, same, force=0):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp) / 'src', Path(tmp) / 'dst'
            src.write_text('helper\n')
            dst.write_text('helper\n' if same else 'other\n')
            os.chmod(dst, 0o755)
            # The rewrite is recorded by the install stub itself: Linux reuses
            # the inode number freed by `rm` for the new copy at once, so an
            # inode comparison misses a real rewrite there (APFS does not).
            installed = Path(tmp) / 'installed'
            script = '\n'.join([
                'FORCE=%d' % force, 'require_asset() { :; }', 'install_atomic_write() { :; }',
                "stat() { python3 -c 'import os,sys; s=os.stat(sys.argv[-1]); print(s.st_uid, oct(s.st_mode & 0o777)[2:])' \"$@\"; }",
                'install() { echo "$@" >> %s; rm -f -- "${@: -1}"; cp -- "${@: -2:1}" "${@: -1}"; chmod 0755 "${@: -1}"; }' % installed,
                function('install_copy_file'),
                'install_copy_file %s %s 0755; echo "rc=$?"' % (src, dst), ''])
            done = subprocess.run(['bash', '-c', script], capture_output=True, text=True)
            self.rewritten = installed.exists() and str(dst) in installed.read_text()
            self.backups = sorted(p.name for p in Path(tmp).iterdir() if '.bak.' in p.name)
            return done.returncode, done.stdout + done.stderr, dst.read_text()

    def test_byte_identical_existing_helper_is_a_noop_and_a_different_one_refuses(self):
        rc, out, text = self.copy(True)
        self.assertEqual((rc, text), (0, 'helper\n'), out)
        self.assertNotIn('Refusing', out)
        self.assertNotIn('Backed up', out)
        # r23k/r23l (native39 method 35): AUTO republishes every asset with
        # FORCE=1 and relies on fresh files; an identical file is still
        # rewritten, and the forced path keeps its backup exactly as before.
        self.assertTrue(self.rewritten)
        rc, out, text = self.copy(True, force=1)
        self.assertEqual((rc, text), (0, 'helper\n'), out)
        self.assertIn('Backed up existing file', out)
        self.assertTrue(self.rewritten)
        self.assertEqual(len(self.backups), 1)
        rc, out, text = self.copy(False)
        self.assertNotEqual(rc, 0)
        self.assertIn('Refusing to overwrite existing file without --force', out)
        self.assertEqual(text, 'other\n')


if __name__ == '__main__':
    unittest.main()
