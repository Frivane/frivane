#!/usr/bin/env python3
"""r24 matrix: a redirect-safe client restart left the strict capture bound to
the previous service cgroup object (the kernel resolves `-m cgroup --path` at
rule insertion). The client's own relay traffic was then captured: fail-closed,
but nothing was carried until aegis-wide re-applied. The client now re-binds
exactly the applied exemption from inside its new cgroup before it starts."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HELPER = (ROOT / 'scripts/setup-wide-linux-redirect.sh').read_text()
INSTALL = (ROOT / 'install.sh').read_text()
PATH = 'system.slice/aegis-client.service'


def function(text, name):
    start = text.index('\n%s() {\n' % name) + 1
    return text[start:text.index('\n}\n', start) + 3]


def chain(name, *rules):
    return ['-N %s' % name] + ['-A %s %s' % (name, rule) for rule in rules]


# iptables 1.8.10 (nf_tables, Ubuntu 24.04) lists the path quoted; verified in
# a VM (the first real-kernel rebind check refused this listing).
QUOTED = '-m cgroup --path "%s" -j RETURN' % PATH
STRICT = {
    'nat': chain('AEGIS_WIDE_OUTPUT', '-o lo -j RETURN', QUOTED, '-p tcp -j REDIRECT --to-ports 15080'),
    'filter': chain('AEGIS_WIDE_FILTER', '-o lo -j RETURN', QUOTED,
                    '-p udp -j REJECT --reject-with icmp-port-unreachable'),
    'v6': chain('AEGIS_WIDE_V6', '-o lo -j RETURN', QUOTED, '-j REJECT --reject-with icmp6-port-unreachable'),
}


class Rebind(unittest.TestCase):
    def rebind(self, tables, control='self', member='/' + PATH, path=PATH, recorded=''):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            calls = tmp / 'calls'
            proc = tmp / 'proc-cgroup'
            proc.write_text('0::%s\n' % member)
            (tmp / 'cgroup' / path).mkdir(parents=True)
            listing = {}
            for name in ('nat', 'filter', 'v6'):
                rows = ['-P OUTPUT ACCEPT'] + tables.get(name, [])
                listing[name] = tmp / ('list-' + name)
                listing[name].write_text('\n'.join(rows) + '\n')
            body = function(HELPER, 'rebind_service_cgroup')
            body = body.replace('"/proc/$$/cgroup"', '"%s"' % proc).replace('/sys/fs/cgroup/', '%s/cgroup/' % tmp)
            stubs = '\n'.join([
                'CALLS=%s' % calls,
                'systemctl() { case "$*" in *ControlGroup*) echo /%s;; *ControlPID*) %s;; esac; }'
                % (path, 'echo $$' if control == 'self' else 'echo 4242'),
                'stat() { echo cgroup2fs; }',
                'iptables() { [[ "$*" == "-t nat -S" ]] && cat %s || cat %s; }' % (listing['nat'], listing['filter']),
                'ip6tables() { cat %s; }' % listing['v6'],
                'iptables-restore() { echo "iptables-restore $*" >> "$CALLS"; cat >> "$CALLS"; }',
                'ip6tables-restore() { echo "ip6tables-restore $*" >> "$CALLS"; cat >> "$CALLS"; }',
                'CGROUP_MODE=1; EXEMPT_SERVICE=aegis-client.service; EXEMPT_CGROUP=%s' % recorded,
                'OUTPUT_CHAIN=AEGIS_WIDE_OUTPUT; FILTER_CHAIN=AEGIS_WIDE_FILTER; IPV6_FILTER_CHAIN=AEGIS_WIDE_V6',
                function(HELPER, 'valid_cgroup_path'), body])
            done = subprocess.run(['bash', '-c', stubs + '\nrebind_service_cgroup\n'],
                                  capture_output=True, text=True)
            return done.returncode, done.stdout + done.stderr, calls.read_text() if calls.exists() else ''

    def test_no_applied_capture_is_a_noop(self):
        rc, out, calls = self.rebind({})
        self.assertEqual(rc, 0, out)
        self.assertIn('chains=0', out)
        self.assertEqual(calls, '')

    def test_applied_exemptions_are_reinserted_atomically_for_the_new_cgroup(self):
        rc, out, calls = self.rebind(STRICT)
        self.assertEqual(rc, 0, out)
        self.assertIn('chains=3', out)
        rule = '-m cgroup --path %s -j RETURN' % PATH
        for command, table, name in (('iptables-restore', 'nat', 'AEGIS_WIDE_OUTPUT'),
                                     ('iptables-restore', 'filter', 'AEGIS_WIDE_FILTER'),
                                     ('ip6tables-restore', 'filter', 'AEGIS_WIDE_V6')):
            # One transaction per table: delete the stale binding and insert
            # the same rule at the same position, so the chain keeps its exact
            # form (the device-role monitor compares exact forms).
            block = '%s --noflush\n*%s\n-D %s %s\n-I %s 2 %s\nCOMMIT\n' % (command, table, name, rule, name, rule)
            self.assertIn(block, calls)
        self.assertNotIn('REDIRECT', calls)
        self.assertNotIn('REJECT', calls)

    def test_the_rule_keeps_its_position_in_the_chain(self):
        tables = dict(STRICT)
        tables['v6'] = chain('AEGIS_WIDE_V6', '-o lo -j RETURN', '-o aegis-tun0 -j RETURN', QUOTED, '-j REJECT')
        rc, out, calls = self.rebind(tables)
        self.assertEqual(rc, 0, out)
        self.assertIn('-I AEGIS_WIDE_V6 3 -m cgroup', calls)
        self.assertIn('-I AEGIS_WIDE_OUTPUT 2 -m cgroup', calls)

    def test_an_unquoted_listing_is_the_same_exemption(self):
        tables = {name: [row.replace(QUOTED, '-m cgroup --path %s -j RETURN' % PATH) for row in rows]
                  for name, rows in STRICT.items()}
        rc, out, calls = self.rebind(tables)
        self.assertEqual(rc, 0, out)
        self.assertIn('chains=3', out)

    def test_a_path_that_only_starts_like_the_service_is_another_cgroup(self):
        tables = dict(STRICT)
        tables['nat'] = chain('AEGIS_WIDE_OUTPUT', '-o lo -j RETURN',
                              '-m cgroup --path "%s.d" -j RETURN' % PATH)
        rc, out, calls = self.rebind(tables)
        self.assertNotEqual(rc, 0)
        self.assertEqual(calls, '')

    def test_only_the_start_control_process_inside_the_cgroup_rebinds(self):
        for kwargs in ({'control': 'other'}, {'member': '/system.slice/other.service'},
                       {'recorded': 'system.slice/other.service'}):
            with self.subTest(**kwargs):
                rc, out, calls = self.rebind(STRICT, **kwargs)
                self.assertNotEqual(rc, 0)
                self.assertEqual(calls, '')

    def test_another_cgroup_exemption_refuses_before_any_change(self):
        tables = dict(STRICT)
        tables['filter'] = chain('AEGIS_WIDE_FILTER', '-o lo -j RETURN',
                                 '-m cgroup --path "system.slice" -j RETURN', QUOTED)
        rc, out, calls = self.rebind(tables)
        self.assertNotEqual(rc, 0)
        self.assertIn('another cgroup', out)
        self.assertEqual(calls, '')

    def test_a_chain_without_a_cgroup_exemption_is_not_given_one(self):
        tables = {'nat': chain('AEGIS_WIDE_OUTPUT', '-o lo -j RETURN', '-p tcp -j REDIRECT --to-ports 15080')}
        rc, out, calls = self.rebind(tables)
        self.assertEqual(rc, 0, out)
        self.assertEqual(calls, '')

    def test_helper_dispatches_the_rebind_action(self):
        self.assertIn('  rebind-cgroup)\n    rebind_service_cgroup || exit 1\n    ;;', HELPER)
        self.assertIn('"${ACTION}" != "rebind-cgroup"', HELPER)


class ClientDropin(unittest.TestCase):
    def test_dropin_rebinds_in_exec_start_pre_without_restarting_the_client(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = Path(tmp) / 'calls'
            setup = Path(tmp) / 'setup-wide-linux-redirect.sh'
            setup.write_text('#!/bin/bash\n')
            setup.chmod(0o755)
            script = '\n'.join([
                'SYSTEMD_DIR=%s; CALLS=%s' % (tmp, calls),
                'systemctl() { echo "systemctl $*" >> "$CALLS"; }',
                'ensure_dir() { mkdir -p "$1"; }',
                'install_atomic_write() { cat > "$1"; chmod "$2" "$1"; }',
                function(INSTALL, 'install_wide_cgroup_rebind_dropin'),
                function(INSTALL, 'remove_wide_cgroup_rebind_dropin'),
                'install_wide_cgroup_rebind_dropin %s' % setup, ''])
            done = subprocess.run(['bash', '-c', script], capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            dropin = Path(tmp) / 'aegis-client.service.d/28-wide-cgroup-rebind.conf'
            self.assertEqual(dropin.read_text(),
                             '[Service]\nExecStartPre=+/usr/bin/env AEGIS_WIDE_REQUIRE_CGROUP=1 '
                             'AEGIS_WIDE_EXEMPT_SERVICE=aegis-client.service /bin/bash %s rebind-cgroup\n' % setup)
            self.assertEqual(calls.read_text(), 'systemctl daemon-reload\n')
            subprocess.run(['bash', '-c', script.replace('install_wide_cgroup_rebind_dropin %s' % setup,
                                                         'remove_wide_cgroup_rebind_dropin')], check=True)
            self.assertFalse(dropin.exists())

    def test_verified_wrapper_capture_installs_it_and_a_reinstall_removes_it_first(self):
        activation = function(INSTALL, 'activate_wide_capture')
        verified = activation.index('if [[ "${used_wrapper}" == "1" ]]; then\n      touch /run/aegis-wide-confirmed')
        install = activation.index('install_wide_cgroup_rebind_dropin "$persisted"')
        self.assertLess(activation.index('DNS resolution verified under captured-DNS'), verified)
        self.assertLess(verified, install)
        self.assertLess(install, activation.index('install_wide_profile_boot_unit'))
        flow = INSTALL[INSTALL.index('  remove_wide_cgroup_rebind_dropin\n'):]
        self.assertLess(0, flow.index('  activate_systemd_unit "aegis-client.service"\n'))


if __name__ == '__main__':
    unittest.main()
