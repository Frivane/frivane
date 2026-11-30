#!/usr/bin/env python3
"""Inert execution of the relocated real helper; no host firewall changes."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class Admission(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='aegis-redirect-admission-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        scripts = Path(__file__).resolve().parent
        source = Path(os.environ.get('AEGIS_REDIRECT_HELPER_SOURCE', scripts / 'setup-wide-linux-redirect.sh')).read_text()
        for prefix in ('/sys/fs/cgroup', '/proc', '/etc', '/var/lib'):
            source = source.replace(prefix, str(self.root) + prefix)
        self.helper = self.root / 'helper.sh'
        self.helper.write_text(source)
        (self.root / 'lib').mkdir()
        shutil.copy(scripts / 'lib/root-state.sh', self.root / 'lib/root-state.sh')
        group = self.root / 'sys/fs/cgroup/system.slice/aegis-client.service'
        group.mkdir(parents=True)
        (group / 'cgroup.procs').write_text('321\n')
        proc = self.root / 'proc/321'
        proc.mkdir(parents=True)
        (proc / 'cgroup').write_text('0::/system.slice/aegis-client.service\n')
        bin_dir = self.root / 'bin'
        bin_dir.mkdir()
        def exe(name, body):
            path = bin_dir / name
            path.write_text('#!/bin/bash\nset -eu\n' + body + '\n')
            path.chmod(0o700)
        for name in ('iptables', 'ip6tables'):
            exe(name, 'echo "$(basename "$0") $*" >> "$FIXTURE/log"\n'
                '[[ "${3:-}" != -C ]]')
        exe('systemctl', '''case "$*" in
*"-p ActiveState"*) echo "${FIXTURE_ACTIVE:-active}";;
*"-p MainPID"*) echo 321;;
*"-p ControlGroup"*) echo /system.slice/aegis-client.service;;
*) exit 90;; esac''')
        exe('stat', 'case "$*" in\n"-f -c %T "*) echo cgroup2fs;;\n'
            '"-c %i "*) echo 777;;\n*) exec /usr/bin/stat "$@";; esac')
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(('AEGIS_', 'FIXTURE_'))}
        self.env.update(PATH=str(bin_dir) + os.pathsep + os.environ['PATH'],
                        FIXTURE=str(self.root), AEGIS_ROOT_STATE_CLIENT='/usr/bin/true',
                        AEGIS_WIDE_REQUIRE_CGROUP='1',
                        AEGIS_WIDE_EXEMPT_SERVICE='aegis-client.service',
                        AEGIS_WIDE_RESOLVER_SNAPSHOT=str(self.root / 'resolver.json'))

    def run_helper(self, extra=None, action='apply'):
        log = self.root / 'log'
        log.write_text('')
        result = subprocess.run(['bash', str(self.helper), action],
                                env=self.env | (extra or {}), capture_output=True,
                                text=True, timeout=10)
        return result, log.read_text()

    def test_strict_live_owner_and_management_reply_with_terminal_denials(self):
        result, log = self.run_helper()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('-m cgroup --path system.slice/aegis-client.service -j RETURN', log)
        self.assertIn('--ctdir REPLY --ctorigdstport 22 --ctstate ESTABLISHED', log)
        self.assertIn('-A AEGIS_WIDE_FILTER -j DROP', log)
        self.assertIn('ip6tables -t filter -A AEGIS_WIDE_V6 -j REJECT', log)
        self.assertIn('iptables -t filter -I OUTPUT 1 -j AEGIS_WIDE_FILTER', log)

    def test_strict_udp_carry_preserves_native_udp_denial(self):
        result, log = self.run_helper({'AEGIS_WIDE_UDP_REDIRECT_PORT': '15081',
                                       'AEGIS_WIDE_BLOCK_UDP': '0'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('-p udp -j REDIRECT --to-ports 15081', log)
        self.assertNotIn('-A AEGIS_WIDE_FILTER -p udp -j RETURN', log)
        self.assertIn('-A AEGIS_WIDE_FILTER -j DROP', log)

    def test_invalid_scope_and_dead_service_never_reach_active_chains(self):
        for extra in ({'AEGIS_WIDE_PROTECTION_SCOPE': 'full-ish'},
                      {'FIXTURE_ACTIVE': 'inactive'}):
            result, log = self.run_helper(extra)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(log, '')

    def test_unsafe_full_wide_combinations_refuse_before_any_firewall_commands(self):
        for extra in (
            {'AEGIS_WIDE_BLOCK_LEAKS': '0'},
            {'AEGIS_WIDE_BLOCK_UDP': '0'},
            {'AEGIS_WIDE_BLOCK_UDP': '0', 'AEGIS_WIDE_UDP_REDIRECT_PORT': '0'},
            {'AEGIS_WIDE_BLOCK_UDP': '0', 'AEGIS_WIDE_UDP_REDIRECT_PORT': '65536'},
            {'AEGIS_WIDE_BLOCK_IPV6': '0'},
            {'AEGIS_WIDE_IPV6_TUN_DEV': 'aegis-tun0'},
            {'AEGIS_WIDE_REQUIRE_CGROUP': '0', 'AEGIS_WIDE_EXEMPT_SERVICE': '',
             'AEGIS_DIRECT_SOCKET_MARK': '44641'},
            {'AEGIS_WIDE_REQUIRE_CGROUP': '0', 'AEGIS_WIDE_EXEMPT_SERVICE': '',
             'AEGIS_WIDE_RELAY_EXCLUDE_IPS': '203.0.113.9'},
            {'AEGIS_WIDE_REQUIRE_CGROUP': '0', 'AEGIS_WIDE_EXEMPT_SERVICE': '',
             'AEGIS_EXEMPT_UID': '4242'},
            {'AEGIS_WIDE_EXEMPT_SERVICE': '',
             'AEGIS_WIDE_EXEMPT_CGROUP': 'system.slice/aegis-client.service'},
        ):
            for action in ('preflight', 'apply'):
                with self.subTest(extra=extra, action=action):
                    result, log = self.run_helper(extra, action)
                    self.assertNotEqual(result.returncode, 0, (extra, log))
                    self.assertIn('strict', result.stderr)
                    self.assertEqual(log, '')

    def test_compatibility_requires_explicit_non_full_wide_scope(self):
        result, log = self.run_helper({'AEGIS_WIDE_PROTECTION_SCOPE': 'compatibility',
                                      'AEGIS_WIDE_REQUIRE_CGROUP': '0',
                                      'AEGIS_WIDE_EXEMPT_SERVICE': '',
                                      'AEGIS_EXEMPT_UID': '4242',
                                      'AEGIS_WIDE_BLOCK_UDP': '0'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('NOT full-wide', result.stderr)
        self.assertIn('--uid-owner 4242', log)

    def test_teardown_survives_unsafe_flags_and_dead_service(self):
        result, log = self.run_helper({'AEGIS_WIDE_BLOCK_LEAKS': '0',
                                      'AEGIS_WIDE_BLOCK_UDP': '0',
                                      'AEGIS_WIDE_IPV6_TUN_DEV': 'aegis-tun0',
                                      'FIXTURE_ACTIVE': 'inactive'}, 'teardown')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('-D OUTPUT -p tcp -j AEGIS_WIDE_OUTPUT', log)


if __name__ == '__main__':
    unittest.main()
