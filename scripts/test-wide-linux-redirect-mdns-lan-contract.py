#!/usr/bin/env python3
"""mDNS keeps its LAN path only behind the verified full-wide guard.

Inert execution of the relocated real capture helper with the exact device
full-wide environment (strict scope, aegis-tun0, UDP carry 15081, IPv6 block).
The submitted iptables/ip6tables argv is evaluated rule by rule for ordinary
application packets. No host firewall, kernel or guard is touched.

The capture helper must only RETURN the two mDNS pairs (203.0.113.228 and
ff02::fb, UDP 5353) before its catch-all rules, and only where an independent
armed guard is verified. The guard alone admits them (lan_access=allow) or
drops them (block); that guard policy is covered by scripts/tests/test_lan_*.
"""
import ipaddress
import os
import re
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

GUARD_STATE = ('schema=aegis_device_guard_v2\narmed=1\nservice=aegis-client.service\n'
               'uplink=eth0\nmanager=systemd-networkd.service\ncapture_interface=aegis-tun0\n'
               'capture_profile=full-wide-tun\nmanagement_address_policy=current_local\n'
               'management_ports=22\ndhcp4=0\ndhcp6=0\ninitramfs_network=absent_verified\n')
GUARD_TABLE = ('{"nftables":[{"chain":{"family":"inet","table":"aegis_device_guard","name":"output",'
               '"type":"filter","hook":"output","policy":"drop"}},{"chain":{"family":"inet",'
               '"table":"aegis_device_guard","name":"forward","type":"filter","hook":"forward",'
               '"policy":"drop"}}]}')
APP_CGROUP = 'user.slice/user-1000.slice/session-1.scope'


def decision(log, chain, proto, daddr, dport, oif='eth0'):
    """First matching terminal verdict of an appended chain for an app packet."""
    for line in log.splitlines():
        t = shlex.split(line)
        if t[3:5] != ['-A', chain]:
            continue
        ok, i = True, 5
        while i < len(t):
            option, value = t[i], t[i + 1]
            i += 2
            if option == '-j':
                if ok:
                    return value
                break
            if option == '-m':
                assert value in {'cgroup', 'addrtype'}, t
            elif option == '-p':
                ok &= proto == value
            elif option == '--dport':
                ok &= dport == int(value)
            elif option == '-o':
                ok &= oif == value
            elif option == '-d':
                ok &= ipaddress.ip_address(daddr) in ipaddress.ip_network(value)
            elif option == '--path':
                ok &= APP_CGROUP == value
            elif option == '--dst-type':
                assert value == 'LOCAL', t
                ok = False  # multicast, link-local and WAN targets are not local
            else:
                raise AssertionError(('unmodelled match', t))
    return 'FALLTHROUGH'


class MdnsLanPath(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='aegis-redirect-mdns-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        scripts = Path(__file__).resolve().parent
        source = (scripts / 'setup-wide-linux-redirect.sh').read_text()
        for prefix in ('/sys/fs/cgroup', '/proc', '/etc', '/var/lib', '/run'):
            source = source.replace(prefix, str(self.root) + prefix)
        self.helper = self.root / 'helper.sh'
        self.helper.write_text(source)
        (self.root / 'lib').mkdir()
        # Trusted metadata I/O is bounded to the fixture; the Rust CLI boundary
        # is tested elsewhere.
        (self.root / 'lib/root-state.sh').write_text(
            'aegis_root_state_init() { :; }\n'
            'aegis_root_validate() { [[ "$1" == "$FIXTURE/"* && "$1" != *"/../"* ]]; }\n'
            'aegis_root_read() { aegis_root_validate "$1" && cat "$1"; }\n'
            'aegis_root_resolver_save() { :; }\naegis_root_resolver_restore() { :; }\n')
        group = self.root / 'sys/fs/cgroup/system.slice/aegis-client.service'
        group.mkdir(parents=True)
        (group / 'cgroup.procs').write_text('321\n')
        (self.root / 'proc/321').mkdir(parents=True)
        (self.root / 'proc/321/cgroup').write_text('0::/system.slice/aegis-client.service\n')
        self.state = self.root / 'var/lib/aegis-install/client/device-guard.conf'
        self.state.parent.mkdir(parents=True)
        bin_dir = self.root / 'bin'
        bin_dir.mkdir()

        def exe(name, body):
            path = bin_dir / name
            path.write_text('#!/bin/bash\nset -eu\n' + body + '\n')
            path.chmod(0o700)
        for name in ('iptables', 'ip6tables'):
            exe(name, 'echo "$(basename "$0") $*" >> "$FIXTURE/log"\n[[ "${3:-}" != -C ]]')
        exe('systemctl', '''case "$*" in
*"-p ActiveState"*) echo active;;
*"-p MainPID"*) echo 321;;
*"-p ControlGroup"*) echo /system.slice/aegis-client.service;;
*) exit 90;; esac''')
        exe('stat', 'case "$*" in\n"-f -c %T "*) echo cgroup2fs;;\n'
            '"-c %i "*) echo 777;;\n*) exec /usr/bin/stat "$@";; esac')
        exe('flock', ':')
        exe('nft', '[[ "$*" == "--json list table inet aegis_device_guard" ]] || exit 91\n'
            "cat \"$FIXTURE/guard-table.json\"")
        (self.root / 'guard-table.json').write_text(GUARD_TABLE)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(('AEGIS_', 'FIXTURE'))}
        # Exactly the persistent device unit (install.sh install_wide_tun_boot_unit
        # "$capture" 15080 0 0 0 1 1 aegis-tun0 15081 '' 1 '' 1 aegis-client.service),
        # without resolver management.
        self.env.update(PATH=str(bin_dir) + os.pathsep + os.environ['PATH'],
                        FIXTURE=str(self.root), AEGIS_WIDE_PORT='15080', AEGIS_EXEMPT_UID='0',
                        AEGIS_WIDE_BLOCK_LEAKS='1', AEGIS_WIDE_BLOCK_UDP='0',
                        AEGIS_WIDE_BLOCK_TCP_DNS='0', AEGIS_WIDE_BLOCK_IPV6='1',
                        AEGIS_ENABLE_DNS_PREVIEW='1', AEGIS_WIDE_MANAGE_RESOLV='0',
                        AEGIS_WIDE_IPV6_TUN_DEV='aegis-tun0', AEGIS_WIDE_UDP_REDIRECT_PORT='15081',
                        AEGIS_WIDE_CAPTURE_ROOT='1', AEGIS_WIDE_REQUIRE_CGROUP='1',
                        AEGIS_WIDE_EXEMPT_SERVICE='aegis-client.service',
                        AEGIS_WIDE_RESOLVER_SNAPSHOT=str(self.root / 'resolver.json'))

    def apply(self, extra=None, lan='allow'):
        self.state.write_text(GUARD_STATE + f'lan_access={lan}\nlan_prefixes=\n')
        Path(str(self.state) + '.lock').write_text('')
        log = self.root / 'log'
        log.write_text('')
        result = subprocess.run(['bash', str(self.helper), 'apply'], env=self.env | (extra or {}),
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        return log.read_text()

    def test_device_full_wide_returns_ipv4_mdns_before_generic_udp_capture(self):
        log = self.apply()
        self.assertEqual(decision(log, 'AEGIS_WIDE_OUTPUT', 'udp', '203.0.113.228', 5353), 'RETURN')

    def test_device_full_wide_returns_ipv6_mdns_before_generic_reject(self):
        log = self.apply()
        self.assertEqual(decision(log, 'AEGIS_WIDE_V6', 'udp', 'ff02::fb', 5353), 'RETURN')

    def test_device_full_wide_returns_nothing_else(self):
        log = self.apply()
        out = 'AEGIS_WIDE_OUTPUT'
        for daddr, port in (('203.0.113.228', 5354), ('203.0.113.228', 53), ('203.0.113.228', 853),
                            ('224.0.0.252', 5353), ('192.168.1.1', 5353), ('192.168.1.1', 53),
                            ('192.168.1.1', 853), ('198.51.100.10', 5353)):
            self.assertEqual(decision(log, out, 'udp', daddr, port), 'REDIRECT', (daddr, port))
        self.assertEqual(decision(log, out, 'tcp', '203.0.113.228', 5353), 'REDIRECT')
        for proto, daddr, port in (('udp', 'ff02::fb', 5354), ('udp', 'ff02::fb', 53),
                                   ('udp', 'ff02::fb', 853), ('tcp', 'ff02::fb', 5353),
                                   ('udp', 'ff02::1', 5353), ('udp', 'ff02::fc', 5353),
                                   ('udp', 'fe80::1', 5353), ('udp', 'fe80::1', 53),
                                   ('tcp', 'fe80::1', 53), ('udp', 'fe80::1', 853),
                                   ('tcp', 'fe80::1', 853), ('udp', 'fd00::1', 5353),
                                   ('udp', '2001:db8::10', 5353)):
            self.assertEqual(decision(log, 'AEGIS_WIDE_V6', proto, daddr, port), 'REJECT',
                             (proto, daddr, port))
        for forbidden in ('fe80::/10', 'ff02::/16', 'ff00::/8', '203.0.113.230/', '--dport 53 -j RETURN',
                          '--dport 853 -j RETURN', '-j ACCEPT'):
            self.assertNotIn(forbidden, log)
        # Terminal catch-alls stay in place after the two returns.
        self.assertIn('iptables -t nat -A AEGIS_WIDE_OUTPUT -p udp -j REDIRECT --to-ports 15081', log)
        self.assertIn('ip6tables -t filter -A AEGIS_WIDE_V6 -j REJECT', log)

    def test_lan_decision_stays_with_the_guard(self):
        # The capture helper renders the same rules for allow and block; only
        # the guard state decides whether the returned mDNS pair leaves.
        def rules(log):
            return re.sub(r'AEGIS_CG_[0-9]+', 'AEGIS_CG_probe', log)
        self.assertEqual(rules(self.apply(lan='allow')), rules(self.apply(lan='block')))

    def test_no_return_without_a_verified_guard(self):
        no_tun = {'AEGIS_WIDE_IPV6_TUN_DEV': ''}
        for label, extra in (
            ('strict-no-tun-carry', no_tun),
            ('strict-no-tun-udp-block', no_tun | {'AEGIS_WIDE_UDP_REDIRECT_PORT': '',
                                                  'AEGIS_WIDE_BLOCK_UDP': '1'}),
            ('compatibility-tun', {'AEGIS_WIDE_PROTECTION_SCOPE': 'compatibility'}),
        ):
            with self.subTest(label):
                log = self.apply(extra)
                self.assertNotIn('5353 -j RETURN', log)
                self.assertEqual(decision(log, 'AEGIS_WIDE_V6', 'udp', 'ff02::fb', 5353), 'REJECT')
                if label != 'strict-no-tun-udp-block':
                    self.assertEqual(decision(log, 'AEGIS_WIDE_OUTPUT', 'udp', '203.0.113.228', 5353),
                                     'REDIRECT')


if __name__ == '__main__':
    unittest.main()
