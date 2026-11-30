#!/usr/bin/env python3
"""What the own-server installer reads about the system and its sudo.

The os-release bodies are the ID/VERSION lines of the real files. The sudo
texts are the exact output of sudo-rs 0.2.13-0ubuntu1.2 (Ubuntu 26.04) and of
sudo 1.9.16p2 (Debian 13). The admitted list itself is Rust
(aegis-provision/src/os_support.rs); the list here only checks that both
sides agree on what the installer reports.
"""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    'own_server_installer', ROOT / 'aegis-provision/installer/install-own-server.py')
INSTALLER = importlib.util.module_from_spec(SPEC)
with mock.patch.dict(os.environ):
    SPEC.loader.exec_module(INSTALLER)

ADMITTED = {('ubuntu', '22.04'), ('ubuntu', '24.04'), ('ubuntu', '26.04'),
            ('debian', '12'), ('debian', '13')}
RELEASES = {
    'resolute': ('PRETTY_NAME="Ubuntu 26.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="26.04"\n'
                 'VERSION="26.04.1 LTS (Resolute Raccoon)"\nVERSION_CODENAME=resolute\n'
                 'ID=ubuntu\nID_LIKE=debian\n', ('ubuntu', '26.04')),
    'trixie': ('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nNAME="Debian GNU/Linux"\n'
               'VERSION_ID="13"\nVERSION="13 (trixie)"\nVERSION_CODENAME=trixie\n'
               'DEBIAN_VERSION_FULL=13.2\nID=debian\n', ('debian', '13')),
}
REFUSED = {
    'questing': 'VERSION_ID="25.10"\nID=ubuntu\nID_LIKE=debian\n',
    'forky': 'VERSION_ID="14"\nID=debian\n',
    'sid': 'PRETTY_NAME="Debian GNU/Linux forky/sid"\nNAME="Debian GNU/Linux"\nVERSION_CODENAME=forky\nID=debian\n',
    'codename only': 'VERSION_CODENAME=trixie\nDEBIAN_VERSION_FULL=13.2\nID=debian\n',
    'forged ID_LIKE': 'ID=mydistro\nID_LIKE="ubuntu debian"\nVERSION_ID="26.04"\n',
    'mint': 'ID=linuxmint\nID_LIKE="ubuntu debian"\nUBUNTU_CODENAME=resolute\nVERSION_ID="26.04"\n',
    'comment': '# ID=debian\n# VERSION_ID="13"\n',
    'no id': 'VERSION_ID="13"\n',
    'empty': '',
}


def read(text):
    with tempfile.TemporaryDirectory(prefix='own-os-release-') as temporary:
        path = Path(temporary) / 'os-release'
        path.write_text(text)
        with mock.patch.object(INSTALLER, 'OS_RELEASE', path):
            return INSTALLER.read_os_release()


def sudo(stderr, code=1, uid=1000):
    seen = {}

    def spawn(argv, **kwargs):
        seen.update(argv=argv, env=kwargs.get('env'))
        return subprocess.CompletedProcess(argv, code, b'', stderr)

    with mock.patch.object(INSTALLER, 'which', lambda name: True), \
            mock.patch.object(INSTALLER.subprocess, 'run', spawn):
        return INSTALLER.sudo_mode(uid), seen


class OsRelease(unittest.TestCase):
    def test_the_new_systems_are_reported_exactly(self):
        for name, (text, expected) in RELEASES.items():
            with self.subTest(name):
                self.assertEqual(read(text), expected)
                self.assertIn(expected, ADMITTED)

    def test_nothing_else_reads_as_an_admitted_system(self):
        for name, text in REFUSED.items():
            with self.subTest(name):
                self.assertNotIn(read(text), ADMITTED)

    def test_the_rust_list_is_this_list(self):
        source = (ROOT / 'aegis-provision/src/os_support.rs').read_text()
        body = source[source.index('const SUPPORTED'):]
        body = body[:body.index('];')]
        pairs = set(re.findall(r'\(\s*"([a-z]+)",\s*"([0-9.]+)"', body))
        self.assertEqual(pairs, ADMITTED)


class SudoMode(unittest.TestCase):
    def test_sudo_rs_that_wants_a_password_is_not_a_user_without_sudo(self):
        mode, _ = sudo(b'sudo: interactive authentication is required\n')
        self.assertEqual(mode, 'needs_password')

    def test_classic_sudo_is_unchanged(self):
        self.assertEqual(sudo(b'sudo: a password is required\n')[0], 'needs_password')
        self.assertEqual(sudo(b'', code=0)[0], 'passwordless')
        self.assertEqual(sudo(b'', uid=0)[0], 'root')

    def test_a_forbidden_user_or_an_unknown_answer_stays_without_sudo(self):
        for text in (b"sudo: I'm sorry nosudo. I'm afraid I can't do that\n",
                     b'sudo: sorry, you must have a tty to run sudo\n',
                     b'sudo: interactive authentication is not possible\n', b''):
            with self.subTest(text):
                self.assertEqual(sudo(text)[0], 'no')

    def test_the_answer_is_read_in_the_c_locale(self):
        _, seen = sudo(b'')
        self.assertEqual(seen['argv'], ['sudo', '-n', 'true'])
        self.assertIsNotNone(seen['env'], 'sudo inherits the session locale')
        self.assertEqual(seen['env'].get('LC_ALL'), 'C')
        self.assertNotIn('LANGUAGE', seen['env'])


def ensure(tools, proven):
    """Run ensure_firewall with a fake host; its result and the apt commands."""
    calls, present = [], set(tools)

    def spawn(argv, **kwargs):
        calls.append(argv)
        if argv[:2] == ['apt-get', 'install']:
            present.add('nft')
        return subprocess.CompletedProcess(argv, 0, b'', b'')

    with mock.patch.object(INSTALLER, 'which', lambda name: name in present), \
            mock.patch.object(INSTALLER, 'progress'), mock.patch.object(INSTALLER, 'emit'), \
            mock.patch.object(INSTALLER.subprocess, 'run', spawn):
        try:
            INSTALLER.ensure_firewall(proven)
        except INSTALLER.Fail as refusal:
            return refusal.code, calls
    return 'installed', calls


class MissingNft(unittest.TestCase):
    """The Debian 13 cloud image has the iptables command, no rules and no nft.

    The signed Rust server asks the kernel (aegis-server own_server/
    host_firewall.rs); this installer never guesses from tools.
    """

    def test_apt_runs_only_with_the_kernels_answer(self):
        for tools in (['iptables', 'apt-get'], ['apt-get']):
            with self.subTest(tools):
                self.assertEqual(ensure(tools, True), ('installed', INSTALLER.apt_argv()))
                self.assertEqual(ensure(tools, False), ('packages_unavailable', []))

    def test_a_firewall_manager_still_stops_before_apt(self):
        for tools in (['ufw'], ['firewall-cmd'], ['iptables', 'ufw'], ['iptables', 'firewall-cmd']):
            with self.subTest(tools):
                self.assertEqual(ensure([*tools, 'apt-get'], True), ('packages_unavailable', []))

    def test_the_command_line_carries_the_answer_exactly(self):
        for argv, proven in ((['i', 'ensure-firewall', 'kernel-empty'], True), (['i', 'ensure-firewall'], False),
                             (['i', 'ensure-firewall', 'kernel-empty', 'x'], False), (['i', 'ensure-firewall', ''], False)):
            with self.subTest(argv), mock.patch.object(INSTALLER, 'hold_run_lock'), \
                    mock.patch.object(INSTALLER, 'ensure_firewall') as called:
                INSTALLER.dispatch('ensure-firewall', argv)
                called.assert_called_once_with(proven)


class BootFile(unittest.TestCase):
    def call(self, code, present=True):
        with tempfile.TemporaryDirectory(prefix='own-boot-') as temporary:
            etc = Path(temporary) / 'aegis-own'
            path = Path(temporary) / 'tmpfiles.d' / 'aegis-own.conf'
            path.parent.mkdir()
            if present:
                path.write_text('anything')
            calls = []

            def spawn(argv, **kwargs):
                calls.append(argv)
                if isinstance(code, BaseException):
                    raise code
                return subprocess.CompletedProcess(argv, code, b'', b'')

            with mock.patch.object(INSTALLER, 'ETC', etc), mock.patch.object(INSTALLER, 'REMOVE_WARNINGS', []) as warnings, \
                    mock.patch.object(INSTALLER.subprocess, 'run', spawn):
                INSTALLER.remove_boot_file()
            return calls, len(warnings), path.exists() or not present

    def test_only_the_signed_server_decides_and_python_never_unlinks(self):
        command = [str(INSTALLER.BIN), 'own-server', 'remove-boot-file']
        self.assertEqual(self.call(0), ([command], 0, True))
        self.assertEqual(self.call(1), ([command], 1, True))
        self.assertEqual(self.call(FileNotFoundError()), ([command], 1, True))
        self.assertEqual(self.call(subprocess.TimeoutExpired(command, 20)), ([command], 1, True))
        self.assertEqual(self.call(0, present=False), ([], 0, True))


class SlowRemoval(unittest.TestCase):
    """`ufw reload` took 27 s on an emulated Ubuntu 26.04 and once passed 30."""

    def test_a_reload_that_does_not_finish_is_a_warning_not_a_half_removed_server(self):
        def spawn(argv, **kwargs):
            raise subprocess.TimeoutExpired(argv, kwargs['timeout'])

        with tempfile.TemporaryDirectory(prefix='own-ufw-') as temporary:
            rules = Path(temporary) / 'user.rules'
            rules.write_text('*filter\n' + INSTALLER.UFW_BEGIN + '\n-A x\n' + INSTALLER.UFW_END + '\nCOMMIT\n')
            with mock.patch.object(INSTALLER, 'UFW_USER_FILES', (rules,)), \
                    mock.patch.object(INSTALLER, 'which', lambda name: True), \
                    mock.patch.object(INSTALLER, 'place_file', lambda path, data, *rest: path.write_bytes(data)), \
                    mock.patch.object(INSTALLER, 'REMOVE_WARNINGS', []) as warnings, \
                    mock.patch.object(INSTALLER.subprocess, 'run', spawn):
                INSTALLER.remove_ufw_service_block()
            self.assertEqual(rules.read_text(), '*filter\nCOMMIT\n')
        self.assertEqual(len(warnings), 1)
        self.assertIn('ufw reload', warnings[0])


class SlowInstallReload(unittest.TestCase):
    """Ubuntu 26.04 with UFW under load: the reload passed 30 s and the install failed."""

    RULES = b'*filter\n### END RULES ###\nCOMMIT\n'

    def apply(self, spawn):
        events = []
        with tempfile.TemporaryDirectory(prefix='own-ufw-') as temporary:
            rules = Path(temporary) / 'user.rules'
            rules.write_bytes(self.RULES)

            def run(argv, **kwargs):
                events.append((list(argv), kwargs.get('timeout'), rules.read_bytes() == self.RULES))
                return spawn(len(events), argv, kwargs)

            with mock.patch.object(INSTALLER, 'UFW_USER_FILES', (rules, Path(temporary) / 'absent')), \
                    mock.patch.object(INSTALLER, 'ETC', Path(temporary)), \
                    mock.patch.object(INSTALLER, 'require_ufw_session_ssh'), \
                    mock.patch.object(INSTALLER, 'retire_overriding_filter'), \
                    mock.patch.object(INSTALLER, 'reload_retired_filter'), \
                    mock.patch.object(INSTALLER, 'install_firewall_unit'), \
                    mock.patch.object(INSTALLER, 'arm'), \
                    mock.patch.object(INSTALLER, 'place_file', lambda path, data, *rest: path.write_bytes(data)), \
                    mock.patch.object(INSTALLER.subprocess, 'run', run):
                error = None
                try:
                    INSTALLER.apply_active_ufw([22, 443, 9445], [22], False)
                except INSTALLER.Fail as failure:
                    error = failure
            return events, error, rules.read_bytes() == self.RULES

    @staticmethod
    def slower_than(seconds):
        def spawn(_count, argv, kwargs):
            if kwargs['timeout'] < seconds:
                raise subprocess.TimeoutExpired(argv, kwargs['timeout'])
            return subprocess.CompletedProcess(argv, 0, b'', b'')
        return spawn

    def test_a_reload_of_a_minute_is_waited_for(self):
        events, error, _ = self.apply(self.slower_than(60))
        self.assertIsNone(error)
        self.assertEqual([event[0] for event in events], [['ufw', 'reload']])

    def test_an_interrupted_reload_is_repeated_with_the_old_rules(self):
        def spawn(count, argv, kwargs):
            if count == 1:
                raise subprocess.TimeoutExpired(argv, kwargs['timeout'])
            return subprocess.CompletedProcess(argv, 0, b'', b'')
        events, error, restored = self.apply(spawn)
        self.assertTrue(error.rollback)
        self.assertTrue(restored)
        # The killed reload may have flushed the live rules: load the old ones again.
        self.assertEqual([(event[0], event[2]) for event in events],
                         [(['ufw', 'reload'], False), (['ufw', 'reload'], True)])

    def test_a_second_failure_keeps_the_first_error(self):
        events, error, restored = self.apply(self.slower_than(10_000))
        self.assertEqual(error.code, 'command_failed')
        self.assertTrue(error.rollback and restored)
        self.assertEqual(len(events), 2)

    def test_every_ufw_reload_shares_one_limit(self):
        source = Path(INSTALLER.__file__).read_text()
        self.assertGreaterEqual(INSTALLER.UFW_RELOAD_TIMEOUT, 60)
        for call in re.findall(r'\["ufw", "reload"\](?!\))[^\n]*timeout=([A-Z0-9_]+)', source):
            self.assertEqual(call, 'UFW_RELOAD_TIMEOUT')


if __name__ == '__main__':
    unittest.main()
