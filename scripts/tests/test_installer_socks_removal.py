#!/usr/bin/env python3
"""Removal of an enrolled SOCKS installation whose client has been running.

Root stand finding of 19 November 2026 (Ubuntu 24.04, direct walkthrough): the
uninstaller's purge, apt remove and apt purge all refused a clean socks-only
installation. The running client keeps its carrier memory in
/var/lib/aegis-install/client/carrier-memory, and the SOCKS role proof admitted
a closed roster of three files there. The fixture below is that directory as
the stand recorded it (three 0644 records of 797, 71 and 109 bytes next to a
0700 root directory), with the unit rendered by install.sh's own function.

These are rootless semantic fixtures: ownership is mapped (the test user
stands for root), the package handoff is simulated, and nothing here is a
Linux root qualification of the removal.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
INSTALL = (ROOT / 'install.sh').read_text()
SPEC = importlib.util.spec_from_file_location(
    'socks_removal_coordinator', ROOT / 'scripts/lib/aegis_installer_auto_v2.py')
COORD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COORD)

REAL_STAT, REAL_FSTAT, REAL_LSTAT, REAL_OPEN = os.stat, os.fstat, os.lstat, os.open
OWN_UID, OWN_GID = os.geteuid(), os.getegid()
FOREIGN_UID = FOREIGN_GID = 12345
TEMPLATE = (ROOT / 'packaging/systemd/aegis-client.service').read_text()
# scripts/build-package-root.sh renders the packaged unit with these values.
PACKAGED = (('__AEGIS_CLIENT_ENV_FILE__', '/etc/default/aegis-client'),
            ('__AEGIS_CLIENT_STATE_DIR__', '/var/lib/aegis-client'),
            ('__AEGIS_CLIENT_BIN__', '/usr/local/bin/aegis-client'),
            ('__AEGIS_CLIENT_CONFIG__', '/etc/aegis/client/aegis.toml'),
            ('__AEGIS_CLIENT_RUNTIME_EVENTS_JSONL__', '/var/log/aegis-client/runtime-events.jsonl'))
RECORD = 'ab' * 32
PREFIX = ('AEGIS removal refused: the explicit client is not a proved enrolled '
          'SOCKS installation: ')
SUFFIX = ' did not pass its check. The network was not opened.'
METADATA_CHECK = 'the install metadata directory'
MEMORY_CHECK = 'the client carrier memory directory'
UNITS = {}


def shell_function(name):
    return re.search(r'^' + name + r'\(\) \{\n.*?^\}', INSTALL, re.M | re.S)[0]


def packaged_unit():
    text = TEMPLATE
    for marker, value in PACKAGED:
        text = text.replace(marker, value)
    return text.rstrip('\n') + '\n'


def install_sh_unit(template):
    """The unit install.sh writes for an online device from this template."""
    if template in UNITS:
        return UNITS[template]
    stubs = '''ROOT="$1"; OUT="$2"; SYSTEMD_DIR=/etc/systemd/system; ENV_DIR=/etc/default; DEVICE_ONLINE=1
require_role_dependencies() { :; }
device_install_online_public_bundle() { DEVICE_ONLINE_BUNDLE=/etc/aegis/client/device-bundle; }
require_asset() { [[ -f "$1" ]]; }
install_copy_file() { :; }
install_text_file() {
  [[ "$1" == /etc/systemd/system/aegis-client.service && "$2" == 0644 ]] || return 1
  printf '%s\\n' "$3" > "$OUT"
}
'''
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp)
        (tree / 'packaging/systemd').mkdir(parents=True)
        (tree / 'packaging/env').mkdir()
        (tree / 'packaging/systemd/aegis-client.service').write_text(template)
        (tree / 'packaging/env/aegis-client.env.example').write_text('\n')
        validate = (shell_function('validate_client_unit_template')
                    if 'validate_client_unit_template() {' in INSTALL else '')
        done = subprocess.run(
            ['bash', '-c', stubs + validate + '\n' + shell_function('render_template') + '\n' +
             shell_function('install_client_systemd_asset') +
             '\ninstall_client_systemd_asset /usr/local/bin/aegis-client '
             '/etc/aegis/client/aegis.toml /var/lib/aegis-client '
             '/var/log/aegis-client/runtime-events.jsonl',
             'fixture', str(tree), str(tree / 'unit')], capture_output=True, text=True)
        if done.returncode != 0:
            raise AssertionError('install.sh unit rendering failed: ' + done.stderr)
        UNITS[template] = (tree / 'unit').read_bytes()
    return UNITS[template]


class Reached(Exception):
    """The purge entry went on to the passive package step."""


class StandFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.gids = {OWN_GID, REAL_LSTAT(self.root).st_gid}
        self.foreign = set()
        self.foreign_group = set()
        self.single_link = set()
        self.other_device = set()
        self.unreadable = set()
        self.vanishing = set()
        self.calls = []
        self.tables = b''
        self.on_preflight = None
        self.metadata = self.root / 'var/lib/aegis-install/client'
        self.metadata.mkdir(parents=True)
        os.chmod(self.metadata, 0o700)
        self.put(self.metadata / 'wide-profile.json',
                 b'{"product_mode":"socks-only","udp_policy":"","dns_policy":"","ipv6_policy":"",'
                 b'"leak_risk":"","interface":""}\n', 0o644)
        self.put(self.metadata / 'operator-mode.json',
                 b'{"operator_mode":"client-socks","transport":"","fronted_authority":""}\n', 0o644)
        self.put(self.metadata / 'install-manifest.json', (json.dumps({
            'schema': 'aegis_install_manifest_v1', 'role': 'client',
            'binary_path': '/usr/local/bin/aegis-client',
            'binary_sha256': hashlib.sha256(b'fixture-client').hexdigest(),
            'binary_version': 'fixture', 'version': 'fixture'}, indent=2, sort_keys=True) +
            '\n').encode(), 0o644)
        self.memory = self.metadata / 'carrier-memory'
        self.memory.mkdir()
        os.chmod(self.memory, 0o700)
        self.put(self.memory / 'network-salt', bytes(40), 0o600)
        self.put(self.memory / (RECORD + '.json'), b'{"fixture":"carrier memory"}', 0o600)
        self.put(self.root / 'usr/local/bin/aegis-client', b'fixture-client', 0o755)
        self.config = self.root / 'etc/aegis/client'
        self.put(self.config / 'device-bundle/bundle.json', json.dumps({
            'schema': 'aegis_device_bundle_v3', 'product_mode': 'socks-only',
            'udp': False}).encode(), 0o600)
        self.put(self.config / 'aegis.toml', (
            'mode="relay"\n[ingress]\nprimary="socks5"\n[relay]\n'
            'auth_token=""\nca_cert="/etc/aegis/client/ca.pem"\n[relay.inner_tls]\n'
            'server_ca="/etc/aegis/client/inner-ca.pem"\n'
            'cert="/var/lib/aegis-identity/client/device.pem"\n'
            'key="/var/lib/aegis-identity/client/device.key"\n').encode(), 0o600)
        self.put(self.root / 'usr/lib/systemd/system/aegis-client.service',
                 packaged_unit().encode(), 0o644)
        self.unit = self.root / 'etc/systemd/system/aegis-client.service'
        self.put(self.unit, install_sh_unit(TEMPLATE), 0o644)
        # install.sh leaves this directory empty on a socks-only installation.
        self.dropins = self.unit.with_name('aegis-client.service.d')
        self.dropins.mkdir()
        os.chmod(self.dropins, 0o755)
        for name in ('aegis-device-egress-guard.sh', 'aegis-ubuntu-uninstall.sh'):
            self.put(self.root / 'usr/local/lib/aegis/helpers' / name, b'fixture', 0o755)
        self.put(self.root / 'var/lib/dpkg/info/frivane-client.prerm',
                 b'EXPECTED = json.loads(\'{"files": {}, "package_version": "fixture"}\')\n', 0o755)

    def put(self, path, data, mode):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        os.chmod(path, mode)

    def mapped(self, path):
        path = str(path)
        return Path(path) if path.startswith(str(self.root) + '/') else self.root / path.lstrip('/')

    def rooted(self, info):
        """The test user stands for root; a listed inode has a foreign owner."""
        values = {name: getattr(info, name) for name in dir(info) if name.startswith('st_')}
        if info.st_ino in self.foreign:
            values['st_uid'] = FOREIGN_UID
        elif info.st_uid == OWN_UID:
            values['st_uid'] = 0
        if info.st_ino in self.foreign_group:
            values['st_gid'] = FOREIGN_GID
        elif info.st_gid in self.gids:
            values['st_gid'] = 0
        if info.st_ino in self.other_device:
            values['st_dev'] = info.st_dev + 1
        if info.st_ino in self.single_link:
            values['st_nlink'] = 1  # as btrfs reports a directory
        return types.SimpleNamespace(**values)

    def stat(self, path, *args, **kwargs):
        if path in self.vanishing:
            # The running client renamed or trimmed this file after the listing.
            self.vanishing.discard(path)
            os.unlink(path, dir_fd=kwargs.get('dir_fd'))
        if path in self.unreadable:
            raise PermissionError(path)
        return self.rooted(REAL_STAT(path, *args, **kwargs))

    def read(self, path, maximum, modes=None, leaf_gids=(0,)):
        """bounded_root_bytes on the fixture root: same type, link, size and mode rules."""
        leaf = self.mapped(path)
        info = self.rooted(REAL_LSTAT(leaf))
        if not (stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid in leaf_gids and
                info.st_nlink == 1 and 0 < info.st_size <= maximum and
                (modes is None or stat.S_IMODE(info.st_mode) in modes)):
            raise COORD.Refused()
        return leaf.read_bytes()

    def output(self, argv, **kwargs):
        self.calls.append(list(argv))
        if argv[:3] == ['/usr/sbin/nft', 'list', 'tables']:
            return self.tables
        if argv[-1] == 'package-handoff-preflight':
            if self.on_preflight is not None:
                self.on_preflight()
            return b''
        if argv[-1] == 'package-handoff':
            # What the separately tested explicit_role_package_handoff removes.
            self.unit.unlink()
            # The fake device belongs to the role proof, not shutil's own nofollow check.
            with mock.patch.object(COORD.os, 'stat', REAL_STAT), \
                    mock.patch.object(COORD.os, 'fstat', REAL_FSTAT), \
                    mock.patch.object(COORD.os, 'lstat', REAL_LSTAT):
                shutil.rmtree(self.dropins)
                shutil.rmtree(self.metadata)
            return b'handoff=passive-package\n'
        if argv[0] in ('/usr/sbin/iptables-save', '/usr/sbin/ip6tables-save', '/usr/sbin/ip'):
            return b''
        raise AssertionError(argv)

    def patched(self):
        stack = contextlib.ExitStack()
        for target, name, options in (
                (COORD.sys, 'platform', {'new': 'linux'}),
                (COORD.os, 'geteuid', {'return_value': 0}),
                (COORD.os, 'stat', {'side_effect': self.stat}),
                (COORD.os, 'fstat', {'side_effect': lambda *a, **k: self.rooted(REAL_FSTAT(*a, **k))}),
                (COORD.os, 'lstat', {'side_effect': lambda *a, **k: self.rooted(REAL_LSTAT(*a, **k))}),
                (COORD, 'Path', {'side_effect': self.mapped}),
                (COORD, 'bounded_root_bytes', {'side_effect': self.read}),
                (COORD, '_retire_disarmed_install_dir', {}),
                (COORD, '_passive_removal_journal_kind', {'return_value': None}),
                (COORD, 'call_output', {'side_effect': self.output})):
            stack.enter_context(mock.patch.object(target, name, **options))
        return stack

    def remove(self, entry=None):
        with self.patched():
            (entry or COORD.prepare_package_removal)()

    def removed(self, entry=None):
        try:
            self.remove(entry)
        except COORD.Refused as error:
            self.fail('a clean enrolled SOCKS installation was refused: ' + str(error))
        self.assertFalse(self.unit.exists(), 'the explicit unit was not handed back')
        self.assertFalse(self.metadata.exists(), 'the install metadata was kept')
        actions = [call[-1] for call in self.calls]
        self.assertLess(actions.index('package-handoff-preflight'), actions.index('package-handoff'))

    def refused(self, check, entry=None):
        with self.assertRaises(COORD.Refused) as caught:
            self.remove(entry)
        self.assertEqual(str(caught.exception), PREFIX + check + SUFFIX)
        self.assertFalse([call for call in self.calls if call[-1] == 'package-handoff' or
                          'systemctl' in call[0]], 'a refusal changed the installation')
        self.assertTrue(self.unit.exists() and self.metadata.is_dir())


class CarrierMemoryCause(StandFixture):
    def test_fixture_is_the_recorded_stand_directory(self):
        listing = {item.name: (stat.S_IMODE(REAL_LSTAT(item).st_mode), item.is_dir() or
                               REAL_LSTAT(item).st_size) for item in self.metadata.iterdir()}
        self.assertEqual(listing, {'carrier-memory': (0o700, True),
                                   'operator-mode.json': (0o644, 71),
                                   'wide-profile.json': (0o644, 109),
                                   'install-manifest.json': (0o644, listing['install-manifest.json'][1])})
        self.assertEqual(stat.S_IMODE(REAL_LSTAT(self.metadata).st_mode), 0o700)
        self.assertEqual(list(self.dropins.iterdir()), [])
        self.assertIn(b' --device-online-bundle /etc/aegis/client/device-bundle --config ',
                      self.unit.read_bytes())

    def test_running_client_carrier_memory_does_not_refuse_removal(self):
        """RED before the repair: the closed three-file roster refused this."""
        self.removed()

    def test_in_flight_and_orphaned_temporaries_are_the_clients_own(self):
        self.put(self.memory / '.network-salt.0123456789abcdef.tmp', b'', 0o600)
        self.put(self.memory / ('.' + RECORD + '.fedcba9876543210.tmp'), b'{', 0o600)
        self.removed()

    def test_own_file_that_the_running_client_replaces_during_the_listing(self):
        temporary = '.' + RECORD + '.fedcba9876543210.tmp'
        self.put(self.memory / temporary, b'{', 0o600)
        self.vanishing.add(temporary)
        self.removed()
        self.assertEqual(self.vanishing, set())

    def test_control_installation_whose_client_never_ran_is_removed(self):
        """Passes before the repair too: only the carrier memory made the difference."""
        shutil.rmtree(self.memory)
        self.removed()

    def test_empty_carrier_memory_is_removed(self):
        for item in self.memory.iterdir():
            item.unlink()
        self.removed()

    def test_purge_entry_reaches_the_passive_step_through_the_same_proof(self):
        def entry():
            with mock.patch.object(COORD, 'passive_package_prerm', side_effect=Reached):
                COORD.passive_package_uninstall()
        with self.assertRaises(Reached):
            self.remove(entry)
        self.assertFalse(self.unit.exists() or self.metadata.exists())

    def test_the_three_removal_paths_share_one_entry(self):
        hook = (ROOT / 'scripts/build-split-deb-packages.sh').read_text()
        call = 'coordinator.prepare_package_removal('
        # apt remove and apt purge run the same prerm; it has one teardown call.
        self.assertEqual(hook.count(call), 1)
        self.assertLess(hook.index(call), hook.index('coordinator.passive_package_prerm(EXPECTED)'))
        source = (ROOT / 'scripts/lib/aegis_installer_auto_v2.py').read_text()
        purge = source[source.index('def passive_package_uninstall():'):]
        self.assertLess(purge.index('prepare_package_removal()'), purge.index('passive_package_prerm(payload)'))
        # The definition, then the proof and its repetition just before the
        # handoff in each of the two admitted callers: package removal and the
        # registered SOCKS reinstall. No other caller may exist.
        self.assertEqual(source.count('_explicit_online_socks_role('), 5)
        for name in ('prepare_package_removal', 'prepare_socks_package'):
            start = source.index(f'\ndef {name}(')
            body = source[start:source.index('\ndef ', start + 1)]
            self.assertEqual(body.count('_explicit_online_socks_role('), 2, name)
            # Preflight, repeated proof and handoff, with nothing in between.
            lines = [line.strip() for line in body.splitlines()
                     if line.strip() and not line.strip().startswith('#')]
            repeated = lines.index('need(_explicit_online_socks_role(_nft_tables()))')
            self.assertEqual(lines[repeated - 1], '_preflight_explicit_removal()', name)
            self.assertEqual(lines[repeated + 1], '_handoff_explicit_package()', name)


class ForeignMaterialStillRefuses(StandFixture):
    def test_carrier_memory_on_another_device_refuses_before_handoff(self):
        self.other_device.add(REAL_LSTAT(self.memory).st_ino)
        self.refused(MEMORY_CHECK)

    def test_all_saved_records_and_their_temporaries_are_removed(self):
        # 32 records, one salt, 32 record temporaries and one salt temporary.
        for index in range(32):
            name = f'{index:064x}'
            self.put(self.memory / (name + '.json'), b'{}', 0o600)
            self.put(self.memory / ('.' + name + '.0123456789abcdef.tmp'), b'', 0o600)
        (self.memory / (RECORD + '.json')).unlink()
        self.put(self.memory / '.network-salt.0123456789abcdef.tmp', b'', 0o600)
        self.assertEqual(len(list(self.memory.iterdir())), 66)
        self.removed()

    def test_accumulated_crash_temporaries_do_not_prevent_removal(self):
        # A crash skips store_memory's error cleanup; trim ignores these names.
        # Repeated crashes can leave several temporaries for the same record/salt.
        for count in (65, 130):
            with self.subTest(count=count):
                self.setUp()
                for index in range(count):
                    stem = RECORD if index % 2 else 'network-salt'
                    self.put(self.memory / f'.{stem}.{index:016x}.tmp', b'{', 0o600)
                self.assertEqual(len(list(self.memory.iterdir())), count + 2)
                self.removed()

    def test_online_socks_profile_with_udp_is_removed(self):
        for schema in ('aegis_device_bundle_v3', 'aegis_device_bundle_v4'):
            with self.subTest(schema=schema):
                self.setUp()
                self.put(self.config / 'device-bundle/bundle.json', json.dumps({
                    'schema': schema, 'product_mode': 'socks-only', 'udp': True}).encode(), 0o600)
                self.removed()

    def test_online_socks_profile_requires_a_boolean_udp_field(self):
        for value in (None, 0, 1, 'true', 'false'):
            with self.subTest(udp=value):
                self.put(self.config / 'device-bundle/bundle.json', json.dumps({
                    'schema': 'aegis_device_bundle_v4', 'product_mode': 'socks-only',
                    'udp': value}).encode(), 0o600)
                self.refused('the device profile')

    def test_online_socks_profile_without_udp_refuses_before_handoff(self):
        self.put(self.config / 'device-bundle/bundle.json', json.dumps({
            'schema': 'aegis_device_bundle_v4', 'product_mode': 'socks-only'}).encode(), 0o600)
        self.refused('the device profile')
        self.assertFalse([call for call in self.calls if
                          call[-1] in ('package-handoff-preflight', 'package-handoff') or
                          'systemctl' in call[0]])

    def test_unknown_metadata_member_refuses(self):
        self.put(self.metadata / 'unknown-owner.json', b'{}', 0o644)
        self.refused(METADATA_CHECK)

    def test_metadata_directory_open_to_others_or_foreign_owned_refuses(self):
        for prepare in (lambda: os.chmod(self.metadata, 0o777),
                        lambda: self.foreign.add(REAL_LSTAT(self.metadata).st_ino)):
            with self.subTest(prepare=prepare):
                self.setUp()
                prepare()
                self.refused(METADATA_CHECK)

    def test_metadata_record_with_another_mode_refuses(self):
        os.chmod(self.metadata / 'wide-profile.json', 0o666)
        self.refused('the install metadata records')

    def test_carrier_memory_link_refuses(self):
        outside = self.root / 'outside'
        self.memory.rename(outside)
        self.memory.symlink_to(outside)
        self.refused(MEMORY_CHECK)
        self.assertTrue((outside / 'network-salt').exists())

    def test_carrier_memory_that_is_not_a_directory_refuses(self):
        shutil.rmtree(self.memory)
        self.put(self.memory, b'planted', 0o600)
        self.refused(MEMORY_CHECK)

    def test_fifo_in_place_of_carrier_memory_refuses(self):
        shutil.rmtree(self.memory)
        os.mkfifo(self.memory, 0o700)
        # A held descriptor keeps a wrongly plain open from waiting for a writer.
        self.addCleanup(os.close, os.open(self.memory, os.O_RDWR | os.O_NONBLOCK))
        self.refused(MEMORY_CHECK)

    def test_carrier_memory_is_opened_as_a_directory_without_following_links(self):
        seen = []

        def opened(path, flags, *args, **kwargs):
            seen.append((str(path), flags))
            return REAL_OPEN(path, flags, *args, **kwargs)

        with mock.patch.object(COORD.os, 'open', side_effect=opened):
            self.removed()
        flags = [value for path, value in seen if path == str(self.memory)]
        self.assertTrue(flags, 'the carrier memory directory was never opened')
        for value in flags:
            self.assertTrue(value & os.O_DIRECTORY and value & os.O_NOFOLLOW)

    def test_carrier_memory_directory_with_another_mode_refuses(self):
        for mode in (0o755, 0o750, 0o770, 0o1700):
            with self.subTest(mode=oct(mode)):
                os.chmod(self.memory, mode)
                self.refused(MEMORY_CHECK)

    def test_carrier_memory_directory_with_a_foreign_owner_refuses(self):
        self.foreign.add(REAL_LSTAT(self.memory).st_ino)
        self.refused(MEMORY_CHECK)

    def test_carrier_memory_directory_with_a_foreign_group_refuses(self):
        self.foreign_group.add(REAL_LSTAT(self.memory).st_ino)
        self.refused(MEMORY_CHECK)

    def test_unknown_names_in_carrier_memory_refuse(self):
        for name in ('notes.txt', 'network-salt.bak', 'CD' * 32 + '.json', RECORD[:-1] + '.json',
                     RECORD + '.json.bak', '.' + RECORD + '.tmp', '.network-salt.0123.tmp',
                     RECORD + 'xjson', '.network-saltx0123456789abcdef.tmp',
                     '.network-salt.0123456789abcdefxtmp', '.' + RECORD + 'x0123456789abcdef.tmp',
                     'authorized_keys'):
            with self.subTest(name=name):
                self.setUp()
                self.put(self.memory / name, b'planted', 0o600)
                self.refused(MEMORY_CHECK)

    def test_unknown_name_that_vanishes_during_the_listing_still_refuses(self):
        self.put(self.memory / 'planted', b'x', 0o600)
        self.vanishing.add('planted')
        self.refused(MEMORY_CHECK)
        self.assertEqual(self.vanishing, {'planted'}, 'an unknown name was inspected, not refused by name')

    def test_directory_inside_carrier_memory_refuses(self):
        for name in ('nested', 'cd' * 32 + '.json'):
            for mode in (0o700, 0o600):
                with self.subTest(name=name, mode=oct(mode)):
                    self.setUp()
                    (self.memory / name).mkdir()
                    os.chmod(self.memory / name, mode)
                    self.single_link.add(REAL_LSTAT(self.memory / name).st_ino)
                    self.refused(MEMORY_CHECK)

    def test_link_named_like_a_record_refuses(self):
        target = self.root / 'outside.json'
        self.put(target, b'{}', 0o600)
        (self.memory / ('cd' * 32 + '.json')).symlink_to(target)
        self.refused(MEMORY_CHECK)

    def test_fifo_named_like_a_record_refuses(self):
        os.mkfifo(self.memory / ('cd' * 32 + '.json'), 0o600)
        self.refused(MEMORY_CHECK)

    def test_record_that_cannot_be_inspected_refuses(self):
        self.unreadable.add('network-salt')
        self.refused(MEMORY_CHECK)

    def test_record_with_a_second_link_refuses(self):
        os.link(self.memory / (RECORD + '.json'), self.root / 'second-name')
        self.refused(MEMORY_CHECK)

    def test_record_with_another_mode_refuses(self):
        for name in (RECORD + '.json', 'network-salt'):
            for mode in (0o644, 0o640, 0o700, 0o4600):
                with self.subTest(name=name, mode=oct(mode)):
                    self.setUp()
                    os.chmod(self.memory / name, mode)
                    self.refused(MEMORY_CHECK)

    def test_record_with_a_foreign_owner_refuses(self):
        self.foreign.add(REAL_LSTAT(self.memory / 'network-salt').st_ino)
        self.refused(MEMORY_CHECK)

    def test_record_with_a_foreign_group_refuses(self):
        self.foreign_group.add(REAL_LSTAT(self.memory / 'network-salt').st_ino)
        self.refused(MEMORY_CHECK)

    def test_oversized_record_refuses(self):
        self.put(self.memory / (RECORD + '.json'), bytes(16385), 0o600)
        self.refused(MEMORY_CHECK)

    def test_record_of_the_full_permitted_size_is_the_clients_own(self):
        self.put(self.memory / (RECORD + '.json'), bytes(16384), 0o600)
        self.removed()

    def test_foreign_dropin_differs_from_the_clean_installation(self):
        """Stand #6: unknown drop-in. The clean installation is removed above."""
        self.put(self.dropins / 'foreign.conf', b'[Service]\n', 0o644)
        self.refused('the client unit drop-in directory')
        self.assertEqual((self.dropins / 'foreign.conf').read_bytes(), b'[Service]\n')

    def test_linked_dropin_directory_refuses(self):
        self.dropins.rmdir()
        self.dropins.symlink_to(self.root / 'usr')
        self.refused('the client unit drop-in directory')

    def test_unit_rendered_from_an_already_rendered_template_refuses(self):
        """The retained stand unit must still refuse after template admission is fixed."""
        malformed = packaged_unit().encode() + (
            b'\n[Service]\nType=notify\nNotifyAccess=main\nTimeoutStartSec=180\n'
            b'Restart=on-failure\nRestartSec=30\n')
        self.put(self.unit, malformed, 0o644)
        self.assertNotIn(b'--device-online-bundle', self.unit.read_bytes())
        self.assertIn(b'\nType=notify\n', self.unit.read_bytes())
        self.refused('the client unit')

    def test_every_other_refusal_names_its_check(self):
        cases = (
            ('an automatic or terminal owner',
             lambda: self.put(self.root / 'etc/aegis-auto-terminal-store.json', b'{}', 0o600)),
            ('the install metadata records',
             lambda: (self.metadata / 'install-manifest.json').write_bytes(b'{}\n')),
            ('the device profile',
             lambda: (self.config / 'device-bundle/bundle.json').write_bytes(json.dumps({
                 'schema': 'aegis_device_bundle_v3', 'product_mode': 'full-wide-tun',
                 'udp': True}).encode())),
            ('the client configuration',
             lambda: (self.config / 'aegis.toml').write_bytes(
                 (self.config / 'aegis.toml').read_bytes().replace(b'/device.key', b'/other.key'))),
            ('the client unit',
             lambda: self.unit.write_bytes(self.unit.read_bytes() + b'ExecStartPost=/foreign\n')),
            ('the AEGIS tables, wide rules and tunnel interface',
             lambda: setattr(self, 'tables', b'table inet aegis_unknown_guard\n')))
        for check, prepare in cases:
            with self.subTest(check=check):
                self.setUp()
                prepare()
                self.refused(check)

    def test_material_planted_after_the_first_proof_refuses_before_handoff(self):
        self.on_preflight = lambda: self.put(self.memory / 'planted', b'x', 0o600)
        self.refused(MEMORY_CHECK)
        self.assertIn('package-handoff-preflight', [call[-1] for call in self.calls])

    def test_purge_entry_refuses_foreign_material_and_prints_the_reason(self):
        self.put(self.dropins / 'foreign.conf', b'[Service]\n', 0o644)
        passive = mock.Mock(side_effect=Reached)
        err, out = io.StringIO(), io.StringIO()
        with self.patched(), mock.patch.object(COORD, 'passive_package_prerm', passive), \
                mock.patch.object(COORD, 'recover_retained_identity_before_uninstall', return_value=False), \
                mock.patch.object(COORD, '_uninstall_preflight'), \
                mock.patch.object(COORD, '_uninstall_gateway_preflight'), \
                mock.patch.object(COORD, 'PASSIVE_ABORT_PENDING', self.root / 'absent'), \
                mock.patch.object(COORD, 'uninstall_all', side_effect=COORD.passive_package_uninstall), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            self.assertEqual(COORD.main(['uninstall']), 1)
        passive.assert_not_called()
        lines = err.getvalue().splitlines()
        self.assertEqual(lines[0], PREFIX + 'the client unit drop-in directory' + SUFFIX)
        self.assertRegex(lines[1], r'\AAUTO_V2_HELPER_REFUSED operation=uninstall '
                                   r'phase=passive_package class=refused line=[0-9]+\Z')
        self.assertEqual(len(lines), 2)
        self.assertEqual(out.getvalue(), '{"status":"refused"}\n')
        self.assertTrue(self.unit.exists() and (self.dropins / 'foreign.conf').exists())


if __name__ == '__main__':
    unittest.main()
