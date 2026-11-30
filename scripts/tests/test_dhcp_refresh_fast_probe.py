"""Inert macOS contracts for the read-only DHCP fast path (no Linux access)."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(os.environ.get('DHCP_TEST_SOURCE',
    Path(__file__).resolve().parents[1] / 'aegis-device-egress-guard.sh'))


def load():
    text = SOURCE.read_text()
    body = text.split("<<'PY_DHCP_FAST'\n", 1)[1].split('\nPY_DHCP_FAST', 1)[0]
    namespace = {'__name__': 'fixture'}
    exec(compile(body, str(SOURCE), 'exec'), namespace)
    return namespace


class FastProbeTest(unittest.TestCase):
    def setUp(self):
        self.ns = load()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.parent = os.open(self.temp.name, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.parent)
        self.ns['OWNER'] = os.getuid()
        self.ns['snapshot'] = lambda: 'a' * 64

    def run_probe(self, mode='probe', expected=''):
        with contextlib.redirect_stdout(io.StringIO()):
            return self.ns['run'](self.parent, mode, expected)

    def test_unchanged_skips_full_path(self):
        self.assertTrue(self.run_probe('save', 'a' * 64))
        self.assertTrue(self.run_probe())
        self.assertEqual((Path(self.temp.name) / self.ns['CACHE']).stat().st_mode & 0o777, 0o600)

    def test_change_missing_or_read_error_requires_full_path(self):
        self.assertFalse(self.run_probe())
        self.run_probe('save', 'a' * 64)
        self.ns['snapshot'] = lambda: 'b' * 64
        self.assertFalse(self.run_probe())
        self.assertFalse(self.run_probe('save', 'a' * 64))
        self.ns['snapshot'] = lambda: 'a' * 64
        cache = Path(self.temp.name) / self.ns['CACHE']
        cache.chmod(0o644)
        self.assertFalse(self.run_probe())
        cache.unlink()
        cache.symlink_to('/dev/null')
        self.assertFalse(self.run_probe())

    def test_each_snapshot_failure_requires_full_path(self):
        self.run_probe('save', 'a' * 64)
        def fail():
            raise OSError('synthetic read failure')
        self.ns['snapshot'] = fail
        self.assertFalse(self.run_probe())

    def test_failed_atomic_publication_retains_previous_fingerprint(self):
        self.run_probe('save', 'a' * 64)
        self.ns['snapshot'] = lambda: 'b' * 64
        with patch('os.replace', side_effect=OSError('publication refused')):
            self.assertFalse(self.run_probe('save', 'b' * 64))
        self.assertEqual((Path(self.temp.name) / self.ns['CACHE']).read_text(), 'a' * 64 + '\n')
        self.assertEqual(len(list(Path(self.temp.name).iterdir())), 1)
        self.assertFalse(self.run_probe())

    def test_untrusted_hardlink_and_corrupt_cache_require_full_path(self):
        self.run_probe('save', 'a' * 64)
        cache = Path(self.temp.name) / self.ns['CACHE']
        os.link(cache, Path(self.temp.name) / 'other')
        self.assertFalse(self.run_probe())
        (Path(self.temp.name) / 'other').unlink()
        cache.write_text('truncated')
        self.assertFalse(self.run_probe())

    def test_seed_follows_success_and_authenticates_whole_table(self):
        source = SOURCE.read_text()
        branch = source.split('  refresh-manager-lease-service)\n', 1)[1].split('    ;;', 1)[0]
        self.assertLess(branch.index('    refresh_manager_lease_service\n'), branch.index('dhcp_fast_seed'))
        seed = source.split('dhcp_fast_seed() (\n', 1)[1].split('\n)\n', 1)[0]
        self.assertLess(seed.index('foreign_assessment'), seed.index('dhcp_fast_probe save'))
        self.assertIn('local ACTION=refresh-manager-lease', seed)
        self.assertNotIn('guard_table_shape_present ', seed)
        self.assertIn('|| exit 1', seed)

    def test_seed_refuses_failed_binding_or_semantic_assessment(self):
        seed = SOURCE.read_text().split('dhcp_fast_seed() (\n', 1)[1].split('\n)\n', 1)[0]
        for collect, assess, events in [(0, 0, ['collect', 'assess:refresh-manager-lease', 'save']),
                                        (1, 0, ['collect']),
                                        (0, 1, ['collect', 'assess:refresh-manager-lease'])]:
            with self.subTest(collect=collect, assess=assess):
                script = ('set -euo pipefail\ndhcp_fast_candidate=' + 'a' * 64 + '\n'
                    'collect_v2_bindings() { echo collect; manager_path=manager; return '
                    + str(collect) + '; }\n'
                    'foreign_assessment() { echo "assess:$ACTION" >&2; return '
                    + str(assess) + '; }\n'
                    'dhcp_fast_probe() { echo save; }\n'
                    'dhcp_fast_seed() (\n' + seed + '\n)\n'
                    # Production calls seed in an OR-list: set -e alone is
                    # insufficient to stop a failed intermediate command.
                    'dhcp_fast_seed 2>&1 || true\n')
                result = subprocess.run(['bash', '-c', script], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), events)

    def test_full_failure_never_seeds_and_cache_failure_is_not_fatal(self):
        branch = SOURCE.read_text().split('  refresh-manager-lease-service)\n', 1)[1].split('    ;;', 1)[0]
        for status in (0, 1):
            # Map FD3 to stdout, independently of seed's quiet
            # redirects in the real case branch.
            result = subprocess.run(['bash', '-c',
                'set -euo pipefail\nexec 3>&1\nschema=aegis_device_guard_v2\n'
                'refresh_manager_lease_service() { echo FULL; return ' + str(status) + '; }\n'
                'dhcp_fast_seed() { echo SEED >&3; return 1; }\n' + branch],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, status, result.stderr)
            self.assertEqual(result.stdout.splitlines(), ['FULL'] + ([] if status else ['SEED']))

    def test_dispatch_is_before_preamble_and_only_for_service(self):
        text = SOURCE.read_text()
        dispatch = text.split('# DHCP_FAST_DISPATCH_BEGIN\n', 1)[1].split('# DHCP_FAST_DISPATCH_END', 1)[0]
        self.assertLess(text.index('# DHCP_FAST_DISPATCH_BEGIN'), text.index('aegis_root_state_init || exit 1'))
        for action, hit, full in [('refresh-manager-lease-service', 0, False),
                                  ('refresh-manager-lease-service', 1, True),
                                  ('status', 0, True)]:
            result = subprocess.run(['bash', '-c',
                'set -euo pipefail\nACTION="$1"\n'
                'dhcp_fast_probe() { echo candidate; return "$2"; }\n'
                + dispatch.replace('dhcp_fast_probe probe', f'dhcp_fast_probe probe {hit}')
                + '\necho FULL\n', 'fixture', action], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual('FULL' in result.stdout, full)


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        self.ns = load()
        self.state = b'schema=aegis_device_guard_v2\narmed=1\nmanager=systemd-networkd.service\nuplink=eth0\n'
        self.files = {'device-guard.conf': self.state,
                      'device-guard.conf.manager-binding': b'manager'}
        self.generation = 42
        self.index = 2
        self.fixed = b'boot/source'
        self.identity = (b'ActiveState=active\nNeedDaemonReload=no\n' * 2)
        self.lease = self.link()
        self.address = b'[{"ifindex":2,"ifname":"eth0","addr_info":[]}]'
        self.route = b'[]'
        self.pending = False
        self.fail = False
        self.ns['parent_fd'] = 123
        self.ns['sys'] = SimpleNamespace(argv=['-', self.ns['PARENT'] + '/device-guard.conf', '/helpers'])
        self.ns['os'] = SimpleNamespace(geteuid=lambda: 0, lstat=self.lstat,
            stat=lambda _: SimpleNamespace(st_dev=1, st_ino=3))
        self.ns['socket'] = SimpleNamespace(if_nametoindex=lambda _: self.index)
        self.ns['generation'] = lambda: self.generation
        self.ns['read_fixed'] = lambda _: self.fixed
        self.ns['private_read'] = self.private_read
        self.ns['command'] = self.command

    def private_read(self, _, name, optional=False):
        if name not in self.files and not optional:
            raise FileNotFoundError(name)
        return self.files.get(name)

    @staticmethod
    def link(**changes):
        return json.dumps({'type': 's', 'data': [json.dumps({
            'Index': 2, 'Name': 'eth0', 'Addresses': [], **changes})]}).encode()

    def lstat(self, _):
        if self.pending:
            return SimpleNamespace()
        raise FileNotFoundError()

    def command(self, *args):
        if self.fail:
            raise OSError('read error')
        if args[0].endswith('systemctl'):
            return self.identity
        if args[0].endswith('busctl'):
            return self.lease
        return self.address if 'address' in args else self.route

    def test_every_changed_input_invalidates_fingerprint(self):
        before = self.ns['snapshot']()
        for attribute, changed in [('generation', 43), ('lease', self.link(DHCPServer='192.0.2.1')),
                ('route', b'[{"gateway":"192.0.2.1"}]'), ('fixed', b'new source/boot'),
                ('identity', self.identity + b'InvocationID=new\n'),
                ('address', b'[{"ifindex":2,"ifname":"eth0","addr_info":[{"local":"192.0.2.2"}]}]')]:
            with self.subTest(attribute=attribute):
                old = getattr(self, attribute)
                setattr(self, attribute, changed)
                self.assertNotEqual(before, self.ns['snapshot']())
                setattr(self, attribute, old)
        self.files['device-guard.conf.manager-binding'] = b'new rules'
        self.assertNotEqual(before, self.ns['snapshot']())

    def test_changed_inputs_and_errors_execute_full_dispatch(self):
        dispatch = SOURCE.read_text().split('# DHCP_FAST_DISPATCH_BEGIN\n', 1)[1].split(
            '# DHCP_FAST_DISPATCH_END', 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            self.addCleanup(os.close, parent)
            # Use the real cache implementation with the synthetic live readers.
            self.ns['OWNER'] = os.getuid()
            self.ns['os'].geteuid = os.getuid
            private_read = load()['private_read']
            private_read.__globals__['OWNER'] = os.getuid()
            original = self.ns['private_read']
            self.ns['private_read'] = lambda fd, name, optional=False: (
                private_read(fd, name, optional) if name == self.ns['CACHE']
                else original(fd, name, optional))
            before = self.ns['snapshot']()
            # Publication needs real filesystem calls; the reader fixtures only
            # replace snapshot(), so publish this exact synthetic digest here.
            cache = Path(directory) / self.ns['CACHE']
            cache.write_text(before + '\n')
            cache.chmod(0o600)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(self.ns['run'](parent, 'probe', ''))
            for attribute, changed in [('generation', 43), ('lease', self.link(DHCPServer='192.0.2.1')),
                    ('route', b'[{"gateway":"192.0.2.1"}]'), ('pending', True),
                    ('fail', True), ('identity', b'ActiveState=inactive\n')]:
                with self.subTest(attribute=attribute):
                    old = getattr(self, attribute)
                    setattr(self, attribute, changed)
                    with contextlib.redirect_stdout(io.StringIO()):
                        hit = self.ns['run'](parent, 'probe', '')
                    self.assertFalse(hit)
                    result = subprocess.run(['bash', '-c', 'set -euo pipefail\n'
                        'ACTION=refresh-manager-lease-service\n'
                        'dhcp_fast_probe() { return 1; }\n' + dispatch + '\necho FULL'],
                        capture_output=True, text=True)
                    self.assertEqual((result.returncode, result.stdout), (0, 'FULL\n'))
                    setattr(self, attribute, old)

    def test_invalid_lease_or_route_output_refuses_snapshot(self):
        for attribute, changed in [('lease', b'not JSON'), ('lease', b'{"type":"i","data":2}'),
                                   ('lease', self.link(Name='eth1')), ('route', b'not JSON')]:
            with self.subTest(attribute=attribute, changed=changed):
                old = getattr(self, attribute)
                setattr(self, attribute, changed)
                with self.assertRaises(Exception):
                    self.ns['snapshot']()
                setattr(self, attribute, old)

    def test_pending_intent_created_during_snapshot_refuses(self):
        original = self.command
        def command(*args):
            result = original(*args)
            if 'route' in args:
                self.pending = True
            return result
        self.ns['command'] = command
        with self.assertRaises(ValueError):
            self.ns['snapshot']()

    def test_uncertainty_refuses_snapshot(self):
        for attribute, changed in [('pending', True), ('fail', True), ('index', 3),
                                   ('identity', b'ActiveState=inactive\n')]:
            with self.subTest(attribute=attribute):
                old = getattr(self, attribute)
                setattr(self, attribute, changed)
                with self.assertRaises(Exception):
                    self.ns['snapshot']()
                setattr(self, attribute, old)
        for field, value in [(b'armed=1', b'armed=0'), (b'uplink=eth0', b'uplink=eth1'),
                             (b'systemd-networkd.service', b'NetworkManager.service')]:
            self.files['device-guard.conf'] = self.state.replace(field, value)
            with self.assertRaises(Exception):
                self.ns['snapshot']()
            self.files['device-guard.conf'] = self.state

    def test_each_external_reader_error_refuses_snapshot(self):
        for selector in ('systemctl', 'busctl', 'address', '-4', '-6'):
            with self.subTest(selector=selector):
                def command(*args):
                    if any(selector in part for part in args):
                        raise OSError('synthetic read error')
                    return self.command(*args)
                self.ns['command'] = command
                with self.assertRaises(OSError):
                    self.ns['snapshot']()

    def test_missing_manager_and_changed_optional_binding_refuse_old_fingerprint(self):
        before = self.ns['snapshot']()
        for role in ('client', 'capture'):
            name = 'device-guard.conf.' + role + '-binding'
            self.files[name] = b'absent'
            self.assertNotEqual(before, self.ns['snapshot']())
            del self.files[name]
        del self.files['device-guard.conf.manager-binding']
        with self.assertRaises(FileNotFoundError):
            self.ns['snapshot']()

    def test_generation_race_refuses_snapshot(self):
        values = iter((42, 43))
        self.ns['generation'] = lambda: next(values)
        with self.assertRaises(ValueError):
            self.ns['snapshot']()

    def test_binding_race_refuses_snapshot(self):
        original = self.command
        def command(*args):
            result = original(*args)
            if 'route' in args:
                self.files['device-guard.conf.manager-binding'] = b'replaced'
            return result
        self.ns['command'] = command
        with self.assertRaises(ValueError):
            self.ns['snapshot']()

    def test_only_address_lifetime_countdowns_are_ignored(self):
        self.address = b'[{"ifindex":2,"ifname":"eth0","addr_info":[{"local":"192.0.2.2","valid_life_time":60,"preferred_life_time":30}]}]'
        before = self.ns['snapshot']()
        self.address = self.address.replace(b':60', b':55').replace(b':30', b':25')
        self.assertEqual(before, self.ns['snapshot']())
        self.address = self.address.replace(b'192.0.2.2', b'192.0.2.3')
        self.assertNotEqual(before, self.ns['snapshot']())


class EarlyPrefixTest(unittest.TestCase):
    def test_real_prefix_skips_full_path_on_unchanged_lease(self):
        # Runs on the original source too: RED is a behavioral failure, not
        # merely a missing new Python symbol. No helper/network access occurs.
        prefix = SOURCE.read_text().split('. "${AEGIS_GUARD_DIR}/lib/root-state.sh"', 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / 'guard.sh'
            script.write_text('python3() { echo ' + 'a' * 64 + '; return 0; }\n'
                              + prefix + '\necho FULL\n')
            result = subprocess.run(['bash', str(script), 'refresh-manager-lease-service'],
                                    text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('FULL', result.stdout, 'unchanged lease must bypass full preamble')


if __name__ == '__main__':
    unittest.main()
