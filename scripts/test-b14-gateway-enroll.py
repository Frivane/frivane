#!/usr/bin/env python3
"""Inert source controls for the separate v5 gateway enrollment transaction."""

import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

SOURCE = Path(__file__).parent / 'lib/aegis_gateway_enroll.py'
SPEC = importlib.util.spec_from_file_location('aegis_gateway_enroll', SOURCE)
enroll = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(enroll)


REAL_SETTLE = enroll.settle_gateway_units


class GatewayEnrollment(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.patches = [
            mock.patch.object(enroll, 'ROOT', root / 'state'),
            mock.patch.object(enroll, 'JOURNAL', root / 'state' / 'journal.json'),
            mock.patch.object(enroll, 'UPGRADE', root / 'state' / 'upgrade.json'),
            mock.patch.object(enroll, 'ARCHIVES', root / 'recovery'),
            mock.patch.object(enroll, 'BUNDLE', root / 'bundle'),
            mock.patch.object(enroll, 'IDENTITY', root / 'identity'),
            mock.patch.object(enroll, 'CLIENT_CONFIG', root / 'client.toml'),
            mock.patch.object(enroll, 'OUTER_CA', root / 'ca.pem'),
            mock.patch.object(enroll, 'INNER_CA', root / 'inner-ca.pem'),
            mock.patch.object(enroll.gateway, 'CONFIG_PATH', root / 'gateway.json'),
            mock.patch.object(enroll.gateway, 'SIGNED_GATEWAY_PATH', root / 'signed.json'),
            mock.patch.object(enroll.gateway, 'STATE', root / 'gateway-state.json'),
            mock.patch.object(enroll.gateway, 'CLIENT_DROPIN',
                              root / 'units' / 'aegis-client.service.d' / '40-gateway-slice.conf'),
            mock.patch.object(enroll.gateway, 'IDENTITY_DROPIN',
                              root / 'units' / 'aegis-auto-gateway-identity.service.d' /
                              '40-writepath.conf'),
            mock.patch.object(enroll.gateway, 'dedicated_client_baseline'),
            mock.patch.object(enroll.gateway, 'admit_dedicated_host'),
            mock.patch.object(enroll.gateway, 'baseline_client_path',
                              return_value=root / 'base' / 'aegis.toml'),
            mock.patch.object(enroll, 'parent'),
            mock.patch.object(enroll, 'settle_gateway_units'),
            mock.patch.object(enroll.os, 'geteuid', return_value=0),
            mock.patch.object(sys, 'platform', 'linux'),
        ]
        for patch in self.patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.root = root
        self.cfg = {'schema': 2, 'opt_in': True, 'ip_families': ['ipv4'],
                    'lan': [{'interface': 'lan0',
                             'client_cidrs': ['10.20.30.0/24'],
                             'port_scopes': []}],
                    'client_config': str(enroll.CLIENT_CONFIG),
                    'listen_port': 15080}
        self.raw = (json.dumps(self.cfg) + '\n').encode()
        self.bundle = {name: ('public ' + name).encode()
                       for name in enroll.SOURCE_NAMES}
        self.cap = {'schema': 'aegis_lan_gateway_capability_v1',
                    'scope_sha256': enroll.sha(json.dumps(
                        {key: self.cfg[key] for key in
                         ('ip_families', 'lan', 'listen_port')},
                        sort_keys=True, separators=(',', ':'),
                        ensure_ascii=True).encode()),
                    'listen_port': 15080}
        self.inspection = {'profile_sha256': 'a' * 64,
                           'gateway_capability': self.cap}

    def test_enrollment_refuses_legacy_scope_before_issuer_or_identity(self):
        legacy = dict(self.cfg, schema=1)
        with mock.patch.object(enroll, 'read', return_value=json.dumps(legacy).encode()), \
             mock.patch.object(enroll, 'journal') as journal, \
             mock.patch.object(enroll, 'cli') as client:
            with self.assertRaisesRegex(enroll.Refused, 'explicit_scope'):
                enroll.gateway_config(self.root / 'scope.json')
        journal.assert_not_called()
        client.assert_not_called()

    def test_wrong_signed_scope_never_creates_journal_or_identity(self):
        self.inspection['gateway_capability']['scope_sha256'] = 'b' * 64
        with mock.patch.object(enroll, 'gateway_config', return_value=(self.raw, self.cfg)), \
             mock.patch.object(enroll, 'source_bundle', return_value=self.bundle), \
             mock.patch.object(enroll, 'inspect', return_value=self.inspection), \
             mock.patch.object(enroll, 'journal') as journal, \
             mock.patch.object(enroll, 'cli') as client:
            with self.assertRaisesRegex(enroll.Refused, 'signed_scope'):
                enroll.prepare(self.root / 'input', self.root / 'config', 'qa-device')
        journal.assert_not_called()
        client.assert_not_called()
        self.assertFalse(enroll.BUNDLE.exists())

    def test_owned_journal_precedes_first_identity_effect(self):
        events = []
        with mock.patch.object(enroll, 'gateway_config', return_value=(self.raw, self.cfg)), \
             mock.patch.object(enroll, 'source_bundle', return_value=self.bundle), \
             mock.patch.object(enroll, 'inspect', return_value=self.inspection), \
             mock.patch.object(enroll, 'journal',
                               side_effect=lambda row: events.append(('journal', row['status']))), \
             mock.patch.object(enroll, 'write',
                               side_effect=lambda path, raw: events.append(('write', path.name))), \
             mock.patch.object(enroll, 'cli',
                               side_effect=lambda *args: events.append(('cli', args[1])) or b'{}'), \
             mock.patch.object(enroll.gateway, 'ensure_baseline_client',
                               side_effect=lambda cfg, nonce: events.append(('baseline', cfg['client_config']))):
            result = enroll.prepare(self.root / 'input', self.root / 'config', 'qa-device')
        self.assertEqual(result['status'], 'prepared')
        self.assertEqual(events[0], ('journal', 'preparing'))
        self.assertLess(events.index(('journal', 'preparing')),
                        events.index(('baseline', self.cfg['client_config'])))
        self.assertLess(events.index(('journal', 'preparing')),
                        events.index(('cli', 'prepare')))
        self.assertEqual(events[-1], ('journal', 'prepared'))

    def test_abort_preserves_unknown_kernel_owner(self):
        row = {'status': 'prepared'}
        with mock.patch.object(enroll, 'current', return_value=row), \
             mock.patch.object(enroll.gateway, 'table_exists', return_value=True):
            with self.assertRaisesRegex(enroll.Refused, 'optout_first'):
                enroll.abort()

    def test_abort_retires_its_own_baseline_before_the_journal_leaves(self):
        nonce = 'c' * 24
        enroll.ROOT.mkdir(mode=0o700)
        enroll.JOURNAL.write_text('{}')
        seen = []
        with mock.patch.object(enroll, 'current', return_value={'nonce': nonce,
                               'bundle_sha256': {}, 'config_sha256': '0' * 64}), \
             mock.patch.object(enroll.gateway, 'table_exists', return_value=False), \
             mock.patch.object(enroll.gateway, 'retire_baseline_client',
                               side_effect=lambda value: seen.append(
                                   (value, enroll.JOURNAL.exists()))):
            result = enroll.abort()
        self.assertEqual(result['status'], 'archived_closed')
        self.assertEqual(seen, [(nonce, True)])

    def test_only_ready_package_remove_marks_identity_archive_for_restore(self):
        for index, (status, package_remove, marked) in enumerate((
                ('ready', True, True), ('prepared', True, False), ('ready', False, False))):
            with self.subTest(status=status, package_remove=package_remove):
                nonce = str(index) * 24
                enroll.ROOT.mkdir(mode=0o700)
                enroll.JOURNAL.write_text('{}')
                row = {'nonce': nonce, 'status': status,
                       'bundle_sha256': {}, 'config_sha256': '0' * 64}
                with mock.patch.object(enroll, 'current', return_value=row), \
                     mock.patch.object(enroll.gateway, 'table_exists', return_value=False), \
                     mock.patch.object(enroll.gateway, 'retire_baseline_client'):
                    result = enroll.abort(package_remove=package_remove)
                marker = Path(result['archive']) / 'package-remove-identity.json'
                self.assertEqual(marker.exists(), marked)
                if marked:
                    self.assertEqual(json.loads(marker.read_bytes()), {
                        'schema': 'aegis_package_remove_identity_v1', 'nonce': nonce})

    def test_cli_manual_uninstall_never_marks_identity_but_package_remove_does(self):
        device = self.root / 'aegis-client'
        device.write_text('# fixture')
        for index, (action, marked) in enumerate((('uninstall', False), ('package-remove', True))):
            enroll.ROOT.mkdir(mode=0o700)
            enroll.JOURNAL.write_text('{}')
            row = {'nonce': str(index) * 24, 'status': 'ready',
                   'bundle_sha256': {}, 'config_sha256': '0' * 64}
            with self.subTest(action=action), \
                 mock.patch.object(enroll, 'DEVICE', device), \
                 mock.patch.object(sys, 'argv', ['enroll', action]), \
                 mock.patch.object(enroll, 'current', return_value=row), \
                 mock.patch.object(enroll.gateway, 'table_exists', return_value=False), \
                 mock.patch.object(enroll.gateway, 'retire_baseline_client'), \
                 mock.patch('builtins.print'):
                enroll.main()
                archive = enroll.ARCHIVES / ('gateway-enrollment.failed.' + row['nonce'])
                self.assertEqual((archive / 'package-remove-identity.json').exists(), marked)

    def make_retained_root(self):
        # KVM r2h A10: after A08 reboots, A06 authority stops and A09/A10 opt-outs
        # the state directory holds the controller's own retained records.
        enroll.ROOT.mkdir(mode=0o700)
        enroll.JOURNAL.write_text('{}')
        root = enroll.ROOT
        def record(name, body=b'{}'):
            (root / name).write_bytes(body)
            os.chmod(root / name, 0o600)
        def view(tag, journal_name):
            directory = root / ('gateway-b14-private-view.retired.' + tag)
            (directory / 'content').mkdir(parents=True)
            os.chmod(directory, 0o700)
            record(journal_name, json.dumps({
                'schema': 'aegis_b14_private_view_v1', 'status': 'retired',
                'archive': str(directory)}).encode())
        nonce = 'a79cb854717a88db1358403fda4c8c3e'
        view('7d6a7e22448906072b1185c3', 'gateway-b14.private-view.json.retired.7d6a7e22448906072b1185c3')
        view('7d8d799218b3066933e3d0ef',
             'gateway-b14.private-view.json.prior-boot.' + nonce + '.8c1593efb7c2bbd6307c53ae')
        for name in ('gateway-b14.json.prior-boot.' + nonce,
                     'gateway-b14.client-stage.json.prior-boot.' + nonce,
                     'gateway-b14.identity-stage.json.prior-boot.' + nonce,
                     'gateway-b14.boot-recovery.json.retired.' + nonce,
                     'gateway-b14.emergency.json.retired.097e618a2a44f185a2c7099d',
                     'gateway-b14.transaction.json.failed.7a6d802e534605bbf1f9ac55',
                     '.gateway-x4276t1b'):
            record(name)
        return root

    def run_abort(self):
        with mock.patch.object(enroll, 'current', return_value={'nonce': 'c' * 24,
                               'bundle_sha256': {}, 'config_sha256': '0' * 64}), \
             mock.patch.object(enroll, 'read', side_effect=lambda path, _limit: path.read_bytes()), \
             mock.patch.object(enroll, 'RETAINED_OWNER_UID', os.getuid(), create=True), \
             mock.patch.object(enroll.gateway, 'table_exists', return_value=False), \
             mock.patch.object(enroll.gateway, 'retire_baseline_client'):
            return enroll.abort()

    def test_uninstall_archives_retained_controller_records_after_reboots(self):
        root = self.make_retained_root()
        names = sorted(item.name for item in root.iterdir())
        result = self.run_abort()
        self.assertEqual(result['status'], 'archived_closed')
        self.assertFalse(root.exists())
        archived = sorted(item.name for item in Path(result['archive']).iterdir())
        self.assertEqual(names, archived)

    def test_uninstall_still_refuses_a_foreign_or_loose_record(self):
        for name, mode in (('foreign-note', 0o600), ('.gateway-x4276t1b', 0o644),
                           ('gateway-b14.transaction.json.failed.short', 0o600)):
            with self.subTest(name=name):
                self.setUp()
                root = self.make_retained_root()
                (root / name).write_text('keep')
                os.chmod(root / name, mode)
                with self.assertRaises(enroll.Refused):
                    self.run_abort()
                self.assertTrue((root / name).exists())

    def test_uninstall_removes_empty_gateway_dropin_dirs_for_the_package_prerm(self):
        # KVM r2h A10: after enroll-uninstall the package prerm refused
        # ("AEGIS AUTO owner requires typed serial teardown"): the opt-out
        # unit's ConfigurationDirectory= had left an empty
        # /etc/systemd/system/aegis-client.service.d behind.
        self.make_retained_root()
        client_dir = enroll.gateway.CLIENT_DROPIN.parent
        identity_dir = enroll.gateway.IDENTITY_DROPIN.parent
        for directory in (client_dir, identity_dir):
            directory.mkdir(parents=True)
            os.chmod(directory, 0o755)
        own_client = client_dir / enroll.gateway.CLIENT_SANDBOX_TEMP
        own_client.write_bytes(b'partial')
        os.chmod(own_client, 0o600)
        own_identity = identity_dir / enroll.gateway.IDENTITY_DROPIN_TEMP
        own_identity.write_bytes(b'partial')
        os.chmod(own_identity, 0o600)
        foreign_temp = identity_dir / ('.b14-identity-' + 'ab' * 12)
        foreign_temp.write_bytes(b'not our exact name')
        os.chmod(foreign_temp, 0o600)
        (identity_dir / 'other-owner.conf').write_text('[Service]\n')
        self.assertEqual(self.run_abort()['status'], 'archived_closed')
        self.assertFalse(client_dir.exists())
        self.assertFalse(own_identity.exists())
        self.assertTrue(foreign_temp.is_file())
        self.assertTrue((identity_dir / 'other-owner.conf').is_file())

    def test_uninstall_settles_failed_units_and_the_empty_gateway_slice(self):
        # KVM r2h A10: the package prerm then refused on aegisgateway.slice
        # (still active after its last member stopped); a refused apply leaves
        # its oneshot failed, which the prerm also refuses.
        calls = []
        def show(state, **extra):
            values = dict(ActiveState=state, Job='', MainPID='0', ControlPID='0',
                          ControlGroup='', ConsistsOf='')
            values.update(extra)
            return values
        def reset():
            states.clear()
            states.update({unit: show('inactive') for unit in enroll.GATEWAY_UNITS})
            # A timer has only unit state/job, not service PID/cgroup fields.
            states.update({unit: {'ActiveState': 'inactive', 'Job': ''}
                           for unit in enroll.GATEWAY_TIMERS})
            states['aegis-auto-gateway-apply.service'] = show('failed')
            states[enroll.GATEWAY_SLICE] = show(
                'active', ControlGroup='/' + enroll.GATEWAY_SLICE,
                ConsistsOf='aegis-client.service aegis-auto-gateway-sockets.service')
        states = {}
        def systemctl(*args):
            calls.append(args)
            if args[0] == 'show':
                keys = [args[i + 1] for i, part in enumerate(args) if part == '-p']
                return ''.join(f"{key}={states[args[1]][key]}\n" for key in keys)
            if args[0] == 'stop':
                states[args[1]] = show('inactive')
            return ''
        reset()
        with mock.patch.object(enroll, 'systemctl', side_effect=systemctl), \
             mock.patch.object(enroll, 'gateway_slice_cgroup_empty', return_value=True):
            REAL_SETTLE(act=False)
            self.assertEqual([c for c in calls if c[0] != 'show'], [])
            REAL_SETTLE()
        self.assertIn(('reset-failed', 'aegis-auto-gateway-apply.service'), calls)
        self.assertIn(('stop', enroll.GATEWAY_SLICE), calls)
        refusals = (
            ({'aegis-auto-gateway-identity.timer': {'ActiveState': 'active'}},
             True, 'timer_still_active'),
            ({'aegis-auto-gateway-identity.timer': {'Job': '9'}},
             True, 'timer_still_active'),
            ({'aegis-auto-gateway-authority.service': {'ActiveState': 'active', 'MainPID': '42'}},
             True, 'unit_still_active'),
            ({'aegis-auto-gateway-apply.service': {'ControlGroup': '/system.slice/x'}},
             True, 'unit_still_active'),
            ({'aegis-auto-gateway-authority.service': {'Job': '9'}}, True, 'unit_still_active'),
            ({enroll.GATEWAY_SLICE: {'ConsistsOf': 'aegis-client.service foreign.service'}},
             True, 'slice_foreign'),
            ({}, False, 'slice_not_empty'))
        for changes, empty, message in refusals:
            with self.subTest(message=message, changes=changes):
                reset()
                for unit, values in changes.items():
                    states[unit].update(values)
                calls.clear()
                with mock.patch.object(enroll, 'systemctl', side_effect=systemctl), \
                     mock.patch.object(enroll, 'gateway_slice_cgroup_empty', return_value=empty), \
                     self.assertRaisesRegex(enroll.Refused, message):
                    REAL_SETTLE()
                self.assertNotIn(('stop', enroll.GATEWAY_SLICE), calls)

    def test_slice_cgroup_must_be_present_and_provably_empty(self):
        # Review of d667134b (Medium): an absent cgroup.events was read as
        # empty and the slice was stopped. Absent or populated now refuses.
        cgroup = self.root / 'cgroup' / enroll.GATEWAY_SLICE
        with mock.patch.object(enroll, 'GATEWAY_SLICE_CGROUP', cgroup), \
             mock.patch.object(enroll, 'RETAINED_OWNER_UID', os.getuid(), create=True):
            with self.assertRaisesRegex(enroll.Refused, 'slice_cgroup_absent'):
                enroll.gateway_slice_cgroup_empty()
            cgroup.mkdir(parents=True)
            os.chmod(cgroup, 0o755)
            for name, raw in (('cgroup.procs', ''), ('cgroup.threads', ''),
                              ('cgroup.events', 'populated 0\nfrozen 0\n')):
                (cgroup / name).write_text(raw)
            self.assertTrue(enroll.gateway_slice_cgroup_empty())
            (cgroup / 'cgroup.events').write_text('populated 1\nfrozen 0\n')
            self.assertFalse(enroll.gateway_slice_cgroup_empty())
            (cgroup / 'cgroup.events').write_text('populated 0\n')
            (cgroup / 'cgroup.procs').write_text('4242\n')
            self.assertFalse(enroll.gateway_slice_cgroup_empty())
            (cgroup / 'cgroup.procs').unlink()
            with self.assertRaises(FileNotFoundError):
                enroll.gateway_slice_cgroup_empty()

    def test_a_live_gateway_unit_refuses_before_any_rename(self):
        root = self.make_retained_root()
        before = sorted(item.name for item in root.iterdir())
        def settle(*, act=True):
            raise enroll.Refused('gateway_enrollment_unit_still_active')
        with mock.patch.object(enroll, 'settle_gateway_units', side_effect=settle), \
             self.assertRaisesRegex(enroll.Refused, 'unit_still_active'):
            self.run_abort()
        self.assertEqual(sorted(item.name for item in root.iterdir()), before)
        self.assertFalse(enroll.ARCHIVES.exists())

    def test_abort_resume_retires_only_empty_transaction_parent(self):
        nonce = 'a' * 24
        archive = enroll.ARCHIVES / ('gateway-enrollment.failed.' + nonce)
        archive.mkdir(parents=True, mode=0o700)
        enroll.ROOT.mkdir(mode=0o700)
        (archive / enroll.JOURNAL.name).write_text(json.dumps({
            'schema': 'aegis_b14_enrollment_v1', 'nonce': nonce}))
        with mock.patch.object(enroll, 'read', side_effect=lambda path, _limit:
                               path.read_bytes()), \
             mock.patch.object(enroll.gateway, 'table_exists', return_value=False):
            result = enroll.resume_abort(nonce)
        self.assertEqual(result['status'], 'archived_closed')
        self.assertFalse(enroll.ROOT.exists())
        self.assertTrue((archive / enroll.JOURNAL.name).is_file())

    def test_abort_resume_refuses_foreign_parent_member(self):
        nonce = 'b' * 24
        archive = enroll.ARCHIVES / ('gateway-enrollment.failed.' + nonce)
        archive.mkdir(parents=True, mode=0o700)
        enroll.ROOT.mkdir(mode=0o700)
        (enroll.ROOT / 'foreign').write_text('preserve')
        (archive / enroll.JOURNAL.name).write_text(json.dumps({
            'schema': 'aegis_b14_enrollment_v1', 'nonce': nonce}))
        with mock.patch.object(enroll, 'read', side_effect=lambda path, _limit:
                               path.read_bytes()), \
             mock.patch.object(enroll.gateway, 'table_exists', return_value=False):
            with self.assertRaisesRegex(enroll.Refused,
                                        'abort_resume_parent_not_empty'):
                enroll.resume_abort(nonce)
        self.assertTrue((enroll.ROOT / 'foreign').is_file())

    def test_redeem_requires_durable_online_issuance_before_config(self):
        row = {'status': 'prepared', 'source_sha256': enroll.sha(self.raw),
               'bundle_sha256': {name: enroll.sha(raw)
                                 for name, raw in self.bundle.items()},
               'profile_sha256': 'a' * 64, 'device_id': 'qa-device'}
        with mock.patch.object(enroll, 'current', return_value=row), \
             mock.patch.object(enroll, 'gateway_config', return_value=(self.raw, self.cfg)), \
             mock.patch.object(enroll, 'read',
                               side_effect=lambda path, _limit: self.bundle[path.name]), \
             mock.patch.object(enroll, 'inspect', return_value=self.inspection), \
             mock.patch.object(enroll, 'cli', return_value=b'{}'), \
             mock.patch.object(enroll, 'write') as write:
            with self.assertRaisesRegex(enroll.Refused, 'online_issuance_incomplete'):
                enroll.redeem(self.root / 'config', None)
        write.assert_not_called()


if __name__ == '__main__':
    unittest.main()
