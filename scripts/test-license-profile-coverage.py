#!/usr/bin/env python3
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
policy=load('profile_policy',ROOT/'scripts/security/check-license-profiles.py')
notices=load('notices',ROOT/'scripts/generate-third-party-notices.py')


class ShippingCoverage(unittest.TestCase):
    def test_metadata_superset_keeps_normal_build_edges_and_refuses_missing_nodes(self):
        metadata = {
            'workspace_members': ['root'],
            'packages': [{'id': key, 'name': key} for key in ('root', 'normal', 'build', 'dev')],
            'resolve': {'nodes': [
                {'id': 'root', 'deps': [
                    {'pkg': 'normal', 'dep_kinds': [{'kind': None}]},
                    {'pkg': 'build', 'dep_kinds': [{'kind': 'build'}]},
                    {'pkg': 'dev', 'dep_kinds': [{'kind': 'dev'}]},
                ]},
                {'id': 'normal', 'deps': []}, {'id': 'build', 'deps': []},
                {'id': 'dev', 'deps': []},
            ]},
        }
        self.assertEqual({p['id'] for p in notices.normal_build_metadata_packages(metadata, 'root')},
                         {'root', 'normal', 'build'})
        metadata['resolve']['nodes'] = [row for row in metadata['resolve']['nodes']
                                        if row['id'] != 'build']
        with self.assertRaisesRegex(RuntimeError, 'package or resolve node missing'):
            notices.normal_build_metadata_packages(metadata, 'root')

    def test_optional_vp8_and_enrolled_quic_are_checked_on_both_macos_architectures(self):
        rows = policy.profiles(ROOT)
        selected = {(name, target, features) for name, _, target, features in rows
                    if features == 'apple,sfu-media-vp8'}
        self.assertEqual(selected, {
            ('macos-arm64-extension-vp8', 'aarch64-apple-darwin', 'apple,sfu-media-vp8'),
            ('macos-x64-extension-vp8', 'x86_64-apple-darwin', 'apple,sfu-media-vp8'),
        })
        quic = {(name, target, features) for name, _, target, features in rows
                if features == 'apple,sfu-media-vp8,enrolled-quic'}
        self.assertEqual(quic, {
            ('macos-arm64-extension-vp8-quic', 'aarch64-apple-darwin',
             'apple,sfu-media-vp8,enrolled-quic'),
            ('macos-x64-extension-vp8-quic', 'x86_64-apple-darwin',
             'apple,sfu-media-vp8,enrolled-quic'),
        })
        self.assertEqual(len(rows), 29)

    def test_policy_covers_every_actual_notice_graph(self):
        with mock.patch.object(notices,'add_scope')as scope:
            notices.collect_scope_entries()
        expected=[(call.args[1],call.args[2],call.args[3],call.args[5])for call in scope.call_args_list]
        self.assertEqual(policy.profiles(ROOT),expected)
        debian13=[(call.args[1], call.args[4], call.args[5]) for call in scope.call_args_list
                  if str(call.args[1]).endswith('-debian13')]
        self.assertEqual(debian13, [
            ('linux-arm64-debian13', 'aegis-boot-policy', ''),
            ('linux-x64-debian13', 'aegis-boot-policy', ''),
        ])
        alma=[(call.args[1], call.args[4], call.args[5]) for call in scope.call_args_list
              if str(call.args[1]).endswith('-alma98')]
        self.assertEqual(alma, [('linux-x64-alma98', 'aegis-rpm-policy', '')])

    def test_every_profile_is_offline_locked_and_failures_do_not_skip_the_rest(self):
        calls=[]
        def run(argv,**kwargs):
            calls.append(argv);self.assertLessEqual(kwargs['timeout'],180)
            return subprocess.CompletedProcess(argv,4 if len(calls)==2 else 0)
        with tempfile.TemporaryDirectory()as temp:
            rows=policy.check_profiles(ROOT,Path(temp),runner=run)
        self.assertEqual(len(calls),29);self.assertEqual(rows[1]['rc'],4)
        self.assertTrue(all(v['executed']for v in rows))
        for argv in calls:
            self.assertIn('--offline',argv);self.assertIn('--locked',argv)
            self.assertEqual(argv[-4:],['check','licenses','bans','sources'])
            self.assertEqual(argv[argv.index('--config')+1],str(ROOT/'deny.toml'))

    def test_timeout_is_a_failure_and_remaining_profiles_still_execute(self):
        calls=[]
        def run(argv,**kwargs):
            calls.append(argv)
            if len(calls)==1:raise subprocess.TimeoutExpired(argv,kwargs['timeout'])
            return subprocess.CompletedProcess(argv,0)
        with tempfile.TemporaryDirectory()as temp:
            rows=policy.check_profiles(ROOT,Path(temp),runner=run)
        self.assertEqual(rows[0]['rc'],124);self.assertEqual(len(rows),29)
        self.assertEqual(len(calls),29)

    def test_exhausted_batch_deadline_never_counts_unexecuted_profiles_as_pass(self):
        run=mock.Mock()
        with tempfile.TemporaryDirectory()as temp,mock.patch.object(policy.time,'monotonic',side_effect=[0]+[601]*29):
            rows=policy.check_profiles(ROOT,Path(temp),runner=run)
        run.assert_not_called();self.assertEqual(len(rows),29)
        self.assertTrue(all(v['rc']==124 and not v['executed']for v in rows))

    def test_host_build_dep_outside_target_metadata_does_not_change_the_notice(self):
        """cargo tree on Linux lists host build-deps that --filter-platform omits.

        linux-raw-sys 0.4.15 is one of those (bindgen → which → rustix on a
        Linux host, even for a Darwin target). The notice must match the
        filtered metadata on either host.
        """
        package = {
            'id': 'registry+fixture#ordinary@1.0.0',
            'name': 'ordinary',
            'version': '1.0.0',
            'manifest_path': '/tmp/ordinary/Cargo.toml',
            'source': 'registry+https://github.com/rust-lang/crates.io-index',
            'license': 'MIT OR Apache-2.0',
        }
        metadata = json.dumps({
            'packages': [package],
            'workspace_members': ['root'],
            'resolve': {'nodes': []},
        })
        key = ('ordinary', '1.0.0', package['source'])

        host = json.dumps({
            'packages': [
                package,
                {'id': 'root', 'name': 'aegis-network-extension', 'version': '0.0.0',
                 'manifest_path': '/tmp/extension/Cargo.toml', 'source': None,
                 'license': 'MIT OR Apache-2.0'},
                {'id': 'bindgen', 'name': 'bindgen', 'version': '0.68.1',
                 'manifest_path': '/tmp/bindgen/Cargo.toml',
                 'source': 'registry+https://github.com/rust-lang/crates.io-index',
                 'license': 'BSD-3-Clause'},
                {'id': 'linux-raw-sys', 'name': 'linux-raw-sys', 'version': '0.4.15',
                 'manifest_path': '/tmp/linux-raw-sys/Cargo.toml',
                 'source': 'registry+https://github.com/rust-lang/crates.io-index',
                 'license': 'Apache-2.0'},
            ],
            'workspace_members': ['root'],
            'resolve': {'nodes': [
                {'id': 'root', 'deps': [
                    {'pkg': 'bindgen', 'dep_kinds': [{'kind': 'build'}]},
                ]},
                {'id': 'bindgen', 'deps': [
                    {'pkg': 'linux-raw-sys', 'dep_kinds': [{'kind': None}]},
                ]},
                {'id': 'linux-raw-sys', 'deps': []},
                {'id': package['id'], 'deps': []},
            ]},
        })

        def collect(tree):
            def cargo(*args):
                if args[0] != 'metadata':
                    return tree
                if '--filter-platform' in args:
                    return metadata
                return host
            entries = {}
            with mock.patch.object(notices, 'cargo', side_effect=cargo):
                notices.add_scope(
                    entries, 'macos-arm64-extension-vp8', notices.EXTENSION,
                    'aarch64-apple-darwin', 'aegis-network-extension',
                    'apple,sfu-media-vp8')
            return entries

        with_host = collect('ordinary v1.0.0\nlinux-raw-sys v0.4.15\n')
        without_host = collect('ordinary v1.0.0\n')
        self.assertEqual(set(with_host), {key})
        self.assertEqual(with_host.keys(), without_host.keys())

    def test_unexpected_tree_package_missing_from_metadata_is_an_error(self):
        package = {
            'id': 'registry+fixture#ordinary@1.0.0',
            'name': 'ordinary',
            'version': '1.0.0',
            'manifest_path': '/tmp/ordinary/Cargo.toml',
            'source': 'registry+https://github.com/rust-lang/crates.io-index',
            'license': 'MIT OR Apache-2.0',
        }
        metadata = json.dumps({
            'packages': [package],
            'workspace_members': ['root'],
            'resolve': {'nodes': []},
        })

        def cargo(*args):
            return metadata if args[0] == 'metadata' else 'ordinary v1.0.0\nnot-a-host-dep v9.9.9\n'

        entries = {}
        with mock.patch.object(notices, 'cargo', side_effect=cargo):
            with self.assertRaisesRegex(RuntimeError, 'not-a-host-dep'):
                notices.add_scope(
                    entries, 'macos-arm64-extension-vp8', notices.EXTENSION,
                    'aarch64-apple-darwin', 'aegis-network-extension',
                    'apple,sfu-media-vp8')

    def test_normal_edge_missing_from_filtered_metadata_is_an_error(self):
        ordinary = {
            'id': 'ordinary', 'name': 'ordinary', 'version': '1.0.0',
            'manifest_path': '/tmp/ordinary/Cargo.toml',
            'source': 'registry+https://github.com/rust-lang/crates.io-index',
            'license': 'MIT OR Apache-2.0',
        }
        slipped = {
            'id': 'slipped', 'name': 'slipped', 'version': '2.0.0',
            'manifest_path': '/tmp/slipped/Cargo.toml',
            'source': 'registry+https://github.com/rust-lang/crates.io-index',
            'license': 'MIT',
        }
        filtered = json.dumps({
            'packages': [ordinary],
            'workspace_members': ['root'],
            'resolve': {'nodes': []},
        })
        host = json.dumps({
            'packages': [
                ordinary, slipped,
                {'id': 'root', 'name': 'aegis-network-extension', 'version': '0.0.0',
                 'manifest_path': '/tmp/extension/Cargo.toml', 'source': None,
                 'license': 'MIT OR Apache-2.0'},
            ],
            'workspace_members': ['root'],
            'resolve': {'nodes': [
                {'id': 'root', 'deps': [
                    {'pkg': 'slipped', 'dep_kinds': [{'kind': None}]},
                ]},
                {'id': 'slipped', 'deps': []},
                {'id': 'ordinary', 'deps': []},
            ]},
        })

        def cargo(*args):
            if args[0] != 'metadata':
                return 'ordinary v1.0.0\nslipped v2.0.0\n'
            if '--filter-platform' in args:
                return filtered
            return host

        with mock.patch.object(notices, 'cargo', side_effect=cargo):
            with self.assertRaisesRegex(RuntimeError, 'slipped'):
                notices.add_scope(
                    {}, 'macos-arm64-extension-vp8', notices.EXTENSION,
                    'aarch64-apple-darwin', 'aegis-network-extension',
                    'apple,sfu-media-vp8')


if __name__=='__main__':unittest.main()
