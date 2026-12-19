#!/usr/bin/env python3
"""Offline units of the DEB artifact SBOM and advisory reachability reports.

Neither Cargo nor dpkg runs: fixtures stand in for their output.
"""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


sbom = load('deb_sbom', 'generate-deb-artifact-sbom.py')
reach = load('reachability', 'report-advisory-reachability.py')


def tar_bytes(*members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w') as archive:
        for info, data in members:
            archive.addfile(info, io.BytesIO(data) if data is not None else None)
    return buffer.getvalue()


def member(name, data=b'', kind=tarfile.REGTYPE, link=''):
    info = tarfile.TarInfo(name); info.type = kind; info.linkname = link
    info.size = len(data) if kind == tarfile.REGTYPE else 0
    return info, data if kind == tarfile.REGTYPE else None


def tiny_elf(machine=62):
    """ELF64 LE with PT_INTERP, PT_LOAD, PT_DYNAMIC (DT_NEEDED) and a GNU build-id."""
    interp = b'/lib64/ld-linux-x86-64.so.2\0'
    strtab = b'\0libc.so.6\0libgcc_s.so.1\0'
    note = struct.pack('<III', 4, 4, 3) + b'GNU\0' + bytes.fromhex('deadbeef')
    phnum, base = 4, 64 + 4 * 56
    interp_off = base; str_off = interp_off + len(interp); note_off = str_off + len(strtab)
    dyn_off = note_off + len(note)
    dynamic = struct.pack('<qQqQqQqQ', 5, 0x1000 + str_off, 1, 1, 1, 11, 0, 0)
    size = dyn_off + len(dynamic)
    header = b'\x7fELF' + bytes([2, 1, 1]) + bytes(9)
    header += struct.pack('<HHIQQQIHHHHHH', 3, machine, 1, 0, 64, 0, 0, 64, 56, phnum, 64, 0, 0)
    phdrs = struct.pack('<IIQQQQQQ', 3, 4, interp_off, 0x1000 + interp_off, 0, len(interp), len(interp), 1)
    phdrs += struct.pack('<IIQQQQQQ', 1, 5, 0, 0x1000, 0, size, size, 0x1000)
    phdrs += struct.pack('<IIQQQQQQ', 2, 6, dyn_off, 0x1000 + dyn_off, 0, len(dynamic), len(dynamic), 8)
    phdrs += struct.pack('<IIQQQQQQ', 4, 4, note_off, 0x1000 + note_off, 0, len(note), len(note), 4)
    tail = b'/rustc/' + b'a' * 40 + b'/library/core'
    return header + phdrs + interp + strtab + note + dynamic + tail


class DebSbom(unittest.TestCase):
    def test_export_tree_hash_equals_git_tree_object(self):
        if not shutil.which('git'):
            self.skipTest('git missing')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'dir' / 'sub').mkdir(parents=True)
            (root / 'a.txt').write_bytes(b'alpha\n')
            (root / 'dir' / 'run.sh').write_bytes(b'#!/bin/sh\n'); os.chmod(root / 'dir' / 'run.sh', 0o755)
            (root / 'dir' / 'sub' / 'z').write_bytes(b'')
            (root / 'dir-x').write_bytes(b'name sorts after dir/\n')
            (root / 'link').symlink_to('a.txt')
            git = ['git', '-c', 'user.name=t', '-c', 'user.email=t@t', '-C', str(root)]
            subprocess.run(git + ['init', '-q'], check=True)
            subprocess.run(git + ['add', '-A'], check=True)
            expected = subprocess.run(git + ['write-tree'], check=True, capture_output=True,
                                      text=True).stdout.strip()
            shutil.rmtree(root / '.git')
            self.assertEqual(sbom.git_tree_hash(root), expected)
            (root / 'extra').write_bytes(b'not committed\n')
            self.assertNotEqual(sbom.git_tree_hash(root), expected)

    def test_a_file_hidden_from_git_status_refuses(self):
        if not shutil.which('git'):
            self.skipTest('git missing')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'Cargo.lock').write_bytes(b'version = 4\n')
            git = ['git', '-c', 'user.name=t', '-c', 'user.email=t@t', '-C', str(root)]
            for arguments in (['init', '-q'], ['add', '-A'], ['commit', '-qm', 'x']):
                subprocess.run(git + arguments, check=True)
            commit, tree = subprocess.run(git + ['rev-parse', 'HEAD', 'HEAD^{tree}'], check=True,
                                          capture_output=True, text=True).stdout.split()
            args = argparse.Namespace(source_root=root, source_commit=commit, source_tree=tree)
            for flag in ('skip-worktree', 'assume-unchanged'):
                subprocess.run(git + ['update-index', '--' + flag, 'Cargo.lock'], check=True)
                (root / 'Cargo.lock').write_bytes(b'version = 4\n# changed\n')
                with self.assertRaisesRegex(sbom.Refusal, 'hides a file from git status'):
                    sbom.bind_source(args, sbom.Commands(root, root))
                (root / 'Cargo.lock').write_bytes(b'version = 4\n')
                subprocess.run(git + ['update-index', '--no-' + flag, 'Cargo.lock'], check=True)

    def test_package_tar_members_are_read_in_memory_and_unsafe_ones_refuse(self):
        rows = sbom.read_tar(tar_bytes(member('./'), member('./usr/bin/x', b'data'),
                                       member('./usr/bin/y', kind=tarfile.SYMTYPE, link='x')), 'payload')
        self.assertEqual(rows['usr/bin/x']['sha256'], sbom.sha256(b'data'))
        self.assertEqual(rows['usr/bin/y'], {**rows['usr/bin/y'], 'type': 'symlink', 'target': 'x'})
        for bad in (member('./../escape', b'x'), member('/abs', b'x'),
                    member('./dev', kind=tarfile.CHRTYPE)):
            with self.subTest(name=bad[0].name), self.assertRaises(sbom.Refusal):
                sbom.read_tar(tar_bytes(bad), 'payload')
        with self.assertRaises(sbom.Refusal):
            sbom.read_tar(tar_bytes(member('./a', b'1'), member('./a', b'2')), 'payload')

    def test_static_elf_facts(self):
        facts = sbom.parse_elf(tiny_elf())
        self.assertEqual(facts['machine'], 62)
        self.assertEqual(facts['interpreter'], '/lib64/ld-linux-x86-64.so.2')
        self.assertEqual(facts['needed'], ['libc.so.6', 'libgcc_s.so.1'])
        self.assertEqual(facts['build_id'], 'deadbeef')
        self.assertEqual(facts['rustc_commits'], ['a' * 40])
        with self.assertRaises(sbom.Refusal):
            sbom.parse_elf(b'MZ' + bytes(100))

    def test_cargo_tree_depth_output_becomes_edges_and_unknown_sources_refuse(self):
        class Fake:
            def __init__(self, text): self.text = text; self.argv = None
            def run(self, argv, timeout, keep=None): self.argv = argv; return self.text
        profile = {'package': 'root', 'no_default_features': True, 'features': 'a,b'}
        fake = Fake('0root v1.0.0 (/src/root)\n1dep v2.0.0\n2leaf v3.0.0\n1macro v4.0.0 (proc-macro)\n'
                    '2leaf v3.0.0 (*)\n')
        nodes, edges = sbom.crate_graph(fake, Path('/src'), profile, 'x86_64-unknown-linux-gnu',
                                        'normal,build', 'log')
        for flag in ('--locked', '--offline', '--no-default-features'):
            self.assertIn(flag, fake.argv)
        self.assertEqual(fake.argv[fake.argv.index('-e') + 1], 'normal,build')
        root, dep, leaf, macro = (('root', '1.0.0', '/src/root'), ('dep', '2.0.0', None),
                                  ('leaf', '3.0.0', None), ('macro', '4.0.0', None))
        self.assertEqual(edges, {(root, dep), (dep, leaf), (root, macro), (macro, leaf)})
        self.assertTrue(nodes[macro]['proc_macro'])
        with self.assertRaises(sbom.Refusal):
            sbom.crate_graph(Fake('0root v1.0.0\n1git v1.0.0 (https://example.invalid#abc)\n'),
                             Path('/src'), profile, 't', 'normal', 'log')
        with self.assertRaises(sbom.Refusal):
            sbom.crate_graph(Fake('0root v1.0.0\n2deep v1.0.0\n'), Path('/src'), profile, 't',
                             'normal', 'log')

    def test_legacy_cargo_slash_license_is_or_and_others_stay(self):
        self.assertEqual(sbom.normalize_license('MIT/Apache-2.0'), 'MIT OR Apache-2.0')
        for kept in ('MIT OR Apache-2.0', 'Apache-2.0 WITH LLVM-exception', None, 'A/B (C)'):
            self.assertEqual(sbom.normalize_license(kept), kept)


ROOT = HERE.parents[1]
CLIENT = 'usr/local/bin/aegis-client'
DEBIAN13 = 'usr/local/bin/aegis-debian13'
RUNTIME_TREE = '0aegis-client v0.3.55 (/src/aegis-client)\n1dep v1.0.0\n2shared v1.0.0\n'
INVENTORY_TREE = ('0aegis-client v0.3.55 (/src/aegis-client)\n1dep v1.0.0\n2shared v1.0.0\n'
                  '1derive v1.0.0 (proc-macro)\n2parser v1.0.0\n2shared v1.0.0 (*)\n'
                  '1cc v1.0.0\n')


class FakeCommands:
    """dpkg-deb and Cargo stand-ins; nothing is executed."""
    def __init__(self, files, package='frivane-client', runtime=RUNTIME_TREE, inventory=None):
        self.files, self.package, self.runtime, self.rows, self.trees = files, package, runtime, [], []
        self.inventory = INVENTORY_TREE if inventory is None else inventory
        self.control = {'md5sums': ''.join(f'{hashlib.md5(data).hexdigest()}  {path}\n'
                                           for path, (kind, data, _) in files.items()
                                           if kind == tarfile.REGTYPE).encode(),
                        'postinst': b'#!/bin/sh\nexit 99\n'}

    def run(self, argv, timeout, *, text=True, keep=None, **_):
        argv = [str(item) for item in argv]
        if argv == ['rustc', '-vV']:
            return 'rustc fixture\ncommit-hash: ' + 'a' * 40 + '\n'
        if argv in (['cargo', '--version'], ['dpkg-deb', '--version']):
            return 'fixture\n'
        if argv[:2] == ['dpkg-deb', '-f']:
            return f'Package: {self.package}\nVersion: 1\nArchitecture: amd64\n'
        if argv[:2] == ['dpkg-deb', '-c']:
            return 'fixture roster\n'
        if argv[:2] == ['dpkg-deb', '--ctrl-tarfile']:
            return tar_bytes(*(member(name, data) for name, data in self.control.items()))
        if argv[:2] == ['dpkg-deb', '--fsys-tarfile']:
            return tar_bytes(*(member('./' + path, data, kind, link)
                               for path, (kind, data, link) in self.files.items()))
        if argv[:2] == ['cargo', 'metadata']:
            return '{"packages": []}'
        if argv[:2] == ['cargo', 'tree']:
            edges = argv[argv.index('-e') + 1]
            self.trees.append(edges)
            return self.runtime if edges == 'normal,no-proc-macro' else self.inventory
        raise AssertionError(argv)


def payload(**overrides):
    files = {'usr/share/doc/aegis-client/THIRD-PARTY-NOTICES':
             (tarfile.REGTYPE, (ROOT / 'THIRD-PARTY-NOTICES').read_bytes(), ''),
             CLIENT: (tarfile.REGTYPE, tiny_elf(), ''),
             DEBIAN13: (tarfile.REGTYPE, tiny_elf(), '')}
    for path, value in overrides.items():
        path = path.replace('__', '/')
        if value is None:
            files.pop(path, None)
        else:
            files[path] = value
    return files


class Collect(unittest.TestCase):
    """A package must carry its required ELF set; runtime excludes proc macros."""
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.deb = Path(temp.name) / 'frivane-client_1_amd64.deb'
        self.deb.write_bytes(b'fixture bytes; dpkg output is supplied in memory')
        self.source = {'commit': 'f' * 40, 'tree': 'b' * 40, 'verification': 'fixture',
                       'locks': {name: sbom.sha256((ROOT / name).read_bytes()) for name in
                                 ('Cargo.lock', 'tools/macos/aegis-network-extension/Cargo.lock')}}
        patch = mock.patch.object(sbom.shutil, 'which', return_value=None)
        patch.start(); self.addCleanup(patch.stop)

    def collect(self, commands):
        args = SimpleNamespace(source_root=ROOT, source_commit=self.source['commit'], deb=[self.deb])
        return sbom.collect(args, commands, self.source, 1)

    def test_shell_text_missing_link_unknown_role_or_extra_elf_refuse(self):
        shell = (tarfile.REGTYPE, b'#!/bin/sh\nexit 1\n', '')
        cases = {
            'shell text': FakeCommands(payload(**{'usr__local__bin__aegis-client': shell})),
            'missing': FakeCommands(payload(**{'usr__local__bin__aegis-client': None})),
            'symlink': FakeCommands(payload(**{'usr__local__bin__aegis-client':
                                               (tarfile.SYMTYPE, b'', '/bin/true')})),
            'unknown role': FakeCommands(payload(), package='aegis-tools'),
            'server role': FakeCommands(payload(), package='frivane-server'),
            'extra ELF': FakeCommands(payload(**{'usr__local__bin__helper':
                                                 (tarfile.REGTYPE, tiny_elf(), '')})),
            'missing debian13': FakeCommands(payload(**{DEBIAN13: None})),
            'renamed debian13': FakeCommands(payload(**{
                DEBIAN13: None,
                'usr__local__bin__aegis-renamed': (tarfile.REGTYPE, tiny_elf(), '')})),
            'combined lacks server': FakeCommands(payload(), package='frivane'),
        }
        for label, commands in cases.items():
            with self.subTest(label):
                with self.assertRaises(sbom.Refusal):
                    self.collect(commands)
                self.assertEqual(commands.trees, [], 'graph ran before the ELF check')

    def test_main_refuses_with_rc2_and_writes_no_sbom(self):
        fake = FakeCommands(payload(**{'usr__local__bin__aegis-client':
                                       (tarfile.REGTYPE, b'#!/bin/sh\nexit 1\n', '')}))
        out = self.deb.parent / 'out'
        previous = os.umask(0o022); self.addCleanup(os.umask, previous)  # main() sets 077
        with mock.patch.object(sbom, 'Commands', return_value=fake), \
             mock.patch.object(sbom, 'bind_source', return_value=self.source), \
             mock.patch('sys.stderr'):
            rc = sbom.main(['--deb', str(self.deb), '--source-root', str(ROOT),
                            '--source-commit', 'f' * 40, '--source-tree', 'b' * 40,
                            '--output', str(out)])
        self.assertEqual(rc, 2)
        self.assertIn('is not ELF', json.loads((out / 'refusal.json').read_text())['refusal'])
        self.assertFalse(list(out.glob('*.cdx.json')) + list(out.glob('*.spdx.json')))

    def test_runtime_excludes_proc_macro_subtrees_but_keeps_real_runtime_paths(self):
        commands = FakeCommands(payload())
        facts = self.collect(commands)
        self.assertEqual(commands.trees.count('normal,no-proc-macro'), 4)
        self.assertEqual(commands.trees.count('normal,build'), 4)
        binary = facts['debs'][0]['binaries'][0]
        helper = facts['debs'][0]['binaries'][1]
        self.assertEqual(helper['path'], DEBIAN13)
        self.assertEqual(helper['profile']['package'], 'aegis-boot-policy')
        self.assertEqual(helper['profile']['scope'], 'debian13')
        self.assertEqual({key[0] for key in binary['runtime']}, {'aegis-client', 'dep', 'shared'})
        self.assertEqual({key[0] for key in binary['nodes']},
                         {'aegis-client', 'dep', 'shared', 'derive', 'parser', 'cc'})
        facts['locks'] = {(name, '1.0.0'): {'source': sbom.REGISTRY, 'checksum': 'a' * 64}
                          for name in ('dep', 'shared', 'derive', 'parser', 'cc')}
        facts['metadata_any'] = {}
        labels = {}
        for key in binary['nodes']:
            if key[0] != 'aegis-client':
                component = sbom.crate_component(key, facts, [binary], ROOT)
                labels[key[0]] = next(row['value'] for row in component['properties']
                                      if row['name'] == 'cargo:graph')
        # `shared` is reached both through the proc macro and at runtime.
        self.assertEqual(labels, {'dep': 'runtime', 'shared': 'runtime', 'derive': 'build-only',
                                  'parser': 'build-only', 'cc': 'build-only'})

    def test_desktop_two_elf_package_keeps_distinct_graph_logs(self):
        # aegis-desktop carries two ELFs built from one Cargo package. The real
        # Commands.run opens each kept log with 'xb'; a shared name refuses.
        class Recording(FakeCommands):
            def run(self, argv, timeout, *, text=True, keep=None, **kw):
                if keep is not None:
                    if keep in self.kept:
                        raise FileExistsError(keep)
                    self.kept.append(keep)
                return super().run(argv, timeout, text=text, keep=keep, **kw)
        files = {'usr/share/doc/aegis-desktop/THIRD-PARTY-NOTICES':
                 (tarfile.REGTYPE, (ROOT / 'THIRD-PARTY-NOTICES').read_bytes(), ''),
                 'usr/bin/aegis-desktop': (tarfile.REGTYPE, tiny_elf(), ''),
                 'usr/libexec/aegis-desktop-helper': (tarfile.REGTYPE, tiny_elf(), '')}
        tree = '0aegis-desktop v0.3.55 (/src/aegis-desktop)\n1dep v1.0.0\n'
        commands = Recording(files, package='frivane-desktop', runtime=tree, inventory=tree)
        commands.kept = []
        facts = self.collect(commands)
        paths = [binary['path'] for binary in facts['debs'][0]['binaries']]
        self.assertEqual(paths, ['usr/bin/aegis-desktop', 'usr/libexec/aegis-desktop-helper'])
        graph_logs = [name for name in commands.kept if '-pass' in name]
        self.assertEqual(len(graph_logs), 8)
        self.assertEqual(len(set(graph_logs)), 8)

    def test_a_proc_macro_inside_the_runtime_graph_refuses(self):
        commands = FakeCommands(payload(), runtime=RUNTIME_TREE + '1derive v1.0.0 (proc-macro)\n')
        with self.assertRaises(sbom.Refusal):
            self.collect(commands)

    def debian13_scope_check(self, facts):
        name = (f'{DEBIAN13} third-party crates listed in '
                'THIRD-PARTY-NOTICES scope linux-x64-debian13')
        rows = [row for row in facts['checks'] if row['check'] == name]
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_debian13_scope_refuses_a_missing_scope_and_an_extra_crate(self):
        registry = sbom.REGISTRY
        notices = {
            ('kept', '1.0.0', registry): {'linux-x64-debian13'},
            ('unscoped', '1.0.0', registry): {'linux-x64-client'},
        }
        tree = ('0aegis-boot-policy v0.1.0 (/src/aegis-boot-policy)\n'
                '1extra v1.0.0\n1kept v1.0.0\n1unscoped v1.0.0\n')
        commands = FakeCommands(payload(), runtime=tree, inventory=tree)
        with mock.patch.object(sbom, 'notice_rows', return_value=(notices, ['h1', 'h2'])):
            facts = self.collect(commands)
        row = self.debian13_scope_check(facts)
        self.assertFalse(row['pass'])
        self.assertEqual(row['detail'], ['extra 1.0.0', 'unscoped 1.0.0'])

    def test_debian13_scope_passes_when_each_graph_crate_names_that_scope(self):
        registry = sbom.REGISTRY
        notices = {('kept', '1.0.0', registry): {'linux-x64-debian13', 'linux-arm64-debian13'}}
        tree = '0aegis-boot-policy v0.1.0 (/src/aegis-boot-policy)\n1kept v1.0.0\n'
        commands = FakeCommands(payload(), runtime=tree, inventory=tree)
        with mock.patch.object(sbom, 'notice_rows', return_value=(notices, ['h1', 'h2'])):
            facts = self.collect(commands)
        self.assertTrue(self.debian13_scope_check(facts)['pass'])

    def test_foreign_cargo_lock_fails_the_notice_header_check(self):
        self.source['locks']['Cargo.lock'] = 'f' * 64
        facts = self.collect(FakeCommands(payload()))
        header = [row for row in facts['checks'] if 'both source lock digests' in row['check']]
        self.assertTrue(header)
        self.assertTrue(all(not row['pass'] for row in header))


class Reachability(unittest.TestCase):
    def test_first_path_follows_the_first_inverted_chain(self):
        tree = ('rsa v0.10.0-rc.18\n├── russh v0.65.1\n│   └── aegis-provision v0.3.55 (/src/p)\n'
                '└── ssh-key v0.7.0-rc.11\n    └── russh v0.65.1 (*)\n')
        self.assertEqual(reach.first_path(tree),
                         'rsa v0.10.0-rc.18 <- russh v0.65.1 <- aegis-provision v0.3.55')

    def test_query_classification_and_locked_offline_argv(self):
        cases = ((0, 'rsa v0.10.0-rc.18\n└── russh v0.65.1\n', '', 'reachable'),
                 (101, '', 'error: package ID specification `rsa` did not match any packages',
                  'absent-from-profile-graph'),
                 (0, '', 'warning: nothing to print.', 'matched-without-feature-graph-edge'),
                 (101, '', 'error: failed to download', 'error'))
        profile = ('p', 'Cargo.toml', 'aegis-provision', 'x86_64-unknown-linux-gnu', True, 'f', 'o')
        for index, (rc, stdout, stderr, state) in enumerate(cases):
            seen = []
            def runner(argv, **kwargs):
                seen.append(argv); return subprocess.CompletedProcess(argv, rc, stdout, stderr)
            with tempfile.TemporaryDirectory() as temp:
                out = Path(temp); (out / 'queries').mkdir()
                row = reach.query(Path('/src'), out, profile, 'rsa', '0.10.0-rc.18', 1e12, runner)
            self.assertEqual(row['state'], state)
            argv = seen[0]
            for flag in ('--locked', '--offline', '--no-default-features'):
                self.assertIn(flag, argv)
            self.assertEqual(argv[argv.index('-e') + 1], 'normal,build')
            self.assertEqual(argv[-2:], ['-i', 'rsa@0.10.0-rc.18'])
        self.assertTrue(any(row[0] == 'superset-workspace' for row in reach.profiles()))


if __name__ == '__main__':
    unittest.main()
