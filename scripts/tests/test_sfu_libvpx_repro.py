"""Inert native layout and parser checks; no codec build or release qualification."""
import importlib.util
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RECIPE = load('native_recipe', 'scripts/qa/sfu-libvpx-native-r1.py')
QUALIFIER = load('native_qualifier', 'scripts/qa/sfu-libvpx-linux-qualify-r1.py')
CONFIG = load('native_configuration', 'scripts/qa/sfu_libvpx_config.py')
FIXTURE = load('native_inputs_fixture', 'scripts/tests/test_linux_sfu_native_preflight.py')
PARSERS = load('vpx_pkg_config', 'scripts/qa/check-vpx-pkg-config.py')
PC = (b'prefix=/aegis-libvpx\nexec_prefix=${prefix}\nlibdir=${prefix}/lib\n'
      b'includedir=${prefix}/include\nName: vpx\nDescription: inert layout fixture\n'
      b'Version: 1.17.0\nRequires:\nConflicts:\nLibs: -L${libdir} -lvpx -lm\n'
      b'Libs.private: -lm -lpthread\nCflags: -I${includedir}\n')
PORTABLE = PC.replace(b'prefix=/aegis-libvpx\n', b'prefix=${pcfiledir}/../..\n')


class NativeLayout(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='vpx-layout-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.prefix = self.root / 'prefix'
        self.pc = self.prefix / 'lib/pkgconfig/vpx.pc'
        self.pc.parent.mkdir(parents=True)
        self.logs = self.root / 'logs'
        self.logs.mkdir()
        self.pc.write_bytes(PC)

    def test_linux_and_ci_share_layout_without_changing_darwin(self):
        source = self.root / 'source'
        self.assertEqual(RECIPE.native_install_layout(source, self.prefix, 'linux'),
                         ('../source/configure', '/aegis-libvpx',
                          ['make', 'install', 'DIST_DIR=' + str(self.prefix)]))
        self.assertEqual(RECIPE.native_install_layout(source, self.prefix, 'darwin'),
                         (str(source / 'configure'), str(self.prefix), ['make', 'install']))

    def test_relocation_preserves_original_and_changes_only_prefix(self):
        RECIPE.relocate_linux_pkg_config(self.prefix, self.logs)
        self.assertEqual(self.pc.read_bytes(), PORTABLE)
        self.assertEqual((self.logs / 'pkg-config-original.stdout').read_bytes(), PC)

    def test_unexpected_duplicate_or_oversized_input_refuses_before_write(self):
        for raw in (b'', PC.replace(b'/aegis-libvpx', b'/foreign'),
                    PC + b'prefix=/aegis-libvpx\n', PC + b'pcfiledir=/foreign\n', b'x' * 16385):
            with self.subTest(size=len(raw)):
                self.pc.write_bytes(raw)
                with self.assertRaises(RuntimeError):
                    RECIPE.relocate_linux_pkg_config(self.prefix, self.logs)
                self.assertEqual(self.pc.read_bytes(), raw)
                self.assertFalse((self.logs / 'pkg-config-original.stdout').exists())

    def test_links_and_writable_input_refuse(self):
        other = self.root / 'other.pc'
        other.write_bytes(PC)
        self.pc.unlink()
        self.pc.symlink_to(other)
        with self.assertRaises(OSError):
            RECIPE.relocate_linux_pkg_config(self.prefix, self.logs)
        self.pc.unlink()
        os.link(other, self.pc)
        with self.assertRaises(RuntimeError):
            RECIPE.relocate_linux_pkg_config(self.prefix, self.logs)
        self.pc.unlink()
        self.pc.write_bytes(PC)
        self.pc.chmod(0o666)
        with self.assertRaises(RuntimeError):
            RECIPE.relocate_linux_pkg_config(self.prefix, self.logs)
        self.assertEqual(other.read_bytes(), PC)

    def test_available_pkg_config_resolves_only_its_own_prefix(self):
        tools = {str(Path(value).resolve()) for name in ('pkg-config', 'pkgconf')
                 if (value := shutil.which(name))}
        if not tools:
            self.skipTest('pkg-config implementation is not installed')
        outputs = []
        for label in ('first', 'second'):
            prefix = self.root / label / 'prefix'
            directory = prefix / 'lib/pkgconfig'
            directory.mkdir(parents=True)
            (directory / 'vpx.pc').write_bytes(PORTABLE)
            environment = {key: value for key, value in os.environ.items()
                           if not key.startswith('PKG_CONFIG')}
            environment.update(PKG_CONFIG_LIBDIR=str(directory), PKG_CONFIG_PATH='')
            for tool in sorted(tools):
                version = subprocess.check_output([tool, '--modversion', 'vpx'], env=environment,
                                                  text=True, timeout=10).strip()
                self.assertEqual(version, '1.17.0')
                flags = shlex.split(subprocess.check_output(
                    [tool, '--static', '--cflags', '--libs', 'vpx'], env=environment,
                    text=True, timeout=10))
                self.assertEqual([Path(flag[2:]).resolve() for flag in flags if flag.startswith('-L')],
                                 [prefix / 'lib'])
                self.assertEqual([Path(flag[2:]).resolve() for flag in flags if flag.startswith('-I')],
                                 [prefix / 'include'])
                self.assertIn('-lvpx', flags)
            outputs.append((directory / 'vpx.pc').read_bytes())
        self.assertEqual(outputs[0], outputs[1])


class PortableInputPolicy(unittest.TestCase):
    def setUp(self):
        self.fixture = FIXTURE.NativePreflight()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_receipt_bound_portable_prefix_is_accepted(self):
        self.fixture.replace_pc(PORTABLE.decode())
        self.assertEqual(self.fixture.verify()['architecture'], 'x86_64')
        self.assertEqual(CONFIG.pkg_config_findings(PORTABLE.decode())[0], [])
        self.assertIsNone(QUALIFIER.pkg_root(self.fixture.execution, PORTABLE.decode()))
        self.assertEqual(CONFIG.expected_configure_args(None, True)[:2],
                         ['--prefix=/aegis-libvpx', '--libdir=/aegis-libvpx/lib'])

    def test_stage_rebase_preserves_portable_and_retargets_absolute(self):
        prefix = self.fixture.execution / 'prefix'
        destination = self.fixture.root / 'staged'
        rebase = FIXTURE.preflight.rebase_pkg_config
        self.assertEqual(rebase(PORTABLE, prefix, destination), PORTABLE)
        absolute = PC.replace(b'/aegis-libvpx', str(prefix).encode())
        expected = PC.replace(b'/aegis-libvpx', str(destination / 'prefix').encode())
        self.assertEqual(rebase(absolute, prefix, destination), expected)
        for raw in (PORTABLE + b'pcfiledir=/foreign\n',
                    PORTABLE + b'prefix=/foreign\n',
                    PORTABLE.replace(b'/../..', b'/../../..')):
            with self.assertRaises(ValueError):
                rebase(raw, prefix, destination)

    def test_alternate_prefix_and_variable_override_refuse(self):
        for text in (PORTABLE.decode().replace('/../..', '/../../..'),
                     PORTABLE.decode() + 'pcfiledir=/foreign\n',
                     PORTABLE.decode() + 'prefix=/foreign\n'):
            with self.subTest(text=text):
                self.fixture.replace_pc(text)
                with self.assertRaises(ValueError):
                    self.fixture.verify()
                self.assertFalse(CONFIG.relocatable_prefix(text))
                self.assertTrue(CONFIG.pkg_config_findings(text)[0])


class PkgConfigImplementations(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='vpx-parser-')
        self.addCleanup(self.temporary.cleanup)
        self.prefix = Path(self.temporary.name).resolve() / 'own'
        (self.prefix / 'include').mkdir(parents=True)
        (self.prefix / 'lib/pkgconfig').mkdir(parents=True)
        (self.prefix / 'lib/pkgconfig/vpx.pc').write_bytes(PORTABLE)
        (self.prefix / 'lib/libvpx.a').write_bytes(b'inert fixture')
        self.flags = f'-I{self.prefix}/include -L{self.prefix}/lib -lvpx -lm'

    def test_exact_and_relocatable_paths_are_accepted(self):
        PARSERS.check_flags(self.flags, self.prefix)
        pcdir = self.prefix / 'lib/pkgconfig'
        PARSERS.check_flags(f'-I{pcdir}/../../include -L{pcdir}/../../lib -lvpx', self.prefix)

    def test_foreign_duplicate_or_missing_paths_are_rejected(self):
        other = self.prefix.parent / 'other'
        (other / 'include').mkdir(parents=True)
        (other / 'lib').mkdir()
        for flags in (self.flags.replace(str(self.prefix), str(other)),
                      self.flags + f' -L{self.prefix}/lib',
                      self.flags.replace(f'-I{self.prefix}/include ', ''),
                      self.flags.replace('-lvpx', ''), self.flags + ' -Wl,-rpath,/foreign'):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                PARSERS.check_flags(flags, self.prefix)

    def test_same_binary_under_two_names_is_not_two_implementations(self):
        binary = self.prefix / 'parser'
        binary.write_bytes(b'identical')
        alias = self.prefix / 'alias'
        alias.write_bytes(binary.read_bytes())
        with self.assertRaisesRegex(ValueError, 'distinct_pkg_config'):
            PARSERS.check(binary, alias, [self.prefix])

    def test_query_environment_removes_sysroot_and_uses_own_directory(self):
        binary = self.prefix / 'parser'
        binary.write_bytes(b'inert executable identity')
        environments = []

        def execute(argv, **kwargs):
            if argv[1] == '--version':
                return '1.8.1\n'
            environments.append(kwargs['env'])
            return '1.17.0\n' if argv[1] == '--modversion' else self.flags + '\n'

        with mock.patch.object(PARSERS.subprocess, 'check_output', side_effect=execute), \
                mock.patch.dict(os.environ, {'PKG_CONFIG_SYSROOT_DIR': '/foreign',
                                             'PKG_CONFIG_PATH': '/foreign'}):
            record = PARSERS.check_tool(binary, [self.prefix])
        self.assertEqual(len(environments), 3)
        for environment in environments:
            self.assertNotIn('PKG_CONFIG_SYSROOT_DIR', environment)
            self.assertEqual(environment['PKG_CONFIG_PATH'], '')
            self.assertEqual(environment['PKG_CONFIG_LIBDIR'], str(self.prefix / 'lib/pkgconfig'))
        self.assertTrue(record['installations'][0]['own_include_and_lib'])


if __name__ == '__main__':
    unittest.main()
