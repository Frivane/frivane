"""Offline DEB dependency generation; no Cargo or compiled fixtures."""
import importlib.util
import contextlib
import io
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / 'scripts/deb-shlibdeps.py'


def usrmerge_warning(loader):
    # Exact C-locale dpkg-shlibdeps 1.22.6 output from the linux-builder receipt.
    header = 'dpkg-shlibdeps: warning: diversions involved - output may be incorrect\n'
    return (header + ' diversion by libc6 from: ' + loader + '\n' +
            header + ' diversion by libc6 to: ' + loader + '.usr-is-merged\n')


class WiringTests(unittest.TestCase):
    def test_both_builders_derive_dependencies_from_staged_payload(self):
        for name in ('build-deb-package.sh', 'build-split-deb-packages.sh'):
            with self.subTest(name=name):
                source = (ROOT / 'scripts' / name).read_text()
                for required in ('scripts/deb-shlibdeps.py', '--arch "${DEB_ARCH}"',
                                 'dpkg-shlibdeps is required'):
                    self.assertTrue(required in source, name + ': missing ' + required)


@unittest.skipUnless(HELPER.exists(), 'dependency helper not implemented yet')
class DependencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('deb_shlibdeps', HELPER)
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.stage = Path(self.temp.name).resolve() / 'payload'
        self.stage.mkdir()

    def elf(self, name, machine):
        path = self.stage / name
        path.parent.mkdir(parents=True, exist_ok=True)
        # Little-endian ELF header, sufficient for discovery; the backend
        # is mocked, not claimed to be a real ELF/symbol-version witness.
        header = bytearray(64)
        header[:7] = b'\x7fELF' + bytes([1 if machine == 40 else 2]) + b'\x01\x01'
        struct.pack_into('<HHI', header, 16, 3, machine, 1)
        path.write_bytes(header)
        return path

    def derive(self, arch='amd64', output='shlibs:Depends=libc6 (>= 2.34), libgcc-s1 (>= 3.0)\n',
               stderr='', returncode=0, inspect=None):
        result = subprocess.CompletedProcess([], returncode, output, stderr)
        def backend(*args, **kwargs):
            if inspect:
                inspect(*args, **kwargs)
            return result
        with mock.patch.object(self.module.subprocess, 'run', side_effect=backend) as run:
            value = self.module.dependencies(self.stage, arch, 'bash, python3 (>= 3.10)')
        return value, run

    def test_all_elf_including_non_executable_and_no_extension_both_arches(self):
        for arch, machine in (('amd64', 62), ('arm64', 183)):
            with self.subTest(arch=arch):
                first = self.elf('usr/local/bin/aegis-client', machine)
                second = self.elf('usr/lib/aegis/helper', machine)
                (self.stage / 'DEBIAN').mkdir(exist_ok=True)
                self.elf('DEBIAN/ignored', 0)
                (self.stage / 'link').unlink(missing_ok=True)
                (self.stage / 'link').symlink_to(first)
                value, run = self.derive(arch)
                self.assertEqual(value, 'bash, python3 (>= 3.10), libc6 (>= 2.34), libgcc-s1 (>= 3.0)')
                args = run.call_args.args[0]
                for path in (first, second):
                    self.assertIn('-edebian/aegis-shlibdeps/' +
                                  path.relative_to(self.stage).as_posix(), args)
                self.assertEqual(sum(arg.startswith('-e') for arg in args), 2)
                self.assertNotIn('--ignore-missing-info', args)
                self.assertEqual(run.call_args.kwargs['env']['LC_ALL'], 'C')

    def test_backend_sees_real_debian_package_layout_and_cleans_it(self):
        original = self.elf('usr/bin/existing-elf', 62)
        def inspect(args, **kwargs):
            work = Path(kwargs['cwd'])
            package = work / 'debian/aegis-shlibdeps'
            self.assertTrue((package / 'DEBIAN').is_dir())
            self.assertIn('Package: aegis-shlibdeps\n', (work / 'debian/control').read_text())
            paths = [work / arg[2:] for arg in args if arg.startswith('-e')]
            self.assertEqual(paths, [package / 'usr/bin/existing-elf'])
            self.assertFalse(paths[0].is_symlink())
            self.assertEqual(paths[0].read_bytes(), original.read_bytes())
        _, run = self.derive(inspect=inspect)
        self.assertFalse(Path(run.call_args.kwargs['cwd']).exists())
        self.assertEqual(original.stat().st_nlink, 1)

    def test_native_argv_remains_exactly_the_original_without_reference_flags(self):
        self.elf('usr/local/bin/aegis-client', 62)
        _, run = self.derive()
        self.assertEqual(run.call_args.args[0], [
            'dpkg-shlibdeps', '--warnings=1', '-O',
            '-edebian/aegis-shlibdeps/usr/local/bin/aegis-client'])

    def test_exact_usrmerge_loader_warning_pairs_are_allowed_and_forwarded(self):
        for arch, machine, loader in (
                ('amd64', 62, '/lib64/ld-linux-x86-64.so.2'),
                ('arm64', 183, '/lib/ld-linux-aarch64.so.1'),
                ('armhf', 40, '/lib/ld-linux-armhf.so.3')):
            self.elf('usr/bin/client', machine)
            for count in (1, 2):
                with self.subTest(arch=arch, count=count):
                    warning = usrmerge_warning(loader) * count
                    forwarded = io.StringIO()
                    with contextlib.redirect_stderr(forwarded):
                        value, _ = self.derive(arch=arch, stderr=warning)
                    self.assertIn('libc6 (>= 2.34)', value)
                    self.assertEqual(forwarded.getvalue(), warning)

    def test_similar_or_mixed_warnings_and_errors_remain_fatal(self):
        self.elf('usr/bin/client', 62)
        allowed = usrmerge_warning('/lib64/ld-linux-x86-64.so.2')
        variants = (
            allowed.replace('libc6', 'other-package'),
            allowed.replace('.usr-is-merged', '.unreviewed'),
            allowed.replace('ld-linux-x86-64.so.2', 'ld-linux-x86-64.so.3'),
            allowed.replace('/lib64/', '/usr/lib64/'),
            usrmerge_warning('/lib/ld-linux-aarch64.so.1'),
            allowed.replace('warning:', 'error:', 1),
            allowed.replace('incorrect', 'incorrect (different warning)', 1),
            allowed[:allowed.index('dpkg-shlibdeps:', 1)],
            allowed[allowed.index('dpkg-shlibdeps:', 1):],
            allowed.rstrip('\n'),
            allowed + 'dpkg-shlibdeps: warning: symbol foo not found\n',
            allowed + 'dpkg-shlibdeps: error: cannot find library libunknown.so.1\n',
            'dpkg-shlibdeps: warning: symbol foo not found\n' + allowed,
            "dpkg-shlibdeps: warning: binaries to analyze should already be installed in their package's directory\n",
            'unrecognized diagnostic\n',
        )
        for stderr in variants:
            with self.subTest(stderr=stderr), self.assertRaises(ValueError):
                self.derive(stderr=stderr)
        with self.assertRaises(ValueError):
            self.derive(stderr=allowed, returncode=2)

    def test_unknown_needed_or_missing_symbol_never_falls_back_to_base(self):
        self.elf('client', 62)
        for kw in ({'returncode': 2, 'stderr': 'cannot find library libunknown.so.1'},
                   {'stderr': 'dpkg-shlibdeps: warning: symbol foo not found'},
                   {'output': ''}, {'output': 'shlibs:Depends=\n'},
                   {'output': 'shlibs:Depends=libc6\ninjected: value\n'}):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                self.derive(**kw)

    def test_wrong_arch_and_truncated_elf_fail_before_backend(self):
        path = self.elf('client', 62)
        with self.assertRaises(ValueError):
            self.derive('arm64')
        path.write_bytes(b'\x7fELF')
        with self.assertRaises(ValueError):
            self.derive()

    def test_missing_tool_is_not_a_success(self):
        self.elf('client', 62)
        with mock.patch.object(self.module.subprocess, 'run', side_effect=FileNotFoundError), self.assertRaises(OSError):
            self.module.dependencies(self.stage, 'amd64', 'bash')

    def test_script_only_fixture_keeps_base(self):
        (self.stage / 'helper').write_text('#!/bin/sh\n')
        value, run = self.derive()
        self.assertEqual(value, 'bash, python3 (>= 3.10)')
        run.assert_not_called()

    def test_extracted_control_missing_or_lower_minimum_is_rejected(self):
        control = self.stage / 'control'
        derived = 'libc6 (>= 2.34), libgcc-s1 (>= 3.0)'
        for value in ('bash', 'libc6 (>= 2.17), libgcc-s1 (>= 3.0)', derived):
            with self.subTest(value=value):
                control.write_text('Package: frivane-client\nDepends: ' + value + '\n')
                argv = ['deb-shlibdeps.py', '--stage', str(self.stage), '--arch', 'amd64',
                        '--check-control', str(control)]
                with mock.patch.object(sys, 'argv', argv), mock.patch.object(
                        self.module, 'dependencies', return_value=derived):
                    if value == derived:
                        self.module.main()
                    else:
                        with self.assertRaises(SystemExit) as raised:
                            self.module.main()
                        self.assertEqual(raised.exception.code, 1)

    def test_real_control_generator_keeps_roles_and_fails_closed(self):
        self.elf('usr/local/bin/aegis-client', 62)
        debian = self.stage / 'DEBIAN'
        debian.mkdir()
        bins = Path(self.temp.name) / 'bin'
        bins.mkdir()
        backend = bins / 'dpkg-shlibdeps'
        backend.write_text('#!/bin/sh\n[ "${FAIL:-0}" = 0 ] || exit 2\n'
                           "printf 'shlibs:Depends=libc6 (>= 2.34), libgcc-s1 (>= 3.0)\\n'\n")
        backend.chmod(0o755)
        source = (ROOT / 'scripts/build-split-deb-packages.sh').read_text()
        function = re.search(r'^write_control\(\) \{\n.*?^\}\n', source, re.M | re.S)[0]
        bash = shutil.which('bash')
        script = ('set -euo pipefail\n' + function + '\nROOT=' + shlex.quote(str(ROOT)) +
                  '\nVERSION=1.0\nDEB_ARCH=amd64\nwrite_control "$1" "$2" test\n')
        for role in ('aegis-client', 'aegis-server'):
            for fail in ('0', '1'):
                with self.subTest(role=role, fail=fail):
                    control = debian / 'control'
                    control.unlink(missing_ok=True)
                    env = dict(os.environ, PATH=str(bins) + ':' + os.environ['PATH'], FAIL=fail)
                    env.pop('AEGIS_DEB_SHLIBDEPS_REFERENCE', None)  # this fixture tests native argv
                    result = subprocess.run([bash, '-c', script, 'test', str(control), role],
                                            env=env, capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode == 0, fail == '0', result.stderr)
                    if fail == '1':
                        self.assertFalse(control.exists())
                    else:
                        body = control.read_text()
                        self.assertIn('libc6 (>= 2.34), libgcc-s1 (>= 3.0)', body)
                        self.assertEqual('openssl' in body, role == 'aegis-server')
                        self.assertIn('python3 (>= 3.10)', body)


@unittest.skipUnless(sys.platform.startswith('linux') and shutil.which('dpkg-shlibdeps')
                     and shutil.which('readelf'), 'requires installed Linux dpkg-dev/binutils')
class LinuxSymbolTests(unittest.TestCase):
    def test_existing_system_elf_glibc_symbol_floor_without_building(self):
        spec = importlib.util.spec_from_file_location('deb_shlibdeps_linux', HELPER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        arch = subprocess.check_output(['dpkg', '--print-architecture'], text=True).strip()
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary)
            binary = stage / 'usr/bin/existing-elf'
            binary.parent.mkdir(parents=True)
            shutil.copyfile('/bin/ls', binary)
            derived = module.dependencies(stage, arch, '')
            versions = subprocess.check_output(['readelf', '--version-info', str(binary)],
                                               text=True, env=dict(os.environ, LC_ALL='C'))
            required = max(tuple(map(int, item.split('.'))) for item in
                           re.findall(r'\bGLIBC_([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b', versions))
            floor = re.search(r'\blibc6 \(>= ([0-9][^)]*)\)', derived)[1]
            subprocess.run(['dpkg', '--compare-versions', floor, 'ge',
                            '.'.join(map(str, required))], check=True)
            # Corrupt a DT_NEEDED SONAME in a copy of the existing ELF, never
            # compile or execute it. The real backend must reject the missing
            # dependency instead of returning the known libc/libgcc subset.
            raw = binary.read_bytes()
            self.assertIn(b'libc.so.6\0', raw)
            binary.write_bytes(raw.replace(b'libc.so.6\0', b'aegi.so.6\0'))
            with self.assertRaisesRegex(ValueError, 'dpkg-shlibdeps refused payload'):
                module.dependencies(stage, arch, '')


if __name__ == '__main__':
    unittest.main()
