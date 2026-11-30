"""Causal AlmaLinux resolver regression: synthetic ELF, CLI backend, no compiler/network."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / 'scripts/deb-shlibdeps.py'
spec = importlib.util.spec_from_file_location('elf_fixture', ROOT / 'scripts/tests/test_linux_elf_imports.py')
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
TRIPLETS = {'amd64': 'x86_64-linux-gnu', 'arm64': 'aarch64-linux-gnu'}


class ReferenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.stage = self.root / 'stage'
        self.stage.mkdir()
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.calls = self.root / 'calls'
        backend = self.bin / 'dpkg-shlibdeps'
        # A deliberately narrow dpkg double: accepts only the new provider
        # layout/empty DB, then resolves symbol requirements from real files.
        # It does not stand in for Linux dpkg integration acceptance.
        backend.write_text('#!' + sys.executable + '\n' + r'''
import os, re, sys
from pathlib import Path
args = sys.argv[1:]
Path(os.environ['BACKEND_CALLS']).write_text('\n'.join(args))
providers = [Path(a[2:]) for a in args if a.startswith('-S')]
if not providers:
    sys.stderr.write('dpkg-shlibdeps: error: no dependency information found for /lib64/libgcc_s.so.1 (used by debian/aegis-shlibdeps/usr/local/bin/aegis-client)\n')
    sys.exit(2)
db = Path(next(a.split('=', 1)[1] for a in args if a.startswith('--admindir=')))
assert (db / 'status').read_bytes() == b''
assert not (db / 'info').exists() or not list((db / 'info').iterdir())
assert '--warnings=1' in args and '--ignore-missing-info' not in args
assert '-v' in args
triplet = {'amd64': 'x86_64-linux-gnu', 'arm64': 'aarch64-linux-gnu'}[os.environ['DEB_HOST_ARCH']]
assert '-l/lib/' + triplet in args
assert 'LD_LIBRARY_PATH' not in os.environ
assert 'DPKG_ROOT' not in os.environ
assert os.environ['DEB_HOST_ARCH'] in ('amd64', 'arm64')
symbols = ''.join((p / 'DEBIAN/symbols').read_text() for p in providers)
floor = re.search(r'\n _Unwind_Resume@GCC_3.0 (\S+)', symbols)[1]
assert all((p / 'DEBIAN/shlibs').is_file() for p in providers)
for arg in args:
    if arg.startswith('-e'):
        print('dpkg-shlibdeps: debug: >> Scanning ' + arg[2:] + ' (for Depends field)')
        for provider in providers:
            for lib in (provider / 'lib' / triplet).iterdir():
                print('dpkg-shlibdeps: debug: Library ' + lib.name + ' found in ' + str(lib))
                print('dpkg-shlibdeps: debug: Using symbols file ' + str(provider / 'DEBIAN/symbols') + ' for ' + lib.name)
        if b'missing_symbol' in Path(arg[2:]).read_bytes():
            sys.stderr.write('dpkg-shlibdeps: warning: symbol missing_symbol@GCC_3.0 used by payload found in none of the libraries\n')
print('shlibs:Depends=libc6 (>= 2.34), libgcc-s1 (>= ' + floor + ')')
''')
        backend.chmod(0o700)

    def payload(self, arch, *, needed=('libc.so.6', 'libgcc_s.so.1'), symbol='_Unwind_Resume'):
        path = self.stage / 'usr/local/bin/aegis-client'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(fixture.build_elf(
            machine=62 if arch == 'amd64' else 183, needed=needed,
            imports=[(symbol, fixture.STT_FUNC, 2)],
            verneed=[('libgcc_s.so.1', [('GCC_3.0', 2)])]))
        return path

    def reference(self, arch):
        root = self.root / ('reference-' + arch)
        root.mkdir()
        packages = {}
        for pkg, soname, symbol in (('libc6', 'libc.so.6', 'memcpy@GLIBC_2.34 2.34'),
                                    ('libgcc-s1', 'libgcc_s.so.1', '_Unwind_Resume@GCC_3.0 3.0')):
            files = {}
            contents = {
                'DEBIAN/symbols': (soname + ' ' + pkg + ' #MINVER#\n ' + symbol + '\n').encode(),
                'DEBIAN/shlibs': (soname.split('.so.')[0] + ' ' + soname.split('.so.')[1] + ' ' + pkg + '\n').encode(),
                'lib/' + TRIPLETS[arch] + '/' + soname: fixture.build_elf(
                    machine=62 if arch == 'amd64' else 183, needed=(), defined=('reference_export',)),
            }
            for relative, data in contents.items():
                name = 'providers/' + pkg + '/' + relative
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
                files[name] = hashlib.sha256(data).hexdigest()
            packages[pkg] = {'version': '1.0-1', 'files': files}
        (root / 'manifest.json').write_text(json.dumps({
            'schema': 'aegis_deb_dependency_reference_v1', 'arch': arch, 'packages': packages}))
        return root

    def run_helper(self, arch, reference=None, *, use_env=False):
        env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ['PATH'],
                   BACKEND_CALLS=str(self.calls), LD_LIBRARY_PATH='/untrusted/ambient',
                   DPKG_ROOT='/must-not-use', DEB_HOST_ARCH='wrong-ambient-arch')
        env.pop('AEGIS_DEB_SHLIBDEPS_REFERENCE', None)
        cmd = [sys.executable, '-I', '-B', str(HELPER), '--stage', str(self.stage),
               '--arch', arch, '--base', 'bash']
        if reference is not None:
            if use_env:
                env['AEGIS_DEB_SHLIBDEPS_REFERENCE'] = str(reference)
            else:
                cmd += ['--reference', str(reference)]
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=20)

    def test_almalinux_original_refusal_then_explicit_reference_green_both_arches(self):
        for arch in TRIPLETS:
            with self.subTest(arch=arch):
                self.payload(arch)
                before = self.run_helper(arch)
                self.assertNotEqual(before.returncode, 0)
                self.assertIn('no dependency information found for /lib64/libgcc_s.so.1', before.stderr)
                reference = self.reference(arch)
                after = self.run_helper(arch, reference)
                self.assertEqual(after.returncode, 0, after.stderr)
                self.assertEqual(after.stdout.strip(), 'bash, libc6 (>= 2.34), libgcc-s1 (>= 3.0)')

    def test_environment_selects_reference_for_existing_shell_callers(self):
        self.payload('arm64')
        result = self.run_helper('arm64', self.reference('arm64'), use_env=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_backend_metadata_not_a_hardcoded_libgcc_floor(self):
        self.payload('arm64')
        reference = self.reference('arm64')
        relative = 'providers/libgcc-s1/DEBIAN/symbols'
        metadata = reference / relative
        metadata.write_bytes(metadata.read_bytes().replace(b'GCC_3.0 3.0', b'GCC_3.0 4.2'))
        manifest = reference / 'manifest.json'
        doc = json.loads(manifest.read_text())
        doc['packages']['libgcc-s1']['files'][relative] = hashlib.sha256(metadata.read_bytes()).hexdigest()
        manifest.write_text(json.dumps(doc))
        result = self.run_helper('arm64', reference)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('libgcc-s1 (>= 4.2)', result.stdout)

    def test_unknown_needed_refused_before_backend_even_if_host_could_provide_it(self):
        self.payload('arm64', needed=('libc.so.6', 'libgcc_s.so.1', 'libunreviewed.so.1'))
        result = self.run_helper('arm64', self.reference('arm64'))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('not covered by dependency reference', result.stderr)
        self.assertFalse(self.calls.exists())

    def test_missing_symbol_warning_still_fatal_never_base_only(self):
        self.payload('arm64', symbol='missing_symbol')
        result = self.run_helper('arm64', self.reference('arm64'))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('dpkg-shlibdeps refused payload', result.stderr)
        self.assertEqual(result.stdout, '')

    def test_rpath_and_payload_provider_shadow_refused_before_backend(self):
        path = self.payload('arm64')
        reference = self.reference('arm64')
        data = path.read_bytes()
        # Change one DT_NEEDED tag to DT_RPATH without changing ELF structure.
        image = fixture.load()._Elf(data)
        _, sections = fixture.load()._sections(image)
        dynamic = next(s for s in sections if s['type'] == 6)
        raw = bytearray(data)
        struct.pack_into('<q', raw, dynamic['offset'], 15)
        path.write_bytes(raw)
        refused = self.run_helper('arm64', reference)
        self.assertIn('RPATH/RUNPATH', refused.stderr)
        self.assertNotEqual(refused.returncode, 0)
        path.write_bytes(data)
        (self.stage / 'libc.so.6').write_bytes(data)
        refused = self.run_helper('arm64', reference)
        self.assertIn('shadow dependency reference', refused.stderr)
        self.assertFalse(self.calls.exists())

    def test_wrong_library_architecture_even_with_matching_digest_refused(self):
        self.payload('arm64')
        reference = self.reference('arm64')
        relative = 'providers/libgcc-s1/lib/aarch64-linux-gnu/libgcc_s.so.1'
        library = reference / relative
        library.write_bytes(fixture.build_elf(machine=62, needed=()))
        manifest = reference / 'manifest.json'
        obj = json.loads(manifest.read_text())
        obj['packages']['libgcc-s1']['files'][relative] = hashlib.sha256(library.read_bytes()).hexdigest()
        manifest.write_text(json.dumps(obj))
        result = self.run_helper('arm64', reference)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('wrong-architecture', result.stderr)
        self.assertFalse(self.calls.exists())

    def test_real_producer_cli_with_installed_package_query_double(self):
        source = self.reference('arm64')
        backend = self.bin / 'dpkg-query'
        backend.write_text('#!' + sys.executable + '\n' + r'''
import os, sys
from pathlib import Path
args = sys.argv[1:]
assert 'DPKG_ROOT' not in os.environ and 'DEB_HOST_ARCH' not in os.environ
pkg = next(a.split(':')[0] for a in args if a.startswith(('libc6:', 'libgcc-s1:')))
root = Path(os.environ['QUERY_FIXTURE']) / 'providers' / pkg
if args[0] == '-W':
    print('install ok installed\tarm64\t1.0-1')
elif args[0] == '--control-show':
    sys.stdout.write((root / 'DEBIAN' / args[-1]).read_text())
elif args[0] == '-L':
    print('\n'.join(str(p) for p in root.rglob('*') if p.is_file()))
else:
    sys.exit(99)
''')
        backend.chmod(0o700)
        exported = self.root / 'exported'
        env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ['PATH'], QUERY_FIXTURE=str(source),
                   DPKG_ROOT='/must-not-use', DEB_HOST_ARCH='wrong-ambient-arch')
        command = [sys.executable, '-I', '-B', str(ROOT / 'scripts/prepare-deb-dependency-reference.py'),
                   '--arch', 'arm64', '--output', str(exported)]
        produced = subprocess.run(command, env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(produced.returncode, 0, produced.stderr)
        self.payload('arm64')
        before = {p.relative_to(exported).as_posix(): p.read_bytes() for p in exported.rglob('*') if p.is_file()}
        result = self.run_helper('arm64', exported)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(before, {p.relative_to(exported).as_posix(): p.read_bytes()
                                 for p in exported.rglob('*') if p.is_file()})
        # Reusing an output must refuse, not overwrite a previous reference.
        reused = subprocess.run(command, env=env, capture_output=True, text=True, timeout=20)
        self.assertNotEqual(reused.returncode, 0)

    def test_wrong_arch_tamper_untracked_symlink_and_duplicate_json_refused(self):
        self.payload('arm64')
        reference = self.reference('arm64')
        manifest = reference / 'manifest.json'
        original = manifest.read_bytes()
        library = reference / 'providers/libgcc-s1/lib/aarch64-linux-gnu/libgcc_s.so.1'
        data = library.read_bytes()
        cases = ('wrong-arch', 'tamper', 'extra', 'symlink', 'duplicate', 'traversal', 'no-symbols')
        for case in cases:
            with self.subTest(case=case):
                obj = json.loads(original)
                if case == 'wrong-arch':
                    obj['arch'] = 'amd64'
                elif case == 'tamper':
                    library.write_bytes(data + b'corrupt')
                elif case == 'extra':
                    (reference / 'untracked').write_text('no')
                elif case == 'symlink':
                    library.unlink()
                    library.symlink_to(self.stage / 'usr/local/bin/aegis-client')
                elif case == 'traversal':
                    obj['packages']['libgcc-s1']['files']['../outside'] = '0' * 64
                elif case == 'no-symbols':
                    obj['packages']['libgcc-s1']['files'].pop('providers/libgcc-s1/DEBIAN/symbols')
                manifest.write_text(json.dumps(obj))
                if case == 'duplicate':
                    manifest.write_text(manifest.read_text().replace('"arch": "arm64"', '"arch": "amd64", "arch": "arm64"'))
                result = self.run_helper('arm64', reference)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')
                self.assertFalse(self.calls.exists())
                library.unlink()
                library.write_bytes(data)
                (reference / 'untracked').unlink(missing_ok=True)
                manifest.write_bytes(original)


@unittest.skipUnless(sys.platform.startswith('linux') and shutil.which('dpkg-shlibdeps')
                     and shutil.which('objdump'), 'requires Linux dpkg-dev/binutils (no compilation)')
class LinuxReferenceIntegration(unittest.TestCase):
    def test_installed_runtime_snapshot_matches_native_and_rejects_unknown_imports(self):
        spec = importlib.util.spec_from_file_location('real_shlibdeps', HELPER)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        arch = subprocess.check_output(['dpkg', '--print-architecture'], text=True).strip()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            reference = root / 'reference'
            helper.deb_dependency_reference.create(reference, arch)
            stage = root / 'stage'
            stage.mkdir()
            binary = stage / 'usr/local/bin/existing-elf'
            binary.parent.mkdir(parents=True)
            shutil.copyfile('/bin/true', binary)
            native = helper.dependencies(stage, arch, '')
            isolated = helper.dependencies(stage, arch, '', reference=reference)
            self.assertEqual(native, isolated)
            original = binary.read_bytes()
            self.assertIn(b'libc.so.6\0', original)
            binary.write_bytes(original.replace(b'libc.so.6\0', b'aegi.so.6\0'))
            with self.assertRaisesRegex(ValueError, 'not covered by dependency reference'):
                helper.dependencies(stage, arch, '', reference=reference)
            symbol = b'__libc_start_main'
            self.assertIn(symbol + b'\0', original)
            binary.write_bytes(original.replace(symbol + b'\0', b'x' * len(symbol) + b'\0'))
            with self.assertRaisesRegex(ValueError, 'dpkg-shlibdeps refused payload'):
                helper.dependencies(stage, arch, '', reference=reference)


if __name__ == '__main__':
    unittest.main()
