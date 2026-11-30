"""Resolver trace admission only; real ELF/backend acceptance is in AlmaLinux."""
import contextlib
import importlib.util
import io
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('resolution', ROOT / 'scripts/lib/deb_dependency_resolution.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class ResolutionTests(unittest.TestCase):
    def setUp(self):
        self.file = 'debian/aegis-shlibdeps/usr/local/bin/aegis-client'
        self.library = '/reference/providers/libgcc-s1/lib/aarch64-linux-gnu/libgcc_s.so.1'
        self.symbols = '/reference/providers/libgcc-s1/DEBIAN/symbols'
        self.context = {'libraries': {'libgcc_s.so.1': self.library},
                        'symbols': {'libgcc_s.so.1': self.symbols}, 'needed': {'libgcc_s.so.1'}}
        self.trace = (M.PREFIX + '>> Scanning ' + self.file + ' (for Depends field)\n' +
                      M.PREFIX + 'Library libgcc_s.so.1 found in ' + self.library + '\n' +
                      M.PREFIX + 'No associated package found for ' + self.library + '\n' +
                      M.PREFIX + 'Using symbols file ' + self.symbols + ' for libgcc_s.so.1\n')
        self.depends = 'shlibs:Depends=libgcc-s1 (>= 3.0)\n'

    def audit(self, text):
        with contextlib.redirect_stderr(io.StringIO()):
            return M.audited_output(text, self.context, [self.file])

    def test_exact_reference_trace_preserves_backend_dependencies(self):
        self.assertEqual(self.audit(self.trace + self.depends), self.depends)

    def test_system_library_trace_refuses_even_with_valid_depends(self):
        changed = self.trace.replace(self.library, '/lib64/libgcc_s.so.1')
        with self.assertRaisesRegex(ValueError, 'library is outside dependency reference'):
            self.audit(changed + self.depends)

    def test_external_metadata_cannot_supply_a_reference_library(self):
        changed = self.trace.replace(self.symbols, '/etc/dpkg/symbols/ambient')
        with self.assertRaisesRegex(ValueError, 'symbols are outside dependency reference'):
            self.audit(changed + self.depends)

    def test_missing_library_symbols_or_scan_proof_is_not_success(self):
        for line in self.trace.splitlines(keepends=True):
            if 'No associated' in line:
                continue
            with self.subTest(line=line), self.assertRaisesRegex(ValueError, 'incomplete'):
                self.audit(self.trace.replace(line, '') + self.depends)
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            self.audit(self.depends)

    def test_unknown_trace_dialect_refuses_instead_of_whitelisting_debug(self):
        with self.assertRaisesRegex(ValueError, 'unrecognized'):
            self.audit(self.trace + M.PREFIX + 'unreviewed fallback\n' + self.depends)

    def test_non_debug_diagnostics_are_not_removed(self):
        warning = 'dpkg-shlibdeps: warning: symbol missing\n'
        self.assertIn(warning, self.audit(self.trace + warning + self.depends))

    def test_unexpected_payload_or_package_query_refuses(self):
        for changed in (self.trace.replace(self.file, 'debian/other/unexpected'),
                        self.trace.replace('No associated package found for ' + self.library,
                                           'No associated package found for /lib64/libgcc_s.so.1')):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.audit(changed + self.depends)


if __name__ == '__main__':
    unittest.main()
