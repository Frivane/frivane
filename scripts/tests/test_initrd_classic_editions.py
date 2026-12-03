"""Finite signed-vendor editions: reject mixed metadata and unknown revisions."""
import hashlib
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
import aegis_initrd_policy as policy
import aegis_initrd_classic as classic


class PublicEditions(unittest.TestCase):
    def test_libc_original_and_new_are_distinct_exact_editions(self):
        path = '/usr/lib/x86_64-linux-gnu/libc.so.6'
        package, *original = policy.CLASSIC_LARGE_PUBLIC_FILES_AMD64[path]
        editions = policy.classic_file_editions(path, original, policy.CLASSIC_PROFILE_AMD64, package)
        self.assertEqual(editions, frozenset((tuple(original), (
            '755a371e86cc9f564ab54f66140747700fb0a103f698f659f2060f707897e09a',
            2129424, 0o755))))
        self.assertNotIn((original[0], 2129423, 0o755), editions)
        self.assertNotIn((original[0], 2129424, 0o644), editions)
        self.assertNotIn(('0' * 64, 2129424, 0o755), editions)
        # A foreign package, architecture, or native role gains no public pin.
        self.assertEqual(policy.classic_file_editions(path, original,
            policy.CLASSIC_PROFILE_AMD64, 'native'), frozenset((tuple(original),)))
        self.assertEqual(policy.classic_file_editions(path, original,
            policy.CLASSIC_PROFILE, package), frozenset((tuple(original),)))
        with self.assertRaises(ValueError):
            policy.classic_public_editions('unreviewed-profile')

    def test_changed_catalog_is_refused_before_any_pin_is_used(self):
        file = Path(policy.__file__).with_name('aegis_initrd_classic_editions.json')
        raw = file.read_bytes()
        for changed in (raw[:-1], raw + b' ', raw.replace(b'8.12', b'8.13')):
            with self.subTest(digest=hashlib.sha256(changed).hexdigest()), \
                    mock.patch.object(policy, '_read_bundle_file', return_value=changed), \
                    self.assertRaises(ValueError):
                policy.classic_public_editions(policy.CLASSIC_PROFILE_AMD64)

    def test_catalog_symlink_hardlink_and_fifo_are_refused(self):
        import tempfile
        raw = Path(policy.__file__).with_name('aegis_initrd_classic_editions.json').read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            original = directory / 'original'
            original.write_bytes(raw)
            catalog = directory / 'aegis_initrd_classic_editions.json'
            with mock.patch.object(policy, '__file__', str(directory / 'aegis_initrd_policy.py')):
                for kind in ('symlink', 'hardlink', 'fifo'):
                    if kind == 'symlink':
                        catalog.symlink_to(original)
                    elif kind == 'hardlink':
                        os.link(original, catalog)
                    else:
                        os.mkfifo(catalog)
                    with self.subTest(kind=kind), self.assertRaises(ValueError):
                        policy.classic_public_editions(policy.CLASSIC_PROFILE_AMD64)
                    catalog.unlink()
                with self.assertRaises(ValueError):
                    policy.classic_public_editions(policy.CLASSIC_PROFILE_AMD64)

    def test_all_new_builder_editions_select_complete_exact_package(self):
        for profile in policy.CLASSIC_PROFILES:
            original = classic.classic_tables(profile)['build']
            for identity, edition in policy.classic_public_editions(profile).items():
                wanted = {name for name, pin in original.items()
                    if pin[0].split(':', 1)[0] == identity.split(':', 1)[0]}
                if not wanted:
                    continue
                with self.subTest(profile=profile, identity=identity):
                    # No path is dropped when a newer package is admitted.
                    self.assertTrue(wanted <= set(edition['files']))
                    selected = classic.classic_tables(profile, {identity})['build']
                    for name in wanted:
                        self.assertEqual(selected[name], (identity, *edition['files'][name]))
                    self.assertEqual(classic.classic_tables(profile,
                        {identity + '-unreviewed'})['build'], original)
                    self.assertEqual(classic.classic_tables(profile, set())['build'], original)

    def test_ambiguous_installed_package_editions_refuse(self):
        for profile in policy.CLASSIC_PROFILES:
            arch = policy.classic_arch(profile)['dpkg_arch']
            with self.subTest(arch=arch), self.assertRaises(ValueError):
                classic.classic_tables(profile, {
                    'udev:' + arch + '=255.4-1ubuntu8.18',
                    'udev:' + arch + '=255.4-1ubuntu8.19'})

    def test_mixed_or_unknown_openssl_packages_refuse_before_sources(self):
        source_lstat = Path.lstat
        def guard(path, *args, **kwargs):
            if str(path) in ('/usr/bin/head', '/usr/bin/sha512sum'):
                raise AssertionError('source read before prerequisite refusal')
            return source_lstat(path, *args, **kwargs)
        for profile in policy.CLASSIC_PROFILES:
            arch = policy.classic_arch(profile)['dpkg_arch']
            for library, executable in (('3.0.13-0ubuntu3.17', '3.0.13-0ubuntu3.16'),
                    ('3.0.13-0ubuntu3.16', '3.0.13-0ubuntu3.17'),
                    ('3.0.13-0ubuntu3.18', '3.0.13-0ubuntu3.18')):
                packages = {'coreutils:' + arch + '=9.4-3ubuntu6.3',
                    'libssl3t64:' + arch + '=' + library, 'openssl:' + arch + '=' + executable}
                with self.subTest(arch=arch, library=library, executable=executable), \
                        mock.patch.object(Path, 'lstat', guard), \
                        self.assertRaises(ValueError):
                    classic.classic_system_sources(packages, profile=profile)

    def test_rust_helper_is_required_and_no_python_fallback_exists(self):
        with mock.patch.object(Path, 'is_file', return_value=False), self.assertRaises(ValueError):
            policy.classic_public_editions(policy.CLASSIC_PROFILE)

    def test_release_cli_precedes_an_installed_previous_edition_parser(self):
        import subprocess
        release = Path('/release/bin/aegis-debian13')
        output = b'{"schema":"aegis_classic_editions_response_v1","result":{}}'
        with mock.patch.object(policy, 'bundle_directory', return_value='/release/scripts/lib'), \
                mock.patch.object(Path, 'is_file', lambda path: path == release), \
                mock.patch.object(policy, 'trusted_read', return_value=b'ELF'), \
                mock.patch.object(policy.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, output)) as invoked, \
                mock.patch.object(policy, '_cloud_native_path', side_effect=AssertionError('stale installed CLI selected')):
            self.assertEqual(policy.classic_public_editions(policy.CLASSIC_PROFILE), {})
            self.assertEqual(invoked.call_args.args[0], [str(release), 'classic-editions'])

    def test_strict_rust_response_refuses_duplicate_unknown_and_wrong_types(self):
        import subprocess
        valid = b'{"schema":"aegis_classic_editions_response_v1","result":{}}'
        for raw in (b'{}', valid[:-1], valid.replace(b'"result":{}', b'"result":{},"result":{}'),
                valid.replace(b'"result":{}', b'"result":false'),
                valid.replace(b'"result":{}', b'"result":{},"extra":true')):
            with self.subTest(raw=raw), mock.patch.object(policy, '_cloud_native_path', return_value=Path('/native')), \
                    mock.patch.object(policy, 'trusted_read', return_value=b'ELF'), \
                    mock.patch.object(policy.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, raw)), \
                    self.assertRaises(ValueError):
                policy.classic_public_editions(policy.CLASSIC_PROFILE)

    def test_catalog_grants_no_new_role_or_path(self):
        for profile in policy.CLASSIC_PROFILES:
            tables = classic.classic_tables(profile)
            paths = set(tables['large']) | set(tables['build']) | {
                pin[0] for pin in tables['roles'].values()} | set(tables['default_gnu']) | {
                '/usr/share/initramfs-tools/' + path for path in classic.SCRIPT_PINS} | {'/usr/share/initramfs-tools/init'}
            for identity, edition in policy.classic_public_editions(profile).items():
                self.assertRegex(identity, r'^[a-z0-9+.-]+:(?:all|' + tables['dpkg_arch'] + r')=\S+$')
                self.assertRegex(edition['deb_sha256'], r'^[a-f0-9]{64}$')
                self.assertTrue(set(edition['files']) <= paths)
                for sha, size, mode in edition['files'].values():
                    self.assertRegex(sha, r'^[a-f0-9]{64}$')
                    self.assertTrue(0 < size <= policy.MAX_ENTRY)
                    self.assertIn(mode, (0o644, 0o755))


if __name__ == '__main__':
    unittest.main()
