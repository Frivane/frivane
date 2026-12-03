"""Vendor editions keep complete factories, exact metadata and PID1 barriers."""
import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
import aegis_initrd_policy as policy
import aegis_initrd_classic as classic

FIXTURE = Path(__file__).parent / 'fixtures/classic-editions-r2'


class EditionR2(unittest.TestCase):
    def test_release_control_pair_keeps_both_parent_barriers(self):
        init = (FIXTURE / '0.142ubuntu25-init').read_bytes()
        functions = (FIXTURE / '0.142ubuntu25-functions').read_bytes()
        updated = (FIXTURE / '0.142ubuntu25.8-functions').read_bytes()
        result = policy.classic_switch_root_init(init, functions)
        self.assertIn(b'if ! /usr/bin/bash -p ' + policy.CLASSIC_CMDLINE_HELPER.encode(), result)
        self.assertIn(b'if [ "${rootmnt}" != /root ] || ! /usr/bin/bash -p ', result)
        self.assertNotIn(b'\n. /scripts/nfs\n', result)
        self.assertNotIn(b'\nnfs_bottom\n', result)
        self.assertLess(result.index(policy.CLASSIC_CMDLINE_HELPER.encode()), result.index(b'parse_numeric'))
        # An init/functions pair must come from the same package edition.
        with self.assertRaises(ValueError):
            policy.classic_switch_root_init(init, updated)
        for wrong in (functions + b' ', functions[:-1]):
            with self.subTest(digest=hashlib.sha256(wrong).hexdigest()), self.assertRaises(ValueError):
                policy.classic_switch_root_init(init, wrong)
        for profile in policy.CLASSIC_PROFILES:
            hook = policy.classic_build_hook('a' * 64, init, functions, profile=profile)
            self.assertIn(hashlib.sha256(init).hexdigest().encode(), hook)
            self.assertIn(hashlib.sha256(functions).hexdigest().encode(), hook)

    def test_release_builders_are_complete_and_do_not_mix_identity(self):
        for profile in policy.CLASSIC_PROFILES:
            original = classic.classic_tables(profile)['build']
            arch = policy.classic_arch(profile)['dpkg_arch']
            for identity in ('initramfs-tools-core:all=0.142ubuntu25',
                             'klibc-utils:' + arch + '=2.0.13-4'):
                selected = classic.classic_tables(profile, {identity})['build']
                for name, pin in original.items():
                    if pin[0].split(':')[0] == identity.split(':')[0]:
                        self.assertEqual(selected[name][0], identity)
                self.assertEqual(selected.keys(), original.keys())
            with self.assertRaises(ValueError):
                classic.classic_tables(profile, {'initramfs-tools-core:all=0.142ubuntu25',
                    'initramfs-tools-core:all=0.142ubuntu25.8'})

    def test_release_gnu_helpers_remain_a_single_factory(self):
        for profile in policy.CLASSIC_PROFILES:
            arch = policy.classic_arch(profile)
            identity = 'coreutils:' + arch['dpkg_arch'] + '=9.4-3ubuntu6'
            tools = arch['gnu'][identity]
            observed = {path: pin[1] for path, pin in tools.items()}
            self.assertEqual(policy.classic_gnu_tool_profile(identity, observed, profile=profile), tools)
            observed['/usr/bin/stat'] = arch['default_gnu']['/usr/bin/stat'][1]
            with self.assertRaises(ValueError):
                policy.classic_gnu_tool_profile(identity, observed, profile=profile)

    def test_dracut_new_hashes_never_become_classic_editions(self):
        revisions = policy._classic_editions('catalog', policy.PROFILE)
        self.assertEqual(set(revisions), {
            '/usr/lib/x86_64-linux-gnu/libc.so.6',
            '/usr/lib/x86_64-linux-gnu/libcrypto.so.3',
            '/usr/lib/x86_64-linux-gnu/systemd/libsystemd-core-259.so',
            '/usr/lib/x86_64-linux-gnu/systemd/libsystemd-shared-259.so'})
        for name, pins in revisions.items():
            self.assertIn(name, policy.LARGE_PUBLIC_FILES)
            self.assertTrue(all(len(pin) == 64 for pin in pins))
        with self.assertRaises(ValueError):
            policy._classic_editions('build', policy.PROFILE, installed=[], build={})


if __name__ == '__main__':
    unittest.main()
