"""Prebuilt release custody through the installed initrd-policy entrypoint."""
import contextlib
import fcntl
import hashlib
import importlib.util
import io
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/lib'))
SPEC = importlib.util.spec_from_file_location(
    'aegis_initrd_policy', ROOT / 'scripts/lib/aegis_initrd_policy.py')
POLICY = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = POLICY
SPEC.loader.exec_module(POLICY)


class RuntimeGlueTests(unittest.TestCase):
    def test_native_dracut_roster_equals_the_published_policy(self):
        source = (ROOT / 'aegis-boot-policy/src/profile.rs').read_text()
        body = source.split('const DRACUT_FILES:', 1)[1].split('];', 1)[0]
        roster = re.findall(r'"(/[^"]+)"', body)
        helpers = {POLICY.POLICY_LIB / name: b'x' for name in POLICY.BUNDLE_HELPER_NAMES}
        with mock.patch.object(POLICY, 'release_helper_bytes', return_value=helpers):
            published = POLICY.policy_files()
        self.assertEqual(set(roster), {str(path) for path in published})
        self.assertEqual(len(roster), len(published))

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / 'release'
        (self.root / 'bin').mkdir(parents=True)
        self.log = Path(self.temporary.name) / 'calls.log'
        source = Path(self.temporary.name) / 'runtime.c'
        source.write_text('''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
int main(int argc, char **argv) {
 if (argc < 4 || strcmp(argv[1], "profile") ||
     strcmp(argv[2], "boot-policy-removal")) return 2;
 if (!strcmp(argv[3], "runtime-version")) {
   puts("aegis-boot-policy-runtime-v1"); return 0;
 }
 for (int i = 4; i < argc; i++) {
   if (!strcmp(argv[i], "--source-fd")) {
     struct stat item;
     if (++i == argc || fstat(atoi(argv[i]), &item) || !S_ISREG(item.st_mode)) return 3;
   }
 }
 FILE *log = fopen(''' + json.dumps(str(self.log)) + ''', "a");
 if (!log) return 4;
 fprintf(log, "%s\\n", argv[3]);
 fclose(log);
 return 0;
}
''')
        subprocess.run(['/usr/bin/cc', '-o', str(self.root / 'bin/aegis-client'),
                        str(source)], check=True, capture_output=True)
        self.binary = self.root / 'bin/aegis-client'
        self.binary.chmod(0o755)
        self.inventory()

    def inventory(self):
        digest = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        manifest = {'schema': 'aegis_release_bundle_manifest_v2',
                    'files': ['bin/aegis-client'],
                    'binaries': {'aegis-client': {'path': 'bin/aegis-client',
                                                  'sha256': digest}}}
        manifest_path = self.root / 'bundle.manifest.json'
        manifest_path.write_text(json.dumps(manifest) + '\n')
        manifest_path.chmod(0o644)
        sums_path = self.root / 'SHA256SUMS'
        sums_path.write_text(digest + '  bin/aegis-client\n')
        sums_path.chmod(0o644)
        return digest

    def test_preflight_uses_sealed_exact_release_bytes_and_original_source_fd(self):
        expected = self.inventory()
        with POLICY.removal_release_image(self.root) as (source, sealed, digest):
            self.assertEqual(digest, expected)
            self.assertEqual(hashlib.sha256(os.pread(sealed, os.fstat(sealed).st_size, 0)
                                            ).hexdigest(), expected)
            self.assertEqual(os.fstat(source).st_ino, self.binary.stat().st_ino)
            self.assertEqual(self.log.read_text().splitlines(), ['probe-runtime'])
        with self.assertRaises(OSError):
            os.fstat(sealed)

    def test_provision_checks_owner_then_saved_runtime(self):
        expected = self.inventory()
        owner = b'{"schema":"owner"}\n'
        with mock.patch.object(POLICY, 'trusted_read', return_value=owner):
            POLICY.provision_removal_runtime(self.root, expected)
        self.assertEqual(self.log.read_text().splitlines(),
                         ['probe-runtime', 'provision-runtime', 'verify-runtime'])

    def test_wrong_release_digest_or_old_version_refuses_before_custody(self):
        manifest = json.loads((self.root / 'bundle.manifest.json').read_text())
        manifest['binaries']['aegis-client']['sha256'] = '0' * 64
        (self.root / 'bundle.manifest.json').write_text(json.dumps(manifest) + '\n')
        with self.assertRaises(ValueError):
            with POLICY.removal_release_image(self.root):
                pass
        self.assertFalse(self.log.exists())
        raw = self.binary.read_bytes()
        self.assertIn(b'aegis-boot-policy-runtime-v1', raw)
        self.binary.write_bytes(raw.replace(b'aegis-boot-policy-runtime-v1',
                                            b'aegis-boot-policy-runtime-v0'))
        self.inventory()
        with self.assertRaises(ValueError):
            with POLICY.removal_release_image(self.root):
                pass
        self.assertFalse(self.log.exists())

    def test_source_checkout_without_provenance_refuses_before_apply(self):
        (self.root / 'bundle.manifest.json').unlink()
        with self.assertRaises(ValueError):
            with POLICY.removal_release_image(self.root):
                pass
        self.assertFalse(self.log.exists())

    def test_release_root_is_the_bundle_that_holds_the_executing_helper(self):
        helper = self.root / 'scripts/lib'
        helper.mkdir(parents=True)
        with mock.patch.object(POLICY, 'bundle_directory', return_value=str(helper)), \
             mock.patch.object(sys, 'argv', ['initrd-policy', 'apply', '--opt-in',
                                             '--backend', 'classic']), \
             mock.patch.object(POLICY, 'MANIFEST', self.root / 'absent.json'), \
             mock.patch.object(POLICY.os, 'geteuid', return_value=0), \
             mock.patch.object(POLICY, 'classic_host_profile',
                               return_value=next(iter(POLICY.CLASSIC_PROFILES))), \
             mock.patch.object(POLICY, 'release_helper_bytes', return_value={}), \
             mock.patch.object(POLICY, 'removal_release_image',
                               side_effect=ValueError('seen')) as image, \
             self.assertRaisesRegex(ValueError, 'seen'):
            POLICY.main()
        image.assert_called_once_with(str(self.root))

    def test_only_package_removal_under_a_guard_record_selects_the_armed_admission(self):
        manifest = self.root / 'manifest.json'
        record = self.root / 'device-guard.conf'
        classic = next(iter(POLICY.CLASSIC_PROFILES))
        with mock.patch.object(POLICY, 'MANIFEST', manifest), \
             mock.patch.object(POLICY, 'GUARD_RECORD', record), \
             mock.patch.dict(os.environ, {'AEGIS_BOOT_POLICY_REMOVAL': 'package'}), \
             mock.patch.object(POLICY, 'trusted_read', side_effect=lambda path: path.read_bytes()):
            manifest.write_text('{"removal_runtime":{}}')
            self.assertFalse(POLICY.native_removal('uninstall', classic))
            record.symlink_to('/nonexistent')
            self.assertTrue(POLICY.native_removal('uninstall', classic))
            self.assertFalse(POLICY.native_removal('rollback', classic))
            self.assertFalse(POLICY.native_removal('apply', classic))
            self.assertTrue(POLICY.native_removal('uninstall', POLICY.PROFILE))
            del os.environ['AEGIS_BOOT_POLICY_REMOVAL']
            self.assertFalse(POLICY.native_removal('uninstall', classic))
            for phase in ('uninstalling', 'rolling_back'):
                manifest.write_text(json.dumps({'removal_runtime': {}, 'phase': phase}))
                self.assertTrue(POLICY.native_removal('uninstall', classic))
                self.assertTrue(POLICY.native_removal('rollback', classic))
            manifest.write_text('{}')
            self.assertFalse(POLICY.native_removal('uninstall', classic))

    def test_a_resumed_inverse_drops_only_the_names_its_manifest_reserved(self):
        import aegis_initrd_classic as classic
        boot = self.root / 'boot'
        boot.mkdir()
        kernel, token = '6.8.0-134-generic', '0123456789abcdef'
        own = ['.aegis-%s-%s-%s' % (kind, kernel, token)
               for kind in ('classic-normal', 'classic-rollback', 'original', 'classic-candidate')]
        foreign = ['.aegis-classic-normal-%s-%s' % (kernel, 'f' * 16),
                   '.aegis-classic-normal-other-' + token, '.aegis-classic-candidate-%s-%s' % (kernel, 'f' * 16)]
        for name in own + foreign:
            (boot / name).write_bytes(b'x')
        saved = []
        with mock.patch.object(classic, 'BOOT', boot), mock.patch.object(classic, 'INVERSE_TOKEN', None), \
             mock.patch.object(POLICY, 'save_manifest', side_effect=lambda value: saved.append(dict(value))):
            classic.begin_inverse({'inverse_token': token}, 'uninstalling', [kernel])
            self.assertEqual(sorted(path.name for path in boot.iterdir()), sorted(foreign))
            self.assertEqual(classic.candidate_path('classic-normal', kernel).name, own[0])
            (boot / own[0]).write_bytes(b'x')
            with mock.patch.object(classic.os, 'urandom', return_value=bytes.fromhex(token)):
                classic.begin_inverse({}, 'uninstalling', [kernel])
            self.assertTrue((boot / own[0]).exists())
            fresh = {}
            classic.begin_inverse(fresh, 'rolling_back', [kernel])
            self.assertRegex(fresh['inverse_token'], '^[0-9a-f]{16}$')
            self.assertEqual(saved[-1], fresh)
            with self.assertRaisesRegex(ValueError, 'inverse token'):
                classic.begin_inverse({'inverse_token': '../x'}, 'uninstalling', [kernel])

    def test_dracut_armed_inverse_uses_admission_and_dispatches_its_own_backend(self):
        manifest = self.root / 'owner.json'
        manifest.write_text(json.dumps({'schema': 'aegis_initrd_policy_owner_v1',
            'boot_profile': POLICY.PROFILE, 'phase': 'uninstalling', 'removal_runtime': {}}))
        record = self.root / 'guard'
        record.touch()
        for action in ('uninstall', 'rollback'):
            events = []

            @contextlib.contextmanager
            def admission(inherited):
                self.assertEqual(inherited, 42)
                events.append('admitted')
                yield
                events.append('released')

            with mock.patch.object(sys, 'argv', ['initrd-policy', action,
                    '--inherited-install-fd', '42']), \
                 mock.patch.object(POLICY, 'MANIFEST', manifest), \
                 mock.patch.object(POLICY, 'GUARD_RECORD', record), \
                 mock.patch.object(POLICY, 'trusted_read', side_effect=lambda path: path.read_bytes()), \
                 mock.patch.object(POLICY.os, 'geteuid', return_value=0), \
                 mock.patch.object(POLICY, 'removal_admission', side_effect=admission), \
                 mock.patch.object(POLICY, action, side_effect=lambda: events.append(action)), \
                 mock.patch.object(POLICY, 'ensure_transaction_directory') as directory:
                POLICY.main()
            self.assertEqual(events, ['admitted', action, 'released'])
            directory.assert_not_called()

    def test_dracut_direct_or_unpinned_guarded_inverse_refuses_before_writes(self):
        manifest = self.root / 'owner.json'
        record = self.root / 'guard'
        record.symlink_to('/missing')
        for pinned in (False, True):
            owner = {'schema': 'aegis_initrd_policy_owner_v1', 'phase': 'active'}
            if pinned:
                owner['removal_runtime'] = {}
            manifest.write_text(json.dumps(owner))
            for action in ('uninstall', 'rollback'):
                with mock.patch.object(sys, 'argv', ['initrd-policy', action]), \
                     mock.patch.dict(os.environ, {}, clear=True), \
                     mock.patch.object(POLICY, 'MANIFEST', manifest), \
                     mock.patch.object(POLICY, 'GUARD_RECORD', record), \
                     mock.patch.object(POLICY, 'trusted_read', side_effect=lambda path: path.read_bytes()), \
                     mock.patch.object(POLICY.os, 'geteuid', return_value=0), \
                     mock.patch.object(POLICY, 'ensure_transaction_directory') as directory, \
                     self.assertRaisesRegex(ValueError, 'requires pinned removal runtime'):
                    POLICY.main()
                directory.assert_not_called()

    def test_dracut_apply_preflights_before_lock_and_provisions_after_unlock(self):
        backup = self.root / 'state/boot-backup'
        backup.parent.mkdir()
        lock = backup.parent / 'initrd-policy.lock'
        lock.write_bytes(b'')
        lock.chmod(0o600)
        real_fstat = os.fstat
        events = []

        def fstat(fd):
            item = real_fstat(fd)
            if os.readlink('/proc/self/fd/' + str(fd)) == str(lock):
                return SimpleNamespace(st_mode=item.st_mode, st_uid=0, st_nlink=item.st_nlink)
            return item

        @contextlib.contextmanager
        def release_image(release_root):
            self.assertEqual(release_root, str(self.root))
            self.assertFalse(lock.exists() and events)
            events.append('preflight')
            yield 3, 4, 'a' * 64

        def provision(release_root, expected):
            self.assertEqual((release_root, expected), (str(self.root), 'a' * 64))
            with lock.open('r+b') as independent:
                fcntl.flock(independent, fcntl.LOCK_EX | fcntl.LOCK_NB)
            events.append('provision')

        output = io.StringIO()
        with mock.patch.object(sys, 'argv', ['initrd-policy', 'apply', '--opt-in',
                '--backend', 'dracut', '--release-root', str(self.root)]), \
             mock.patch.object(POLICY, 'BACKUP', backup), \
             mock.patch.object(POLICY, 'MANIFEST', backup / 'manifest.json'), \
             mock.patch.object(POLICY.os, 'geteuid', return_value=0), \
             mock.patch.object(POLICY.os, 'fstat', side_effect=fstat), \
             mock.patch.object(POLICY, 'release_helper_bytes', return_value={}), \
             mock.patch.object(POLICY, 'ensure_transaction_directory'), \
             mock.patch.object(POLICY, 'removal_release_image', side_effect=release_image), \
             mock.patch.object(POLICY, 'provision_removal_runtime', side_effect=provision), \
             mock.patch.object(POLICY, 'apply', side_effect=lambda **_: print('{"status":"reboot_required"}')), \
             contextlib.redirect_stdout(output):
            POLICY.main()
        self.assertEqual(events, ['preflight', 'provision'])
        self.assertEqual(json.loads(output.getvalue()), {'status': 'reboot_required'})

    def test_dracut_resume_cleans_only_reserved_candidates_and_rechecks_each_unlink(self):
        import aegis_initrd_classic as classic
        boot = self.root / 'boot'
        boot.mkdir()
        kernel, token = '7.0.0-38-generic', '0123456789abcdef'
        kinds = ('restored', 'rollback', 'original', 'candidate')
        own = [boot / ('.aegis-%s-%s-%s' % (kind, kernel, token)) for kind in kinds]
        foreign = boot / ('.aegis-restored-%s-%s' % (kernel, 'f' * 16))
        for path in [*own, foreign]:
            path.write_bytes(b'partial')
        with mock.patch.object(classic, 'BOOT', boot), \
             mock.patch.object(classic, 'INVERSE_TOKEN', None), \
             mock.patch.object(POLICY, 'save_manifest'), \
             mock.patch.object(POLICY, 'inverse_recheck', side_effect=ValueError('guard changed')):
            with self.assertRaisesRegex(ValueError, 'guard changed'):
                classic.begin_inverse({'inverse_token': token}, 'uninstalling', [kernel], kinds=kinds)
        self.assertTrue(all(path.exists() for path in own))
        with mock.patch.object(classic, 'BOOT', boot), \
             mock.patch.object(classic, 'INVERSE_TOKEN', None), \
             mock.patch.object(POLICY, 'save_manifest'):
            classic.begin_inverse({'inverse_token': token}, 'uninstalling', [kernel], kinds=kinds)
        self.assertTrue(foreign.exists())
        self.assertFalse(any(path.exists() for path in own))

    def test_classic_apply_reports_success_only_after_native_custody_and_unlock(self):
        import aegis_initrd_classic as classic

        backup = Path(self.temporary.name) / 'state/boot-backup'
        backup.parent.mkdir()
        lock = backup.parent / 'initrd-policy.lock'
        lock.write_bytes(b'')
        lock.chmod(0o600)
        real_fstat = os.fstat
        real_provision = POLICY.provision_removal_runtime

        def fstat(fd):
            item = real_fstat(fd)
            if os.readlink('/proc/self/fd/' + str(fd)) == str(lock):
                return SimpleNamespace(st_mode=item.st_mode, st_uid=0, st_nlink=item.st_nlink)
            return item

        def unlocked_provision(release_root, expected):
            with lock.open('r+b') as independent:
                fcntl.flock(independent, fcntl.LOCK_EX | fcntl.LOCK_NB)
            real_provision(release_root, expected)

        output = io.StringIO()
        with mock.patch.object(sys, 'argv', ['initrd-policy', 'apply', '--opt-in',
                                            '--backend', 'classic', '--release-root',
                                            str(self.root)]), \
             mock.patch.object(POLICY, 'BACKUP', backup), \
             mock.patch.object(POLICY, 'MANIFEST', backup / 'manifest.json'), \
             mock.patch.object(POLICY.os, 'geteuid', return_value=0), \
             mock.patch.object(POLICY.os, 'fstat', side_effect=fstat), \
             mock.patch.object(POLICY, 'classic_host_profile',
                               return_value=next(iter(POLICY.CLASSIC_PROFILES))), \
             mock.patch.object(POLICY, 'release_helper_bytes', return_value={}), \
             mock.patch.object(POLICY, 'ensure_transaction_directory'), \
             mock.patch.object(POLICY, 'trusted_read', return_value=b'{"owner":1}\n'), \
             mock.patch.object(POLICY, 'provision_removal_runtime',
                               side_effect=unlocked_provision), \
             mock.patch.object(classic, 'apply', return_value={'status': 'reboot_required'}), \
             contextlib.redirect_stdout(output):
            POLICY.main()
        self.assertEqual(json.loads(output.getvalue()), {'status': 'reboot_required'})
        self.assertEqual(self.log.read_text().splitlines(),
                         ['probe-runtime', 'probe-runtime', 'provision-runtime',
                          'verify-runtime'])


if __name__ == '__main__':
    unittest.main()
