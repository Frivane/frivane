#!/usr/bin/env python3
"""Short source contract for the Android-only JNI admission wiring."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


def source(path):
    return (ROOT / path).read_text()


class AndroidAdmission(unittest.TestCase):
    def test_unconfirmed_attempts_use_a_separate_bounded_outcome(self):
        runtime = source('aegis-client/src/android_session/runtime.rs')
        self.assertIn('Attempt::Unconfirmed', runtime)
        self.assertIn('guard.unconfirmed()', runtime)
        self.assertIn('"connection_unconfirmed"', runtime)
        self.assertIn('tokio::time::timeout(', runtime)
        self.assertLess(runtime.index('drop(tun);'), runtime.index('set_running(false);'))

    def test_disk_refusal_is_checked_before_establish(self):
        certificate = source('aegis-client/src/android_session/certificate.rs')
        self.assertIn('android_refusal_store::load', certificate)
        self.assertIn('certificate_admission', certificate)
        shell = source('android/shell/src/org/aegis/android/AegisVpnService.kt')
        self.assertLess(shell.index('nativePrepare('), shell.index('val tun = establish('))
        auth = source('aegis-client/src/android_session/authorization.rs')
        self.assertIn('android_refusal_store::save', auth)
        runtime = source('aegis-client/src/android_session/runtime.rs')
        self.assertIn('.with_persistence(root, &expected.certificate_sha256)', runtime)

    def test_stopped_budget_survives_native_stop_and_has_both_translations(self):
        session = source('aegis-client/src/android_session.rs')
        self.assertIn('!crate::android_connection_guard::retry_allowed(state_code)', session)
        screen = source('aegis-client/src/android_screen.rs')
        self.assertIn('crate::android_connection_guard::retry_allowed(view.code)', screen)
        for locale in ('values', 'values-en'):
            text = source(f'android/app/src/main/res/{locale}/strings.xml')
            self.assertIn('name="status_connection_unconfirmed"', text)


if __name__ == '__main__':
    unittest.main()
