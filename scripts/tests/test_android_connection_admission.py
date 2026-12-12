#!/usr/bin/env python3
"""Short source contract for the Android-only JNI admission wiring."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


def source(path):
    return (ROOT / path).read_text()


class AndroidAdmission(unittest.TestCase):
    def test_the_session_loop_owns_the_interface_until_it_ends(self):
        runtime = source('aegis-client/src/android_session/runtime.rs')
        self.assertIn('let end = drive(', runtime)
        self.assertIn('tokio::time::timeout(', runtime)
        self.assertLess(runtime.index('let end = drive('), runtime.index('drop(tun);'))
        self.assertLess(runtime.index('drop(tun);'), runtime.index('set_running(false);'))
        # One place drops it, and nothing inside the loop can.
        self.assertEqual(runtime.count('drop(tun)'), 1)

    def test_only_the_relay_ack_says_connected(self):
        runtime = source('aegis-client/src/android_session/runtime.rs')
        session = source('aegis-client/src/android_session.rs')
        relay = source('aegis-client/src/android_session/relay.rs')
        self.assertEqual(session.count('state.code = "connected"'), 1)
        self.assertEqual(runtime.count('confirm_connected()'), 1)
        self.assertLess(runtime.index('match prepare_attempt('),
                        runtime.index('confirm_connected()'))
        for text in (runtime, relay):
            self.assertNotIn('"connected"', text)
            self.assertNotIn('promote', text)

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

    def test_a_server_refusal_survives_native_stop_and_held_has_every_translation(self):
        session = source('aegis-client/src/android_session.rs')
        self.assertIn('state.refused.then_some(state.code)', session)
        screen = source('aegis-client/src/android_screen.rs')
        self.assertIn('"retry_allowed": !view.refused', screen)
        for locale in ('values', 'values-en', 'values-es'):
            text = source(f'android/app/src/main/res/{locale}/strings.xml')
            for name in ('status_connection_unconfirmed', 'status_interface_missing',
                         'notification_held', 'notification_open', 'phase_held', 'hint_held'):
                self.assertIn(f'name="{name}"', text)


if __name__ == '__main__':
    unittest.main()
