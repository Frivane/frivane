#!/usr/bin/env python3
"""Inert fixture/source guards; no Rust, PID1, sockets or product execution."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class LifecycleR4(unittest.TestCase):
    def test_route_fixtures_explicitly_request_store_private_directory_mode(self):
        source = (ROOT / 'aegis-server/src/own_server_routes/tests.rs').read_text()
        helper = source.split('fn private_dir()', 1)[1].split('\n}', 1)[0]
        self.assertRegex(helper, r'\.permissions\(fs::Permissions::from_mode\(0o700\)\)')
        self.assertEqual(source.count('let dir = private_dir();'), 5)
        self.assertNotIn('tempfile::tempdir()', source)

    def test_primary_half_close_is_drained_before_dropping_the_h2_receiver(self):
        source = (ROOT / 'aegis-server/src/session/grpc/ownserver_routes_live_tests.rs').read_text()
        body = source.split('async fn ownserver_rotation2_h2_primary_keeps_normal_mtls_and_target_gates()', 1)[1]
        self.assertIn('inner.read_to_end(&mut trailing).await.unwrap();', body)
        self.assertLess(body.index('inner.shutdown().await.unwrap();'), body.index('inner.read_to_end('))
        self.assertIn('assert!(trailing.is_empty());', body)
        self.assertIn('assert!(result.is_ok(), "{result:?}");', body)

    def test_store_and_production_clock_guards_are_not_relaxed(self):
        store = (ROOT / 'aegis-server/src/own_server_routes/store.rs').read_text()
        self.assertIn('mode() & 0o7777 != 0o700', store)
        self.assertIn('self.tick_with_clock(monotonic, 0, clock::sample)', store)
        self.assertIn('check(&before, owner, private, 8192)?', store)
        runtime = (ROOT / 'aegis-server/src/own_server_routes.rs').read_text()
        self.assertIn('store::committed_package_state()?;', runtime)
        self.assertIn('route grace requires Linux boot continuity', runtime)

    def test_device_media_preface_remains_outside_ordinary_signaling(self):
        source = (ROOT / 'aegis-webrtc/src/signaling.rs').read_text()
        ordinary = source.split('impl Signaling for OwnedBroker {', 1)[1]
        self.assertIn('_ => return Err(Error::Admission)', ordinary)
        self.assertRegex(ordinary, r'Operation::MediaDeviceAuthV2\s*\| Operation::MediaBegin')
        self.assertIn('return Err(Error::Admission)', ordinary.split('Operation::MediaDeviceAuthV2', 1)[1])
        v2 = (ROOT / 'aegis-webrtc/src/signaling/device_media.rs').read_text()
        self.assertIn('request.role != Role::Client', v2)
        self.assertIn('self.authenticate(Role::Client, &request.key)', v2)


if __name__ == '__main__':
    unittest.main()
