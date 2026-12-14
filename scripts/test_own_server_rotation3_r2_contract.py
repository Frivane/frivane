#!/usr/bin/env python3
"""Inert wiring checks only; not Rust, JWT, TLS or installed acceptance."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


def text(path):
    return (ROOT / path).read_text()


class Rotation3R2(unittest.TestCase):
    def test_intermediary_retrieves_session_proof_and_wraps_real_issuer(self):
        self.assertIn('.take_connect_device_media(', text('aegis-server/src/webrtc/runtime.rs'))
        bootstrap = text('aegis-server/src/sfu_bootstrap.rs')
        product = bootstrap.split('pub(crate) async fn take_connect_device_media(', 1)[1]
        self.assertIn('device_admission::connect(self.broker, self.issuer', product)
        source = text('aegis-server/src/sfu_bootstrap/device_admission.rs')
        issue = source.split('pub(super) fn issue(', 1)[1].split('fn checked_issue', 1)[0]
        self.assertLess(issue.index('media_device_authorization('), issue.index('take_claimed_media_v1('))
        self.assertIn('checked_issue(&authorization', issue)
        self.assertIn('issuer.issue_for_authenticated_v1(descriptor)', issue)
        checked = source.split('fn checked_issue', 1)[1].split('pub(super) async fn connect', 1)[0]
        self.assertEqual(checked.count('authorization.check_current()?'), 2)
        self.assertLess(checked.index('authorization.check_current()?'), checked.index('callback()?'))
        self.assertGreater(checked.rindex('authorization.check_current()?'), checked.index('callback()?'))

    def test_broker_proof_is_local_bound_and_published_before_claim_wakeup(self):
        source = text('aegis-webrtc/src/signaling.rs')
        begin = source.split('fn begin_media_with_device(', 1)[1].split('pub async fn claim_media_v1', 1)[0]
        self.assertLess(begin.index('device,'), begin.index('self.changed.notify_waiters()'))
        self.assertIn('self.check_media_device_binding(session, issuer.device_authorization().as_ref())?', source)
        auth = text('aegis-webrtc/src/signaling/device_media/authorization.rs')
        for required in ('Arc::ptr_eq(expected, actual)', 'role != Role::Intermediary',
                         'claim != Some(entry.claim)', 'entry.device.clone().ok_or(Error::Admission)'):
            self.assertIn(required, auth)
        server = text('aegis-server/src/sfu_device_admission.rs')
        self.assertLess(server.index('device.accept_with_lease(tls)'), server.index('Arc::new(DeviceAuthorization('))

    def test_join_forwarding_and_pump_cancellation_keep_authorization(self):
        source = text('aegis-server/src/sfu_bootstrap/device_admission.rs')
        connect = source.split('pub(super) async fn connect', 1)[1].split('pub(crate) struct DeviceMediaSession', 1)[0]
        self.assertIn('authorization.revoked()', connect)
        self.assertIn('authorization.check_current()?', connect)
        self.assertIn('self.0.abort();', source)
        body = text('aegis-server/src/sfu_bootstrap.rs').split('pub(crate) async fn serve_inner_tls(', 1)[1]
        body = body.split('impl std::fmt::Debug for IssuedMedia', 1)[0]
        self.assertEqual(body.count('authorization.revoked()'), 2)
        self.assertIn('AbortWorker(worker.abort_handle())', body)
        self.assertIn('serve_device_carrier_with_logging(', body)

    def test_linux_and_extension_preflight_precede_media_begin(self):
        linux = text('aegis-client/src/webrtc/sfu_session.rs').split('async fn session_sfu(', 1)[1]
        self.assertLess(linux.index('begin_media_device_v2('), linux.index('identity.connect(tls)'))
        self.assertLess(linux.index('identity.connect(tls)'), linux.index('Operation::MediaBegin'))
        owner = text('tools/macos/aegis-network-extension/src/sfu_media_owner.rs')
        self.assertLess(owner.index('broker_device::authenticate('), owner.index('TlsSignalingClient::new(broker_tls)'))
        self.assertLess(owner.index('TlsSignalingClient::new(broker_tls)'), owner.index('Operation::MediaBegin'))
        helper = text('tools/macos/aegis-network-extension/src/sfu_media_owner/broker_device.rs')
        self.assertLess(helper.index('begin_media_device_v2('), helper.index('device.connect(tls)'))
        self.assertIn('timeout_at(deadline, device.connect(tls))', helper)
        self.assertNotIn('Duration::from_secs', helper)

    def test_preface_never_becomes_an_ordinary_broker_operation(self):
        source = text('aegis-webrtc/src/signaling.rs').split('impl Signaling for OwnedBroker', 1)[1]
        self.assertIn('_ => return Err(Error::Admission)', source)
        self.assertRegex(source, r'Operation::MediaDeviceAuthV2\s*\| Operation::MediaBegin')
        bootstrap = text('aegis-server/src/sfu_bootstrap.rs')
        self.assertNotIn('pub fn issue_for_authenticated_v1(', bootstrap)
        for method in ('fn start(', 'fn take(', 'async fn take_and_connect('):
            self.assertRegex(bootstrap, r'#\[cfg\(test\)\]\s+pub\(crate\) ' + re.escape(method))


if __name__ == '__main__':
    unittest.main()
