"""Cross-crate source boundary for an explicit selected D6 owner."""

import os
from pathlib import Path
import unittest


ROOT = Path(os.environ.get(
    'AEGIS_D6_CONTRACT_SOURCE_ROOT',
    str(Path(__file__).resolve().parents[2])))


class InstalledD6ProfileBoundary(unittest.TestCase):
    def test_operator_sfu_has_prebroker_guard_and_no_second_identity_source(self):
        source = (ROOT / 'aegis-client/src/webrtc.rs').read_text()
        load = source[source.index('fn load('):source.index('async fn session(')]
        self.assertIn('load_with_profile(path, None)', load)
        self.assertIn('admit_d6_profile_selection(cfg.browser_profile_id.as_deref())?', load)
        self.assertIn('cfg.browser_profile_id = selected_id.map(str::to_owned);', load)
        sfu = source[source.index('async fn session_sfu('):source.index('pub async fn run(')]
        self.assertIn('SfuLiveKitClient::connect_verified_with_profile(', sfu)
        self.assertIn('with_admitted_d6_profile(cfg.browser_profile_id.as_deref(), || {', sfu)
        self.assertLess(sfu.index('with_admitted_d6_profile(cfg.browser_profile_id.as_deref(), || {'),
                        sfu.index('connect_carrier_tcp(cfg.signaling_addr)'))
        self.assertLess(sfu.index('connect_carrier_tcp(cfg.signaling_addr)'),
                        sfu.index('SfuLiveKitClient::connect_verified_with_profile('))
        self.assertIn('cfg.browser_profile_id.as_deref(),\n            )\n            .await?', sfu)
        self.assertIn('cfg.signed_sfu_ca_pem.as_deref()', sfu)

    def test_library_rechecks_selection_before_websocket_header(self):
        source = (ROOT / 'aegis-webrtc/src/sfu_livekit.rs').read_text()
        scoped = source[source.index('pub async fn connect_verified_with_network_scoped_profile('):]
        self.assertLess(scoped.index('admit_d6_profile_selection(selected_id)?'),
                        scoped.index('append_admitted_d6_websocket_headers('))
        self.assertNotIn('crate::append_chrome_websocket_headers(&mut headers', scoped)
        binding = (ROOT / 'aegis-webrtc/src/chrome_profile_binding.rs').read_text()
        self.assertIn('ensure_chrome_capture_id(', binding)
        self.assertIn('append_chrome_websocket_headers_for_selection(out, host, key, selected_id)',
                      binding)

    def test_signed_route_refusal_remains_prebroker(self):
        source = (ROOT / 'aegis-client/src/browser_profile_admission.rs').read_text()
        check = source[source.index('pub fn check_attempt('):]
        self.assertIn('if uses_webrtc {', check)
        self.assertIn('signed browser profile has no installed D6/VP8 owner', check)
        self.assertIn('admit_d6_profile_selection(Some(selected_id))', check)
        self.assertIn('signed browser profile has no measured D6 capture', check)

    def test_sfu_capability_render_keeps_identity_config_custody(self):
        source = (ROOT / 'aegis-client/src/device_bundle_profile.rs').read_text()
        scoped = source[source.index('pub fn policy_settings_with_overlay_sfu_capability('):
                        source.index('fn policy_settings_inner(')]
        self.assertIn('clean_absolute_directory(identity)', scoped)
        self.assertIn('clean_absolute_directory(config)', scoped)
        self.assertIn('!directories_overlap(identity, config)?', scoped)

    def test_signed_media_ca_is_held_before_any_dial(self):
        source = (ROOT / 'aegis-client/src/webrtc.rs').read_text()
        session = source[source.index('async fn session_sfu('):source.index('pub async fn run(')]
        self.assertIn('cfg.signed_sfu_ca_pem.as_deref()', session)
        self.assertIn('trust_roots_from_pem(', session)
        run = source[source.index('pub async fn run('):]
        self.assertLess(run.index('bind_installed_sfu_config(&cfg, owner)?'),
                        run.index('TcpListener::bind(cfg.listen)'))


if __name__ == '__main__':
    unittest.main()
