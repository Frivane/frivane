#!/usr/bin/env python3
"""Offline source/provenance checks only; Rust behavioral tests are separate."""
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Coherence(unittest.TestCase):
    def test_mobile_never_falls_through_to_desktop_linux(self):
        source = (ROOT / 'aegis-client/src/relay/identity.rs').read_text()
        self.assertIn('ClientOs::Ios', source)
        self.assertIn('ClientOs::Android', source)
        self.assertNotIn('mobile Chrome identity requires a measured Android capture', source)
        self.assertIn('android::identity_for_profile(profile)?', source)
        self.assertIn('Chrome browser TLS is not admitted on iOS', source)

    def test_measured_headers_are_wired_only_to_post_not_rustls(self):
        source = (ROOT / 'aegis-client/src/relay/identity.rs').read_text()
        self.assertIn('chrome_post_identity_headers', source)
        self.assertIn('if !settings.tls_backend.is_browser_class()', source)
        shape = (ROOT / 'aegis-client/src/relay/request_shape.rs').read_text()
        self.assertIn('identity::chrome_post_identity_headers(settings)?', shape)
        self.assertIn('headers.extend(chrome_headers)', shape)

    def test_public_capture_fixture_has_no_fabricated_mobile_measurement(self):
        file = ROOT / 'aegis-client/src/relay/identity/chrome157-fetch.json'
        self.assertTrue(file.is_file())
        data = json.loads(file.read_text())
        self.assertEqual(data['captured_platform'], 'macOS')
        self.assertEqual(data['headers']['sec-ch-ua-mobile'], '?0')
        self.assertEqual(data['headers']['sec-fetch-site'], 'same-origin')
        self.assertEqual(data['headers']['sec-fetch-mode'], 'cors')
        self.assertEqual(data['headers']['sec-fetch-dest'], 'empty')
        source = (ROOT / 'aegis-client/src/relay/identity.rs').read_text()
        section = source.split('const CHROME_157_POST:', 1)[1].split('\n];', 1)[0]
        literal = r'"(?:\\.|[^"\\])*"'
        actual = {json.loads(name): json.loads(value) for name, value in re.findall(
            r'\(\s*(' + literal + r'),\s*(' + literal + r'),?\s*\)', section)}
        expected = {key: value for key, value in data['headers'].items() if key != 'sec-ch-ua-platform'}
        self.assertEqual(actual, expected)

    def test_browser_rules_live_outside_the_large_policy_module(self):
        source = (ROOT / 'aegis-client/src/relay/policy.rs').read_text()
        self.assertNotIn('fn chrome_coherent_user_agent(', source)
        self.assertNotIn('fn browser_coherent_identity(', source)
        self.assertTrue((ROOT / 'aegis-client/src/relay/identity/tests.rs').is_file())


if __name__ == '__main__':
    unittest.main()
