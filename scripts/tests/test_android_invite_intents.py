#!/usr/bin/env python3
"""Source contract: what another app can make the Android app do.

Any app and any web page can send an intent to the exported activity. It may
show an invitation; it may not accept one, connect, or have a file read.
"""
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
SHELL = ROOT / 'android/shell/src/org/aegis/android'
MANIFEST = ROOT / 'android/app/src/main/AndroidManifest.xml'
NS = '{http://schemas.android.com/apk/res/android}'


def source(name):
    text = (SHELL / name).read_text()
    text = re.sub(r'^\s*/\*.*?\*/', '', text, flags=re.S | re.M)
    return re.sub(r'(?<!:)//[^\n]*', '', text)


def function(text, name):
    start = re.search(r'\bfun ' + name + r'\(', text).start()
    depth = 0
    for index in range(text.index('{', start), len(text)):
        depth += {'{': 1, '}': -1}.get(text[index], 0)
        if depth == 0:
            return text[start:index + 1]
    raise AssertionError(name)


class InviteIntents(unittest.TestCase):
    def setUp(self):
        self.main = source('MainActivity.kt')
        self.confirm = source('InviteConfirm.kt')
        self.app = ET.parse(MANIFEST).getroot().find('application')

    def test_an_invitation_link_is_shown_and_never_imported_by_itself(self):
        offer = function(self.main, 'offerInvite')
        self.assertIn('nativePreviewLink(', offer)
        for call in ('import(', 'nativeImport', 'askVpn(', 'AegisVpnService'):
            self.assertNotIn(call, offer)
        answer = function(self.main, 'answerInvite')
        self.assertLess(answer.index('if (!accept)'), answer.index('import('))
        self.assertIn('connect = false', answer)
        self.assertNotIn('askVpn(', answer)
        self.assertIn('if (connect && parsed.code == "enrolled")', function(self.main, 'import'))

    def test_only_a_view_intent_with_the_two_schemes_is_an_invitation(self):
        rule = function(self.confirm, 'invitedLink')
        self.assertIn('Intent.ACTION_VIEW', rule)
        self.assertIn('data.scheme == "aegis-invite"', rule)
        self.assertIn('data.scheme == "aegis" && data.host == "invite"', rule)
        for text in (self.main, self.confirm):
            self.assertNotRegex(text, r'"content"|"file"')
        # The one file the app reads is the one the user picked.
        self.assertEqual(self.main.count('link = false)'), 1)
        self.assertIn('link = false)', self.main[:self.main.index('fun onCreate')])

    def test_connect_on_open_belongs_to_the_tile_alone(self):
        for path in SHELL.glob('*.kt'):
            self.assertNotIn('start_tunnel', source(path.name), path.name)
        self.assertIn('TILE_ENTRY', function(source('AegisTileService.kt'), 'openApp'))
        entry = re.search(r'TILE_ENTRY = "org\.aegis\.android(\.\w+)"', self.confirm).group(1)
        rows = [row for row in self.app.findall('activity-alias')
                if row.attrib[NS + 'name'] == entry]
        self.assertEqual(len(rows), 1)
        alias = rows[0]
        self.assertEqual(alias.attrib[NS + 'exported'], 'false')
        self.assertEqual(alias.attrib[NS + 'targetActivity'], '.MainActivity')
        self.assertIsNone(alias.find('intent-filter'))

    def test_the_token_is_not_shown_logged_or_kept(self):
        screen = function(self.confirm, 'InviteConfirmScreen')
        self.assertNotIn('.link', screen)
        self.assertNotIn('data class InviteRequest', self.confirm)
        for text in (self.main, self.confirm):
            self.assertNotRegex(text, r'\bLog\.|println|putExtra|onSaveInstanceState')
        self.assertIn('bytes.fill(0)', function(self.main, 'import'))
        self.assertIn('request.link.fill(0)', function(self.main, 'answerInvite'))


if __name__ == '__main__':
    unittest.main()
