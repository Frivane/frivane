#!/usr/bin/env python3
"""Source contract: which paths of the Android service may end the VPN.

The Kotlin shell has no host test runner. The rules themselves live in
TunnelHold.kt and in aegis-client/src/android_connection_guard.rs; this file
checks that the service has no other way to write the user's choice or to
close the interface.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SHELL = ROOT / 'android/shell/src/org/aegis/android'


def source(name):
    text = (SHELL / name).read_text()
    text = re.sub(r'^\s*/\*.*?\*/', '', text, flags=re.S | re.M)
    return re.sub(r'//[^\n]*', '', text)


def function(text, name):
    """The body of one Kotlin function, by its braces."""
    start = re.search(r'\bfun ' + name + r'\(', text).start()
    depth = 0
    for index in range(text.index('{', start), len(text)):
        depth += {'{': 1, '}': -1}.get(text[index], 0)
        if depth == 0:
            return text[start:index + 1]
    raise AssertionError(name)


class FailClosedShell(unittest.TestCase):
    def setUp(self):
        self.service = source('AegisVpnService.kt')

    def test_only_release_turns_the_users_choice_off(self):
        off = 'Wanted.set(this, false)'
        self.assertEqual(self.service.count(off), 1)
        self.assertIn(off, function(self.service, 'release'))
        # The watchdog clears it only when the system took the consent back.
        check = function(source('AegisWatchdog.kt'), 'check')
        self.assertRegex(check, r'prepare\(context\) != null\) \{\s*Wanted\.set\(context, false\)')
        self.assertEqual(source('AegisWatchdog.kt').count('Wanted.set(context, false)'), 1)
        for path in SHELL.glob('*.kt'):
            if path.name not in ('AegisVpnService.kt', 'AegisWatchdog.kt'):
                self.assertNotRegex(source(path.name), r'Wanted\.set\([^)]*false\)', path.name)

    def test_release_has_only_the_allowed_callers(self):
        callers = {name for name in re.findall(r'\bfun (\w+)\(', self.service)
                   if name != 'release'
                   and re.search(r'(?<![\w.])release\(\)', function_or_empty(self.service, name))}
        self.assertEqual(callers, {
            'onStartCommand',  # Disconnect
            'onRevoke',        # consent withdrawn
            'connect',         # no enrollment on this phone
            'repair',          # the same, while the service was waiting
            'bringUp',         # endsVpn(): the server's refusal or no consent
            'supervise',       # the server's refusal
        })
        supervise = function(self.service, 'supervise')
        before = supervise[:supervise.index('release()')]
        self.assertIn('model != null && !model.retryAllowed', before)
        bring_up = function(self.service, 'bringUp')
        self.assertLess(bring_up.index('if (endsVpn('), bring_up.index('release()'))

    def test_a_failed_rebuild_keeps_the_old_interface(self):
        rebuild = function(self.service, 'rebuild')
        order = [rebuild.index(text) for text in (
            'nativePrepare(', 'establish(spec)', 'tun.dup()', 'nativeStop()',
            'previous?.close()', 'nativeStart(')]
        self.assertEqual(order, sorted(order))
        self.assertNotIn('shutdown()', rebuild)
        self.assertNotIn('dropGuard()', rebuild)

    def test_the_interface_closes_only_with_the_vpn(self):
        closers = {name for name in re.findall(r'\bfun (\w+)\(', self.service)
                   if 'dropGuard()' in function_or_empty(self.service, name)
                   and name != 'dropGuard'}
        self.assertEqual(closers, {'shutdown', 'onDestroy'})

    def test_an_unreadable_status_is_not_a_refusal(self):
        model = source('Model.kt')
        self.assertIn('val retryAllowed: Boolean = true', model)
        self.assertIn('optBoolean("retry_allowed", true)', model)
        hold = source('TunnelHold.kt')
        rule = function(hold, 'endsVpn')
        self.assertRegex(rule, r'Rebuild\.FAILED -> consentGone')

    def test_the_screen_and_the_tile_show_a_held_tunnel(self):
        for name in ('MainActivity.kt', 'AegisTileService.kt'):
            self.assertIn('AegisVpnService.trouble()', source(name), name)
        home = source('HomeScreen.kt')
        self.assertIn('"phase_held"', home)
        self.assertIn('text("hint_held")', home)
        tile = function(source('AegisTileService.kt'), 'onClick')
        self.assertLess(tile.index('if (model.running)'), tile.index('AegisVpnService.start('))


def function_or_empty(text, name):
    match = re.search(r'\bfun ' + name + r'\([^{=]*\{', text)
    return function(text, name) if match else ''


if __name__ == '__main__':
    unittest.main()
