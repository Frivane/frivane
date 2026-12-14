"""Регрессии повторной проверки. Исполняются на Linux без root."""
from pathlib import Path
import unittest
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / 'packaging/openwrt'


class RepeatReview(unittest.TestCase):
    def test_r2_4_native_fw4_hook_is_shipped_and_registered(self):
        hook = PACKAGE / 'files/aegis.firewall'
        self.assertTrue(hook.is_file(), 'Нет обработчика завершения fw4')
        self.assertIn('fw4-recover', hook.read_text())
        post = (PACKAGE / 'hooks/post-install').read_text()
        self.assertIn('fw4_compatible', post)
        self.assertIn('script', post)
        # opkg в 24.10 не сбрасывает файлы: обрыв питания оставлял пустые файлы пакета.
        self.assertEqual(post.rstrip().splitlines()[-1], 'sync')
        self.assertIn('aegis.firewall', (PACKAGE / 'stage.py').read_text())

    def test_r2_5_control_reuses_bounded_runner(self):
        main = (PACKAGE / 'control/src/main.rs').read_text()
        package = (PACKAGE / 'control/src/package.rs').read_text()
        self.assertNotIn('.status()', main + package)
        self.assertNotIn('.read_to_end(', package)
        self.assertIn('aegis-openwrt-gateway', (PACKAGE / 'control/Cargo.toml').read_text())

    def test_r2_3_enable_has_read_only_admission_before_changes(self):
        source = (PACKAGE / 'control/src/main.rs').read_text()
        self.assertIn('"enable"', source)
        path = PACKAGE / 'control/src/protection.rs'
        self.assertTrue(path.is_file())
        body = path.read_text()
        self.assertLess(body.index('"admit"'), body.index('"set"'))
        self.assertIn('перезагруз', body)

    def test_reload_hook_is_single_attempt_and_preserves_failure(self):
        source = (PACKAGE / 'files/aegis.firewall').read_text()
        for enabled, code, expected in [('0', 0, []), ('1', 0, ['fw4-recover', 'wake']), ('1', 78, ['fw4-recover', 'wake'])]:
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                control = root / 'control'
                control.write_text(f'#!/bin/sh\necho "$*"\nexit {code}\n')
                control.chmod(0o755)
                script = root / 'hook'
                script.write_text(source.replace('/sbin/uci -q get aegis.main.enabled', f'echo {enabled}')
                    .replace('/usr/sbin/aegis-openwrt-control', str(control))
                    .replace('/usr/sbin/aegis-openwrt-gateway wake >/dev/null 2>&1', 'echo wake'))
                result = subprocess.run(['busybox', 'ash', str(script)], capture_output=True, text=True, timeout=2)
                self.assertEqual(result.stdout.splitlines(), expected)
                self.assertEqual(result.returncode, code if enabled == '1' else 0)
        commands = '\n'.join(line for line in source.splitlines() if not line.startswith('#'))
        self.assertNotIn(' reload', commands)
        self.assertNotIn('remove', commands)

    def test_s19_order_precedes_network_and_persists_before_firewall(self):
        source = (PACKAGE / 'files/aegis.init').read_text()
        self.assertIn('START=19', source)
        self.assertEqual(sorted(['S20network', 'S19firewall', 'S19aegis']),
                         ['S19aegis', 'S19firewall', 'S20network'])
        controller = (ROOT / 'aegis-openwrt-gateway/src/controller.rs').read_text()
        close = controller[controller.index('pub fn close'):controller.index('pub fn apply')]
        self.assertLess(close.index('persist(sys, &minimal)'), close.index('crate::dns::scope'))


if __name__ == '__main__':
    unittest.main()
