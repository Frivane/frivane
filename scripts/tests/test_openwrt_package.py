#!/usr/bin/env python3
"""Контракты упаковки. Запускать на Linux-хосте тестов, без root."""
import importlib.util
import json
import os
import re
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / 'packaging/openwrt'
spec = importlib.util.spec_from_file_location('openwrt_stage', PACKAGE / 'stage.py')
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)


class PackageTests(unittest.TestCase):
    def test_disabled_default(self):
        text = (PACKAGE / 'files/aegis.config').read_text()
        self.assertIn("option enabled '0'", text)
        self.assertIn("option ipv6 'block'", text)

    def test_runtime_has_no_python_or_systemd(self):
        for folder in ('files', 'hooks', 'control/src'):
            for path in (PACKAGE / folder).iterdir():
                text = path.read_text()
                self.assertNotIn('python', text.lower(), path)
                self.assertNotIn('systemctl', text.lower(), path)
                self.assertNotIn('.service', text, path)

    def test_busybox_ash_syntax(self):
        self.assertIsNotNone(shutil.which('busybox'), 'busybox обязателен для проверки ash')
        paths = list((PACKAGE / 'hooks').iterdir())
        paths += [PACKAGE / 'files' / name for name in ('aegis.init', 'aegis.hotplug', 'aegis.firewall', 'apk-guard')]
        paths += [PACKAGE / 'luci/reload', PACKAGE / 'luci/root/usr/libexec/rpcd/aegis']
        for path in paths:
            subprocess.run(['busybox', 'ash', '-n', str(path)], check=True)

    def test_gateway_is_mandatory(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith('AEGIS_OPENWRT_')}
        result = subprocess.run(['bash', str(ROOT / 'scripts/release/build-openwrt-package.sh'),
                                 'x86_64', '/absent', '/absent', '/absent'],
                                env=env, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('AEGIS_OPENWRT_GATEWAY', result.stderr)

    def test_elf_architecture_and_dynamic_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'not-elf'
            path.write_text('fixture')
            with self.assertRaises(ValueError):
                stage.static_elf(path, 'x86_64')
        native = {'x86_64': 'x86_64', 'aarch64': 'aarch64'}.get(os.uname().machine)
        if native:
            other = 'aarch64' if native == 'x86_64' else 'x86_64'
            with self.assertRaises(ValueError):
                stage.static_elf(Path('/bin/true'), other)
            with self.assertRaises(ValueError):
                stage.static_elf(Path('/bin/true'), native)

    def test_copy_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'file').write_text('fixture')
            (root / 'link').symlink_to('file')
            with self.assertRaises(ValueError):
                stage.copy(root / 'link', root / 'out', 0o600)

    def test_staged_inventory_and_permissions(self):
        # ELF и генератор лицензий проверяются отдельно; здесь только раскладка.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'binary'
            binary.write_bytes(b'unit-test-only')
            gcc = root / 'gcc'
            gcc.mkdir()
            for name in ('COPYING3', 'COPYING.RUNTIME'):
                (gcc / name).write_text('test fixture')
            out = root / 'package'
            args = SimpleNamespace(arch='x86_64', client=binary, gateway=binary, control=binary,
                gateway_legal=ROOT, gcc_legal=gcc, musl_copyright=ROOT / 'packaging/licenses/musl/COPYRIGHT',
                musl_sha256='0' * 64, output=out,
                format='apk', version='0.3.51-r1', package_arch='x86_64')

            def legal(command, **_):
                if '--output' in command:
                    destination = Path(command[command.index('--output') + 1])
                    destination.mkdir(parents=True)
                    for name in ('LICENSE-MIT', 'LICENSE-APACHE', 'NOTICE', 'THIRD-PARTY-NOTICES'):
                        stage.copy(ROOT / name, destination / name, 0o644)

            with patch.object(stage, 'static_elf'), patch.object(stage.subprocess, 'run', side_effect=legal), \
                    patch('builtins.print'):
                stage.stage(args)
            for name in ('aegis-client', 'aegis-openwrt-gateway', 'aegis-openwrt-control'):
                self.assertEqual(stat.S_IMODE((out / 'usr/sbin' / name).stat().st_mode), 0o755)
            for name, mode in [('etc/aegis', 0o700), ('etc/config/aegis', 0o600),
                               ('etc/init.d/aegis', 0o755), ('etc/apk/commit_hooks.d/aegis', 0o755)]:
                self.assertEqual(stat.S_IMODE((out / name).stat().st_mode), mode)
            self.assertFalse(list(out.rglob('*.py')))
            self.assertFalse(list(out.rglob('*.service')))
            self.assertTrue((out / 'usr/share/doc/aegis/gateway/NOTICE').is_file())

    def test_capabilities_and_sysupgrade(self):
        caps = json.loads((PACKAGE / 'files/capabilities.json').read_text())
        # Без CAP_NET_BIND_SERVICE нельзя ответить дому с порта 53 или 443.
        wanted = ['CAP_NET_RAW', 'CAP_NET_BIND_SERVICE']
        for kind in ('bounding', 'effective', 'permitted', 'inheritable', 'ambient'):
            self.assertEqual(caps[kind], wanted, kind)
        keep = (PACKAGE / 'files/aegis.keep').read_text().splitlines()
        for name in ['/etc/aegis/', '/etc/config/aegis', '/etc/init.d/aegis',
                     '/usr/share/nftables.d/ruleset-pre/90-aegis-gateway.nft',
                     '/usr/sbin/aegis-openwrt-gateway', '/usr/sbin/aegis-openwrt-control']:
            self.assertIn(name, keep)

    def service(self, enabled='1', fail='none', action='start', network='1'):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake = root / 'fake'
            fake.write_text('#!/bin/sh\necho "$*"\n[ "$1" != "$FAIL" ]\n')
            fake.chmod(0o755)
            (root / 'client.toml').write_text('test fixture')
            source = (PACKAGE / 'files/aegis.init').read_text()
            for program in ('/usr/sbin/aegis-openwrt-gateway', '/usr/sbin/aegis-openwrt-control', '/sbin/ujail'):
                source = source.replace(program, str(fake))
            source = source.replace('/etc/aegis/client.toml', str(root / 'client.toml'))
            source = source.replace('sleep 1', ':')
            prelude = '''
config_load() { :; }
config_get_bool() { enabled="$ENABLED"; }
config_get() { config_path="$CONFIG"; }
procd_open_instance() { :; }
procd_close_instance() { :; }
procd_set_param() { echo "procd $*"; }
procd_add_jail() { :; }
procd_kill() { echo "kill $2"; }
procd_add_jail_mount() { :; }
procd_add_jail_mount_rw() { :; }
ubus() { [ "$NETWORK" != 0 ]; }
'''
            ending = 'start_service; service_started' if action == 'start' else 'stop_service'
            script = root / 'test.sh'
            script.write_text(prelude + source + '\n' + ending + '\n')
            return subprocess.run(['busybox', 'ash', str(script)], text=True, capture_output=True,
                env={**os.environ, 'ENABLED': enabled, 'FAIL': fail, 'NETWORK': network, 'CONFIG': str(root / 'client.toml')})

    def test_service_order(self):
        result = self.service()
        self.assertEqual(result.returncode, 0, result.stderr)
        text = result.stdout
        self.assertLess(text.index('early'), text.index('close'))
        self.assertLess(text.index('close'), text.index('procd command /usr/sbin/aegis-client'))
        self.assertLess(text.index('procd command'), text.rindex('apply'))
        self.assertIn('procd user aegis-gateway', text)
        self.assertIn('procd respawn 3600 5 5', text)

    def test_disabled_does_not_change_network(self):
        self.assertEqual(self.service(enabled='0').stdout, '')

    def test_failed_close_leaves_apply_to_guard(self):
        # OW-1: close зависит от netifd, uci и dnsmasq; его отказ после early не оставляет
        # роутер без сторожа. Запрет уже стоит, уточнение и apply выполнит сторож.
        result = self.service(fail='close')
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(lines[0], 'early')
        self.assertIn('close', lines)
        self.assertNotIn('check', lines)
        self.assertNotIn('apply', lines)
        self.assertEqual(lines[-1], 'wake')
        self.assertTrue(re.search(r'^procd command \S+/fake guard$', result.stdout, re.M))
        self.assertIn('procd command /usr/sbin/aegis-client --config /var/run/aegis/client/client.toml --no-runtime-events', lines)

    def test_failed_early_declares_guard_and_reports_failure(self):
        # Отказ самой установки запрета — отказ службы; клиент не объявляется,
        # сторож объявлен и разбужен, чтобы повторять закрытие.
        result = self.service(fail='early')
        self.assertNotEqual(result.returncode, 0)
        lines = result.stdout.splitlines()
        self.assertEqual(lines[0], 'early')
        self.assertTrue(re.search(r'^procd command \S+/fake guard$', result.stdout, re.M))
        self.assertNotIn('procd command /usr/sbin/aegis-client', result.stdout)
        for command in ('close', 'check', 'apply', 'runtime-prepare'):
            self.assertNotIn(command, lines)
        self.assertEqual(lines[-1], 'wake')

    def test_stop_keeps_closed(self):
        # Сторож останавливается до close и не включает захват снова.
        self.assertEqual(self.service(action='stop').stdout.split(), ['kill', 'guard', 'close'])

    def test_guard_instance_runs_gateway_guard(self):
        # Путь шлюза в этом тесте заменён заглушкой fake.
        text = self.service().stdout
        guard = re.search(r'^procd command \S+/fake guard$', text, re.M)
        self.assertIsNotNone(guard, text)
        # Сторож объявляется сразу после early, до проверок, которые могут отказать.
        self.assertLess(text.index('early'), guard.start())
        self.assertLess(guard.start(), text.index('close'))
        self.assertLess(guard.start(), text.index('procd command /usr/sbin/aegis-client'))

    def test_client_output_reaches_logd_without_diagnostic_logs(self):
        # Причина выхода клиента видна в logread; подробная диагностика с адресами не включается.
        text = self.service().stdout
        start = text.index('procd command /usr/sbin/aegis-client')
        client = text[start:]
        self.assertIn('procd stdout 1', client)
        self.assertIn('procd stderr 1', client)
        self.assertNotIn('--diagnostic-logs', text)
        self.assertNotIn('RUST_LOG', text)

    def test_early_boot_without_netifd_declares_instances_and_leaves_apply_to_guard(self):
        result = self.service(network='0')
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(lines[0], 'early')
        self.assertNotIn('close', lines)
        self.assertNotIn('check', lines)
        self.assertNotIn('apply', lines)
        self.assertEqual(lines[-1], 'wake')
        self.assertIn('procd command /usr/sbin/aegis-client --config /var/run/aegis/client/client.toml --no-runtime-events', lines)

    def test_apply_retry_is_bounded(self):
        result = self.service(fail='apply')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout.splitlines().count('apply'), 30)
        self.assertNotIn('remove', result.stdout)

    def test_hotplug_only_closes_and_wakes_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = (PACKAGE / 'files/aegis.hotplug').read_text()
            source = source.replace('/sbin/uci -q get aegis.main.enabled', 'echo 1')
            source = source.replace('/usr/sbin/aegis-openwrt-gateway', 'gateway')
            source = source.replace('/etc/init.d/aegis', 'service')
            prelude = ('gateway() { echo "$1"; [ "$1" != "$FAIL" ]; }\n'
                       'service() { echo "$1"; [ "$1" != running ]; }\n')
            script = root / 'hotplug'
            script.write_text(prelude + source)
            for fail, expected in [('none', ['close', 'wake']),
                                   ('close', ['close'])]:
                result = subprocess.run(['busybox', 'ash', str(script)],
                    env={**os.environ, 'ACTION': 'ifup', 'FAIL': fail},
                    capture_output=True, text=True)
                self.assertEqual(result.stdout.splitlines(), expected)
        hotplug = (PACKAGE / 'files/aegis.hotplug').read_text()
        self.assertNotIn('gateway apply', hotplug)
        commands = '\n'.join(l for l in hotplug.splitlines() if not l.lstrip().startswith('#'))
        self.assertNotIn('/etc/init.d/aegis', commands, 'хотплаг не запускает службу')


if __name__ == '__main__':
    unittest.main()
