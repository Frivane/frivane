#!/usr/bin/env python3
"""Контракты двух форматов пакета, страницы LuCI и источника. Linux, без root."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / 'packaging/openwrt'
sys.path[:0] = [str(PACKAGE), str(ROOT / 'scripts/lib')]
import ipk  # noqa: E402
import openwrt_fast_crates  # noqa: E402
import stage  # noqa: E402
import stage_luci  # noqa: E402

SHELL = ('set -euo pipefail; source "$1/scripts/lib/openwrt-pack.sh"; shift; ')


def fields(path):
    return dict(line.split(': ', 1) for line in path.read_text().splitlines())


class Formats(unittest.TestCase):
    def staged(self, directory, kind):
        root = Path(directory)
        binary = root / 'binary'
        binary.write_bytes(b'unit-test-only')
        gcc = root / 'gcc'
        gcc.mkdir()
        for name in ('COPYING3', 'COPYING.RUNTIME'):
            (gcc / name).write_text('test fixture')
        out = root / 'package'
        args = SimpleNamespace(arch='x86_64', client=binary, gateway=binary, control=binary,
                               gateway_legal=ROOT, gcc_legal=gcc, musl_copyright=binary,
                               musl_sha256='0' * 64, output=out, format=kind,
                               version='0.3.51-r1', package_arch='x86_64')
        with patch.object(stage, 'static_elf'), patch.object(stage.subprocess, 'run'), \
                patch('builtins.print'):
            stage.stage(args)
        return out

    def test_each_manager_gets_only_its_own_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            out = self.staged(directory, 'apk')
            self.assertFalse((out / 'CONTROL').exists())
            self.assertTrue((out / 'etc/apk/commit_hooks.d/aegis').is_file())
            self.assertIn('/etc/apk/commit_hooks.d/aegis', (out / 'lib/upgrade/keep.d/aegis').read_text())
            self.assertEqual((out / 'lib/apk/packages/frivane.rusers').read_text(),
                             'aegis-gateway:aegis-gateway\n')
        with tempfile.TemporaryDirectory() as directory:
            out = self.staged(directory, 'ipk')
            self.assertFalse((out / 'etc/apk').exists())
            self.assertFalse((out / 'lib/apk').exists())
            self.assertNotIn('/etc/apk', (out / 'lib/upgrade/keep.d/aegis').read_text())
            control = fields(out / 'CONTROL/control')
            self.assertEqual(control['Package'], 'frivane')
            for field in ('Provides', 'Replaces', 'Conflicts'):
                self.assertEqual(control[field], 'aegis')
            for command in ('client', 'openwrt-control', 'openwrt-gateway'):
                self.assertEqual(os.readlink(out / 'usr/sbin' / ('frivane-' + command)), 'aegis-' + command)
            self.assertEqual(control['Require-User'], 'aegis-gateway:aegis-gateway')
            self.assertEqual(control['Architecture'], 'x86_64')
            self.assertEqual(tuple(control['Depends'].split(', ')), ipk.DEPENDS)
            self.assertEqual((out / 'CONTROL/conffiles').read_text().splitlines(),
                             ['/etc/config/aegis', '/etc/aegis/'])
            self.assertEqual({path.name for path in (out / 'CONTROL').iterdir()},
                             {'control', 'conffiles', 'postinst', 'prerm'})
            for name in ('postinst', 'prerm'):
                self.assertEqual(stat.S_IMODE((out / 'CONTROL' / name).stat().st_mode), 0o755)

    def test_package_arch_belongs_to_the_program(self):
        for arch, wrong in (('x86_64', 'aarch64_generic'), ('aarch64', 'x86_64'),
                            ('armv7', 'aarch64_cortex-a53'), ('armv7', 'arm_arm926ej-s')):
            with self.assertRaises(ValueError):
                stage.stage(SimpleNamespace(arch=arch, package_arch=wrong))

    def test_control_rejects_injection(self):
        good = ('aegis', '0.3.51-r1', 'x86_64', ipk.DEPENDS, 'text')
        self.assertIn('Package: aegis\n', ipk.control(*good))
        for index, value in ((0, 'a b'), (0, 'a\nEssential: yes'), (1, '0.3.51'),
                             (1, '0.3.51-r1\n'), (2, 'x86_64\n'), (3, ('uci\nx',)), (4, 'a\nb')):
            bad = list(good)
            bad[index] = value
            with self.assertRaises(ValueError, msg=repr(value)):
                ipk.control(*bad)

    def test_packages_refuse_image_builder(self):
        result = subprocess.run(['/bin/sh', str(PACKAGE / 'hooks/post-install')],
                                env={**os.environ, 'IPKG_INSTROOT': '/image'},
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn('работающий роутер', result.stderr)

    def test_opkg_removal_stops_at_the_first_refusal(self):
        source = (PACKAGE / 'hooks/prerm-opkg').read_text()
        for guard, upgrade, expected in ((1, '0', ['opkg-guard']),
                                         (0, '0', ['opkg-guard', 'disable', 'stop']),
                                         (0, '1', ['opkg-guard', 'stop'])):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                log = root / 'log'
                for name, code in (('control', guard), ('service', 0)):
                    (root / name).write_text(f'#!/bin/sh\necho "$1" >> {log}\nexit {code}\n')
                    (root / name).chmod(0o755)
                script = root / 'prerm'
                script.write_text(source.replace('/usr/sbin/aegis-openwrt-control', str(root / 'control'))
                                  .replace('/etc/init.d/aegis', str(root / 'service')))
                result = subprocess.run(['/bin/sh', str(script)],
                                        env={**os.environ, 'PKG_UPGRADE': upgrade})
                self.assertEqual(result.returncode, guard)
                self.assertEqual(log.read_text().splitlines(), expected)


class Page(unittest.TestCase):
    def test_inventory_is_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            for kind in ('apk', 'ipk'):
                out = Path(directory) / kind
                stage_luci.stage(out, kind, '0.3.51-r1')
                self.assertEqual(stat.S_IMODE((out / 'usr/libexec/rpcd/aegis').stat().st_mode), 0o755)
                self.assertTrue((out / 'usr/share/doc/luci-app-frivane/LICENSE-MIT').is_file())
                self.assertEqual((out / 'CONTROL').exists(), kind == 'ipk')
            self.assertEqual(fields(out / 'CONTROL/control')['Architecture'], 'all')
        with patch.dict(stage_luci.FILES, {'extra': 0o644}), tempfile.TemporaryDirectory() as directory, \
                self.assertRaises(ValueError):
            stage_luci.stage(Path(directory) / 'out', 'apk', '0.3.51-r1')

    def test_opkg_removal_leaves_no_page_directories(self):
        # 24.10.8: после opkg remove оставался пустой каталог view/aegis.
        own = {str(Path(name).parent) for name in stage_luci.FILES if 'aegis' in Path(name).parent.name}
        own.add('usr/share/doc/luci-app-frivane')
        line = next(l for l in (PACKAGE / 'luci/reload').read_text().splitlines() if l.startswith('rmdir '))
        self.assertEqual(set(line.split()[1:-3]), {'/' + d for d in own})

    def test_methods_agree_between_program_rights_and_page(self):
        base = PACKAGE / 'luci/root'
        acl = json.loads((base / 'usr/share/rpcd/acl.d/luci-app-aegis.json').read_text())['luci-app-aegis']
        read = set(acl['read']['ubus']['aegis'])
        write = set(acl['write']['ubus']['aegis'])
        self.assertEqual(read, {'status'}, 'Право чтения не должно менять сеть')
        source = (PACKAGE / 'control/src/rpc.rs').read_text()
        page = (base / 'www/luci-static/resources/view/aegis/main.js').read_text()
        for name in read | write:
            self.assertIn(f'"{name}"', source)
            self.assertRegex(page, rf"['\"]{name}['\"]")

    def test_page_never_builds_html_or_loads_foreign_code(self):
        for path in (PACKAGE / 'luci/root/www').rglob('*.js'):
            text = path.read_text()
            for word in ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(',
                         'http://', 'https://', 'localStorage', 'sessionStorage', 'console.'):
                self.assertNotIn(word, text, path)


class Release(unittest.TestCase):
    def shell(self, body, *args):
        return subprocess.run(['bash', '-c', SHELL + body, '_', str(ROOT), *map(str, args)],
                              capture_output=True, text=True)

    def test_usign_padding_lengths(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'Packages'
            for size in range(128, 256):
                path.write_bytes(b'x' * size)
                self.assertEqual(self.shell('openwrt_usign_padding "$1"', path).returncode, 0)
                self.assertEqual(path.stat().st_size - size, 2 if (64 + size) % 128 in (110, 111) else 0)

    def test_version_is_strict(self):
        for value, good in (('0.3.52-r1', True), ('0.3.52', False), ('0.3.52-r1 x', False), ('$(id)', False)):
            result = subprocess.run(['bash', '-c', SHELL + 'openwrt_version "$1"', '_', str(ROOT), str(ROOT)],
                                    env={**os.environ, 'AEGIS_OPENWRT_VERSION': value},
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode == 0, good, value)

    def test_unknown_sdk_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(self.shell('openwrt_sdk_format "$1"', directory).returncode, 66)
            (Path(directory) / 'scripts').mkdir()
            (Path(directory) / 'scripts/ipkg-build').touch()
            self.assertEqual(self.shell('openwrt_sdk_format "$1"', directory).stdout, 'ipk\n')

    def test_small_profile_keeps_ciphers_fast(self):
        names = {item.split(':')[0] for item in openwrt_fast_crates.crates(ROOT / 'Cargo.lock')}
        self.assertLessEqual({'aws-lc-sys', 'chacha20poly1305', 'poly1305', 'chacha20', 'blake2'}, names)
        script = (ROOT / 'scripts/release/build-openwrt-client.sh').read_text()
        self.assertNotIn('panic', script, 'Закрытие туннеля зависит от panic=unwind')

    def test_no_signing_key_in_sources(self):
        tracked = subprocess.run(['git', 'ls-files', 'packaging/openwrt', 'scripts/release', 'scripts/qa/openwrt'],
                                 cwd=ROOT, check=True, capture_output=True, text=True).stdout.split()
        self.assertTrue(tracked)
        for name in tracked:
            text = (ROOT / name).read_bytes()
            self.assertIsNone(re.search(rb'BEGIN (EC |OPENSSH |RSA )?PRIVATE KEY|^RWRC', text, re.M), name)


if __name__ == '__main__':
    unittest.main()
