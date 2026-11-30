"""F32 package/unit wiring only; no systemctl, root or network execution."""
import configparser
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
TIMER = 'aegis-auto-gateway-identity.timer'


def literal(name, path):
    tree = ast.parse((ROOT / path).read_text())
    node = next(node for node in tree.body if isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == name for t in node.targets))
    return ast.literal_eval(node.value)


def unit(name):
    path = ROOT / 'packaging/systemd' / name
    if not path.is_file():
        raise AssertionError('required writer unit absent: ' + name)
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str
    parser.read_string(path.read_text())
    return parser


class GatewayWriterUnits(unittest.TestCase):
    def test_live_writer_is_rust_bounded_and_cannot_change_kernel_policy(self):
        writer = unit('aegis-auto-gateway-identity.service')
        self.assertEqual(writer['Unit'].get('PartOf'), 'aegis-auto-gateway-authority.service')
        service = writer['Service']
        self.assertEqual(service['ExecStart'], '/usr/local/bin/aegis-client device gateway-renew')
        self.assertEqual(service['ProtectSystem'], 'strict')
        self.assertEqual(service['CapabilityBoundingSet'], '')
        self.assertEqual(service['AmbientCapabilities'], '')
        self.assertEqual(service['TimeoutStartSec'], '125s')
        self.assertEqual(service['StandardOutput'], 'null')
        self.assertEqual(set(service.get('RestrictAddressFamilies', '').split()),
                         {'AF_UNIX', 'AF_INET', 'AF_NETLINK'})
        self.assertEqual(service.get('RuntimeDirectory'), 'aegis-gateway-renewal')
        self.assertEqual(service.get('RuntimeDirectoryMode'), '0700')
        self.assertEqual(service.get('RuntimeDirectoryPreserve'), 'yes')

    def test_timer_is_owned_by_authority_not_global_boot_activation(self):
        timer = unit('aegis-auto-gateway-identity.timer')
        self.assertEqual(timer['Unit']['PartOf'], 'aegis-auto-gateway-authority.service')
        self.assertEqual(timer['Timer']['OnUnitInactiveSec'], '60s')
        self.assertEqual(timer['Timer'].get('RandomizedDelaySec'), '12s')
        self.assertEqual(timer['Timer']['Unit'], 'aegis-auto-gateway-identity.service')
        self.assertNotIn('Install', timer)
        authority = (ROOT / 'packaging/systemd/aegis-auto-gateway-authority.service').read_text()
        self.assertIn('Wants=aegis-auto-gateway-identity.timer\n', authority)

    def test_timer_is_packaged_and_included_in_existing_source_custody(self):
        self.assertIn('"aegis-auto-gateway-identity.timer"', (ROOT / 'scripts/build-package-root.sh').read_text())
        controller = (ROOT / 'scripts/lib/aegis_gateway_control.py').read_text()
        self.assertIn("(IDENTITY_UNIT.with_suffix('.timer'), 65536)", controller)

    def test_timer_has_manifest_installer_and_split_package_ownership(self):
        for path in ('tools/measure/src/release_artifacts.rs',
                     'scripts/test-admin-research-delivery-split-contract.sh'):
            with self.subTest(path=path):
                self.assertIn('packaging/systemd/' + TIMER, (ROOT / path).read_text())
        self.assertIn(TIMER, literal('FRESH_CLIENT_UNITS', 'scripts/lib/aegis_installer_auto_v2.py'))
        install = (ROOT / 'install.sh').read_text()
        self.assertIn('"${ROOT}/packaging/systemd/' + TIMER + '"', install)
        self.assertIn('"${SYSTEMD_DIR}/' + TIMER + '" 0644', install)
        self.assertIn("files.add('packaging/systemd/" + TIMER + "')", install)
        self.assertIn('"etc/systemd/system/' + TIMER + '"',
                      (ROOT / 'scripts/build-split-deb-packages.sh').read_text())

    def test_timer_is_stopped_and_deleted_by_both_removers(self):
        for path in ('scripts/purge-installed-aegis.sh', 'scripts/aegis-ubuntu-uninstall.sh'):
            with self.subTest(path=path):
                text = (ROOT / path).read_text()
                self.assertIn('/etc/systemd/system/' + TIMER + ' \\', text)
                self.assertRegex(text, r'(?m)^\s+' + TIMER.replace('.', r'\.') + r'\s*$')
        self.assertIn(TIMER, literal('GATEWAY_TIMERS', 'scripts/lib/aegis_gateway_enroll.py'))
        self.assertNotIn(TIMER, literal('GATEWAY_UNITS', 'scripts/lib/aegis_gateway_enroll.py'))

    def test_pending_timer_is_in_every_gateway_actor_quiescence_tuple(self):
        tree = ast.parse((ROOT / 'scripts/lib/aegis_gateway_control.py').read_text())
        checked = 0
        for node in ast.walk(tree):
            if not isinstance(node, ast.For) or not isinstance(node.iter, (ast.Tuple, ast.List)):
                continue
            try:
                names = ast.literal_eval(node.iter)
            except (ValueError, TypeError):
                continue
            if ('aegis-auto-gateway-identity.service' in names
                    and 'aegis-auto-gateway-authority.service' in names):
                checked += 1
                self.assertIn(TIMER, names, 'actor tuple at line ' + str(node.lineno))
        self.assertGreaterEqual(checked, 6)


if __name__ == '__main__':
    unittest.main()
