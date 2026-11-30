"""Admit only the release's exact client unit bytes before installer writes."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = (ROOT / 'packaging/systemd/aegis-client.service').read_bytes()
INSTALL = (ROOT / 'install.sh').read_text()
MARKERS = ('ENV_FILE', 'STATE_DIR', 'BIN', 'CONFIG', 'RUNTIME_EVENTS_JSONL')
FUNCTION_NAMES = ('cleanup_temp_paths', 'install_exit', 'render_template',
                  'install_client_systemd_asset', 'validate_client_unit_template')


def function(name):
    return re.search(r'^' + name + r'\(\) \{\n.*?^\}', INSTALL, re.M | re.S)[0]


FUNCTIONS = '\n'.join(function(name) for name in FUNCTION_NAMES)
DIRECT = r'''set -euo pipefail
ROOT="$1"; SYSTEMD_DIR=/etc/systemd/system; ENV_DIR=/etc/default; DEVICE_ONLINE=1
TEMP_PATHS=(); INSTALL_FAILURE_PHASE=client_install
require_role_dependencies() { :; }
require_asset() { [[ -f "$1" ]]; }
device_install_online_public_bundle() {
  printf bundle > "$ROOT/writes/bundle"
  DEVICE_ONLINE_BUNDLE=/etc/aegis/client/device-bundle
}
install_copy_file() { cp "$1" "$ROOT/writes/env"; }
install_text_file() { printf '%s\n' "$3" > "$ROOT/writes/unit"; }
'''
CALL = r'''
trap install_exit EXIT
install_client_systemd_asset /usr/local/bin/aegis-client /etc/aegis/client/aegis.toml /var/lib/aegis-client /var/log/aegis-client/runtime-events.jsonl
'''
STOP = '\nif [[ "${RESUME_ENROLLED_RESIDUE}" == 1 && -n "${DEVICE_INVITATION_FILE:-}" ]]; then'
PREFIX = INSTALL[:INSTALL.index(STOP)] + "\nprintf 'TEMPLATE_ADMITTED\\n'\nexit 0\n"
PATHS = (('client', '--profile', 'full-wide-tun'),
         ('client', '--profile', 'socks-only'), ('server',),
         ('client', '--profile', 'full-wide-tun', '--upgrade'),
         ('client', '--profile', 'socks-only', '--upgrade'), ('server', '--upgrade'))


def negative_templates():
    rendered = TEMPLATE
    cases = {
        'changed_comment_byte': TEMPLATE.replace(b'Rendered', b'rendered', 1),
        'empty': b'',
        'extra_final_byte': TEMPLATE + b'x',
        'extra_final_newline': TEMPLATE + b'\n',
        'missing_final_newline': TEMPLATE[:-1],
        'crlf': TEMPLATE.replace(b'\n', b'\r\n'),
        'nul': TEMPLATE + b'\0',
        'symlink': TEMPLATE,
        'missing': None,
        'directory': None,
        'physical_line_limit': b'#' + b'x' * 1048577 + b'\n' + TEMPLATE,
        'logical_line_limit': TEMPLATE + b'\nDescription=' + (b'x' * 131072 + b'\\\n') * 9,
    }
    for label, character in (('tab', b'\t'), ('quote', b'"'),
                             ('backslash', b'\\'), ('control', b'\x01')):
        cases[label + '_section'] = TEMPLATE + b'\n[Bad' + character + b'Section]\n'
    for marker in MARKERS:
        token = ('__AEGIS_CLIENT_' + marker + '__').encode()
        cases['partial_' + marker.lower()] = TEMPLATE.replace(token, b'/rendered')
        rendered = rendered.replace(token, b'/rendered')
    cases['rendered'] = rendered
    return cases


NEGATIVE_TEMPLATES = negative_templates()


def fixture(root, template=TEMPLATE, kind='file'):
    unit = root / 'packaging/systemd/aegis-client.service'
    unit.parent.mkdir(parents=True)
    if kind == 'directory':
        unit.mkdir()
    elif kind == 'symlink':
        target = root / 'original.service'
        target.write_bytes(template)
        unit.symlink_to(target)
    elif template is not None:
        unit.write_bytes(template)
    env = root / 'packaging/env/aegis-client.env.example'
    env.parent.mkdir()
    env.write_bytes(b'fixture environment\n')
    (root / 'writes').mkdir()


def snapshot(root):
    return {str(p.relative_to(root)): ('link', os.readlink(p)) if p.is_symlink()
            else p.read_bytes() if p.is_file() else None for p in root.rglob('*')}


class ClientUnitTemplate(unittest.TestCase):
    def assert_refused(self, name, template):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture(root, template, name)
            (root / 'install.sh').write_text(INSTALL)
            before = snapshot(root)
            direct = subprocess.run(['bash', '-c', DIRECT + FUNCTIONS + CALL,
                                     'fixture', str(root)], capture_output=True, text=True)
            self.assertEqual(snapshot(root), before, direct.stderr)
            self.assertEqual(direct.returncode, 2, direct.stderr)
            self.assertIn('AEGIS_INSTALL_REFUSED phase=unit_template rc=2', direct.stderr)
            for args in (PATHS[0], PATHS[1], PATHS[3], PATHS[4]):
                with self.subTest(args=args):
                    done = subprocess.run(['bash', str(root / 'install.sh'), *args],
                                          capture_output=True, text=True,
                                          env={**os.environ, 'AEGIS_INSTALL_NONINTERACTIVE': '1'})
                    self.assertEqual(snapshot(root), before, done.stderr)
                    self.assertEqual(done.returncode, 2, done.stderr)
                    self.assertIn('AEGIS_INSTALL_REFUSED phase=unit_template rc=2', done.stderr)
                    self.assertIn('unrendered client unit template', done.stderr)

    def test_each_byte_change_refuses(self):
        # One bit changes at every offset, including comments and the final LF.
        # A single shell process exercises the real validator on every file.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture(root)
            candidates = root / 'candidates'
            candidates.mkdir()
            for offset in range(len(TEMPLATE)):
                changed = bytearray(TEMPLATE)
                changed[offset] ^= 1
                (candidates / str(offset)).write_bytes(changed)
            script = function('validate_client_unit_template') + r'''
ROOT="$1"
for candidate in "$ROOT"/candidates/*; do
  cp "$candidate" "$ROOT/packaging/systemd/aegis-client.service" || exit 1
  INSTALL_FAILURE_PHASE=none
  CLIENT_UNIT_TEMPLATE=
  validate_client_unit_template 2>/dev/null
  rc=$?
  if [[ "$rc" != 2 || "$INSTALL_FAILURE_PHASE" != unit_template ]]; then
    printf 'changed byte admitted: %s rc=%s\n' "${candidate##*/}" "$rc"
    exit 1
  fi
done
'''
            done = subprocess.run(['bash', '-c', script, 'fixture', str(root)],
                                  capture_output=True, text=True, timeout=180)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_honest_template_all_early_installation_paths(self):
        for args in PATHS:
            with self.subTest(args=args), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                fixture(root)
                (root / 'install.sh').write_text(PREFIX)
                before = snapshot(root)
                done = subprocess.run(['bash', str(root / 'install.sh'), *args],
                                      capture_output=True, text=True)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn('TEMPLATE_ADMITTED', done.stdout)
                self.assertEqual(snapshot(root), before)

    def test_honest_client_rendering_keeps_previous_bytes(self):
        for online, digest in ((0, '0e0b50a0269284fc7d3fe890c3ae204b047d3fa489b5780f841e192593e6aa72'),
                               (1, 'e399a75161b65944bf8b3ea83ab48d2aac540f230dbca788c21b7d22d26697a5')):
            with self.subTest(online=online), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                fixture(root)
                setup = DIRECT.replace('DEVICE_ONLINE=1', 'DEVICE_ONLINE=' + str(online))
                done = subprocess.run(['bash', '-c', setup + FUNCTIONS + CALL,
                                      'fixture', str(root)], capture_output=True, text=True)
                self.assertEqual(done.returncode, 0, done.stderr)
                expected = ['bundle', 'env', 'unit'] if online else ['env', 'unit']
                self.assertEqual(sorted(p.name for p in (root / 'writes').iterdir()), expected)
                self.assertEqual(hashlib.sha256((root / 'writes/unit').read_bytes()).hexdigest(), digest)
                self.assertEqual((root / 'writes/env').read_bytes(), b'fixture environment\n')

    def test_honest_server_rendering_keeps_previous_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for kind in ('systemd', 'env'):
                shutil.copytree(ROOT / 'packaging' / kind, root / 'packaging' / kind)
            (root / 'writes').mkdir()
            command = '\ninstall_server_service_assets /usr/local/bin/aegis-server /etc/aegis/server.toml /var/lib/aegis-server aegis aegis\n'
            done = subprocess.run(['bash', '-c', DIRECT + function('render_template') + '\n' +
                                   function('install_server_service_assets') + command,
                                   'fixture', str(root)], capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(sorted(p.name for p in (root / 'writes').iterdir()), ['env', 'unit'])
            self.assertEqual(hashlib.sha256((root / 'writes/unit').read_bytes()).hexdigest(),
                             '14b5f9c9a8b46e56c7c288815e1125753e363a08487e7e1cd686ac9e460b10cf')


def negative_test(name, template):
    def test(self):
        self.assert_refused(name, template)
    return test


for case_name, case_template in NEGATIVE_TEMPLATES.items():
    setattr(ClientUnitTemplate, 'test_refuses_' + case_name, negative_test(case_name, case_template))


if __name__ == '__main__':
    unittest.main()
