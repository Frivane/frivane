#!/usr/bin/env python3
"""(b) Purge of the explicit device role uses the guard's recover teardown,
never the AUTO coordinator that requires AUTO control."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = (ROOT / 'scripts/aegis-ubuntu-uninstall.sh').read_text()
MANUAL = (ROOT / 'scripts/lib/aegis-ubuntu-manual-purge.sh').read_text()
GUARD = (ROOT / 'scripts/aegis-device-egress-guard.sh').read_text()
SPLIT = '/var/lib/aegis-install/client/device-guard.conf.auto-lease-split'
MARKER = 'capture-recovery-in-progress-v1\n'


def function(name, text=None):
    bodies = (SCRIPT, MANUAL) if text is None else (text,)
    needle = '\n%s() {\n' % name
    for body in bodies:
        start = body.find(needle)
        if start != -1:
            return body[start + 1:body.index('\n}\n', start) + 3]
    raise ValueError(name)


# systemd 255 (verified on Ubuntu 24.04): stopping a unit whose file was
# removed and which is inactive after daemon-reload fails with "not loaded"
# (rc 5); a still-running removed unit stops normally.
SYSTEMCTL = '''systemctl() {
  echo "$*" >> "$CALLS"
  case "$1" in
    stop) if [[ "$MONITOR" == removed ]]; then echo "Failed to stop $2: Unit $2 not loaded." >&2; return 5; fi
          MONITOR=inactive; return 0;;
    show) case "$*" in
            *ActiveState*) [[ "$MONITOR" == removed ]] && echo inactive || echo "$MONITOR";;
            *LoadState*) [[ "$MONITOR" == removed ]] && echo not-found || echo loaded;;
            *MainPID*) [[ "$MONITOR" == active ]] && echo 4242 || echo 0;;
          esac;;
  esac
  return 0
}
'''


class ExplicitDeviceRoute(unittest.TestCase):
    def role(self, files=(), links=(), marker=None):
        with tempfile.TemporaryDirectory() as tmp:
            for name in files:
                path = Path(tmp + name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('x')
            if marker is not None:
                Path(tmp + SPLIT).write_text(marker)
            for name in links:
                path = Path(tmp + name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.symlink_to('/nonexistent')
            body = function('explicit_device_role')
            for prefix in ('/var/lib/', '/etc/', '/usr/lib/'):
                body = body.replace(prefix, tmp + prefix)
            done = subprocess.run(['bash', '-c', 'ROOT_PREFIX=; ' + body + 'explicit_device_role'],
                                  capture_output=True)
            return done.returncode == 0

    GUARD = '/var/lib/aegis-install/client/device-guard.conf'

    def test_device_guard_without_auto_is_the_explicit_role(self):
        self.assertTrue(self.role([self.GUARD]))
        self.assertTrue(self.role([self.GUARD], marker=MARKER))
        # The explicit install also places the AUTO unit files in /etc.
        self.assertTrue(self.role([self.GUARD, '/etc/systemd/system/aegis-auto-guardian.service']))

    def test_only_the_exact_guard_recovery_marker_keeps_the_explicit_role(self):
        # Review r24 Low 5: the monitor and the capture verifier admit only the
        # guard's exact marker; any other split marker is not the explicit role.
        for other in ('x', '', 'capture-recovery-in-progress-v1', 'capture-recovery-in-progress-v1\n\n',
                      'capture-recovery-in-progress-v2\n'):
            with self.subTest(marker=other):
                self.assertFalse(self.role([self.GUARD], marker=other))
        self.assertFalse(self.role([self.GUARD], links=[SPLIT]))

    def test_any_auto_ownership_keeps_the_auto_coordinator(self):
        for record in ('/var/lib/aegis-auto/control/x', '/var/lib/aegis-install/client/auto-guardian-install.json',
                       '/var/lib/aegis-install/client/auto-guard-first-arm.json',
                       '/var/lib/aegis-install/client/auto-guardian-policy.json',
                       '/var/lib/aegis-install/client/auto-stop-intent.json',
                       '/var/lib/aegis-install/client/auto-stage-owner.json',
                       '/var/lib/aegis-install/client/auto-guard-rotation-intent.json',
                       '/var/lib/aegis-auto/fresh-passive-abort-current.json',
                       '/var/lib/aegis-auto-uninstall/intent.json',
                       '/var/lib/aegis-install/client/auto-guardian-install-passive-' + 'a' * 24 + '.json',
                       # AUTO-only files the explicit role never creates (it does
                       # install the AUTO unit files themselves).
                       '/var/lib/aegis-install/client/auto-device-guard-stage.json',
                       '/var/lib/aegis-install/client/terminal-migrations/pending.json',
                       '/etc/aegis-auto-terminal-source.json', '/etc/aegis-auto-terminal-store.json',
                       '/usr/lib/systemd/system-shutdown/aegis-auto-terminal-hook'):
            with self.subTest(record=record):
                self.assertFalse(self.role([self.GUARD, record]))
        self.assertFalse(self.role([], [self.GUARD]))
        self.assertFalse(self.role([]))

    def test_route_precedes_the_auto_dispatch_and_restores_a_failed_manager(self):
        route = SCRIPT.index('if [[ "${v2_owned}" == 1 ]] && explicit_device_role; then')
        dispatch = SCRIPT.index("        v2_coordinator=/usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py")
        self.assertLess(route, dispatch)
        self.assertIn('v2_owned=0', SCRIPT[route:dispatch])
        teardown = function('teardown_wide_before_purge')
        recover = teardown.index('"$helper" recover')
        self.assertLess(recover, teardown.index('restore_guard_network_manager ||'))
        self.assertLess(teardown.index('stop_foreign_policy_monitor ||'), recover)
        self.assertNotIn('systemctl stop aegis-foreign-policy-monitor.service', teardown)
        self.assertIn('if [[ "${EXPLICIT_DEVICE_ROLE:-0}" == 1 ]]; then', teardown)
        self.assertIn('EXPLICIT_DEVICE_ROLE=1', SCRIPT[route:dispatch])

    def _monitor_stop(self, body, call, state):
        with tempfile.TemporaryDirectory() as tmp:
            calls = Path(tmp) / 'calls'
            script = 'CALLS=%s; MONITOR=%s\nfail() { echo "FAIL $*" >&2; exit 1; }\n' % (calls, state) + \
                SYSTEMCTL + body + call + '\necho done\n'
            done = subprocess.run(['bash', '-c', script], capture_output=True, text=True)
            return done.returncode, done.stdout, (calls.read_text() if calls.exists() else '')

    def test_purge_monitor_stop_accepts_an_already_removed_monitor(self):
        # Review r24 High 1: a retry after the guard removed the monitor unit
        # must not fail at the monitor stop; a running monitor is still stopped.
        body = function('stop_foreign_policy_monitor')
        rc, out, calls = self._monitor_stop(body, 'stop_foreign_policy_monitor || exit 9', 'removed')
        self.assertEqual((rc, out.strip()), (0, 'done'))
        self.assertNotIn('stop aegis-foreign-policy-monitor.service', calls)
        rc, out, calls = self._monitor_stop(body, 'stop_foreign_policy_monitor || exit 9', 'active')
        self.assertEqual((rc, out.strip()), (0, 'done'))
        self.assertIn('stop aegis-foreign-policy-monitor.service', calls)

    def test_guard_recover_survives_the_monitor_unit_it_removed(self):
        # Review r24 High 1: recover_native removes the monitor unit and
        # reloads systemd before stopping it; an inactive removed unit is
        # "not loaded". The deny table must still be deleted.
        body = function('recover_native', GUARD)
        helper = ''
        if '\nstop_foreign_policy_monitor() {\n' in GUARD:
            helper = function('stop_foreign_policy_monitor', GUARD)
        stubs = ('armed=0; schema=aegis_device_guard_v2; TABLE=aegis_device_guard; AEGIS_GUARD_DIR=/nonexistent\n'
                 'lease_split_check_if_present() { :; }\nlease_split_clear_if_present() { :; }\n'
                 # An inactive unit is unloaded after its file is removed; failed and running ones stay loaded.
                 'remove_guard_ownership() { [[ "$MONITOR" != inactive ]] || MONITOR=removed; }\n'
                 'table_present() { return 0; }\nnft() { echo "nft $*" >> "$CALLS"; }\n')
        for state in ('inactive', 'active', 'failed'):
            with self.subTest(monitor=state):
                rc, out, calls = self._monitor_stop(stubs + helper + body, 'recover_native', state)
                self.assertEqual((rc, out.strip()), (0, 'done'), calls)
                self.assertIn('nft delete table inet aegis_device_guard', calls)
        self.assertNotIn("systemctl stop aegis-foreign-policy-monitor.service || fail", body)

    def _handoff(self, *, armed='0', tamper=False, stray=False, table=False, nft_error=False,
                 identity_file=False, running='', release_fails=False, unit_payload=None,
                 payload_symlink=False, version='0.3.50-123', sidecar=None, role='device',
                 owner=False, legacy_table=False, guard_unit=False, cache=False):
        import hashlib, io, os, tarfile
        with tempfile.TemporaryDirectory() as tmp:
            # macOS /var is a symlink. Canonicalize only the external fixture
            # prefix; package-payload links inside it must still be refused.
            tmp = str(Path(tmp).resolve())
            root = Path(tmp)
            unit_bytes = {'aegis-foreign-policy-monitor.service': b'[Unit]\nDescription=monitor\n',
                          'aegis-auto-guardian.service': b'[Unit]\nDescription=guardian\n'}
            sysd = root / 'etc/systemd/system'
            (sysd / 'aegis-client.service.d').mkdir(parents=True)
            (sysd / 'aegis-client.service.d/20-ipv6-tun.conf').write_text('x')
            identity = sysd / 'aegis-auto-gateway-identity.service.d'
            identity.mkdir()
            if identity_file:
                (identity / '40-writepath.conf').write_text('gateway')
            (sysd / 'aegis-client.service').write_text('explicit')
            (sysd / 'aegis-auto-guardian.service').write_bytes(unit_bytes['aegis-auto-guardian.service'])
            state = root / 'var/lib/aegis-install/client'
            state.mkdir(parents=True)
            if role == 'device':
                (state / 'device-guard.conf').write_text('schema=aegis_device_guard_v2\narmed=%s\n' % armed)
                (state / 'device-guard.conf.lock').write_text('')
            else:
                # The legacy TUN guard's record after aegis-wide-disable.sh.
                (state / 'legacy-tun-guard.conf').write_text(
                    'schema=aegis_legacy_tun_guard_v1\narmed=%s\nservice=aegis-client.service\n' % armed)
                (state / 'legacy-tun-guard.conf.lock').write_text('')
            if owner:
                (sysd / 'aegis-client-capture.service').write_text('owner')
                (sysd / 'aegis-client.service.d/15-capture-privsep.conf').write_text('worker')
            if guard_unit:
                (sysd / 'aegis-legacy-tun-guard.service').write_text('guard')
            deb_members = io.BytesIO()
            with tarfile.open(fileobj=deb_members, mode='w') as tar:
                for name, data in unit_bytes.items():
                    info = tarfile.TarInfo('./etc/systemd/system/' + name)
                    payload = data + (b'tampered' if tamper and 'monitor' in name else b'')
                    info.size = len(payload)
                    tar.addfile(info, io.BytesIO(payload))
            pkgs = root / 'release/packages'
            pkgs.mkdir(parents=True)
            deb_name = 'frivane-client_%s_amd64.deb' % version.replace(':', '%3a')
            deb = pkgs / deb_name
            deb.write_bytes(deb_members.getvalue())
            digest = hashlib.sha256(deb.read_bytes()).hexdigest()
            (pkgs / (deb.name + '.sha256')).write_text(
                (sidecar if sidecar is not None else digest) + '  ' + deb.name + '\n')
            roster = {
                'files': {
                    'etc/systemd/system/' + name: {'sha256': hashlib.sha256(data).hexdigest()}
                    for name, data in unit_bytes.items()
                }
            }
            prerm = root / 'prerm'
            prerm.write_text('EXPECTED = json.loads(%r)\n' % __import__('json').dumps(roster, separators=(',', ':')))
            md5 = root / 'md5sums'
            rows = ['%s  etc/systemd/system/%s' % (hashlib.md5(d).hexdigest(), n) for n, d in unit_bytes.items()]
            rows.append('%s  usr/local/bin/aegis-client' % hashlib.md5(b'bin').hexdigest())
            if stray:
                rows.append('%s  usr/local/lib/aegis/helpers/x.sh' % hashlib.md5(b'x').hexdigest())
            md5.write_text('\n'.join(rows) + '\n')
            (root / 'usr/local/bin').mkdir(parents=True)
            (root / 'usr/local/bin/aegis-client').write_bytes(b'bin')
            if unit_payload is not None:
                payload_root = root / 'usr/share/aegis/package-payload'
                payload_root.mkdir(parents=True)
                for rel, data in unit_payload.items():
                    dest = payload_root / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    if payload_symlink and rel.endswith('monitor.service'):
                        dest.symlink_to(root / 'missing-payload')
                    else:
                        dest.write_bytes(data)
                        dest.chmod(0o644)
            calls = root / 'calls'
            if running:
                self.assertRegex(running, r'^[a-z0-9@.-]+$')
                show = (
                    ' if [[ "$1" == stop && "$2" == %s ]]; then : > "$CALLS.stopped"; fi;'
                    ' if [[ "$1" == show ]]; then case "$2" in'
                    ' aegis-foreign-policy-monitor.service|aegis-server.service) echo failed;;'
                    ' %s) if [[ -f "$CALLS.stopped" ]]; then echo inactive; else echo active; fi;;'
                    ' *) echo inactive;; esac; fi;'
                ) % (running, running)
            else:
                show = (
                    ' if [[ "$1" == show ]]; then case "$2" in'
                    ' aegis-foreign-policy-monitor.service|aegis-server.service) echo failed;;'
                    ' *) echo inactive;; esac; fi;'
                )
            stubs = '\n'.join([
                'CALLS=%s' % calls,
                # The drifted monitor and a co-located server unit are failed.
                'systemctl() { echo "systemctl $*" >> "$CALLS"; [[ "$1" == is-active ]] && return 3;'
                + show +
                ' [[ "$1" == list-units ]] && printf "%s\\n" "aegis-foreign-policy-monitor.service loaded failed failed m" "aegis-server.service loaded failed failed s"; return 0; }',
                'nft() { %s; }' % ('return 1' if nft_error else
                                   'echo "table inet aegis_device_guard"' if table else
                                   'echo "table inet aegis_legacy_tun_guard"' if legacy_table else
                                   'echo "table ip filter"'),
                'dpkg-query() { case "$*" in *Version*) echo %s;; *prerm*) echo %s;; *control-path*) echo %s;; esac; }' % (version, prerm, md5),
                'dpkg() { echo amd64; }',
                'dpkg-deb() { echo "dpkg-deb $*" >> "$CALLS.deb"; cat "$2"; }',
                "md5sum() { python3 -c 'import hashlib,sys; print(hashlib.md5(sys.stdin.buffer.read()).hexdigest(), \"-\")'; }",
                "sha256sum() { python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest(), \"-\")'; }",
                'install() { cp "${@: -2:1}" "${@: -1}"; }',
                ('release_packages_dir() { echo "ERROR: no release copy found for this uninstaller; set AEGIS_UNINSTALL_RELEASE_DIR=/path/to/release" >&2; return 1; }'
                 if release_fails else
                 'release_packages_dir() { echo %s; }' % pkgs)])
            body = ''
            for name in ('deb_matches_signed_apt_index', 'stage_cache_open', 'stage_cache_close',
                         'stage_cached_unit', 'roster_unit_sha256', 'stage_package_unit',
                         'explicit_role_restore_preflight', 'explicit_role_release_deb',
                         'explicit_role_package_handoff'):
                body += function(name)
            for prefix in ('/var/lib/aegis-install/', '/etc/systemd/system',
                            '/usr/share/aegis/package-payload'):
                body = body.replace(prefix, tmp + prefix)
            body = body.replace('"/${rel}"', '"%s/${rel}"' % tmp)
            # CHG-2026-11-14-32: the handoff deletes through the fail-closed
            # removal; here it works on this fixture root, never on '/'.
            body += function('fs_table') + function('fs_purge').replace('"${ROOT_PREFIX:-/}"', '"%s"' % tmp)
            flags = ('EXPLICIT_DEVICE_ROLE=1; EXPLICIT_LEGACY_ROLE=0' if role == 'device' else
                     'EXPLICIT_DEVICE_ROLE=0; EXPLICIT_LEGACY_ROLE=1')
            # cache=True runs it as the package-handoff action does: with the
            # private staging cache open (CHG-2026-11-15-HANDOFF-SPEED).
            script = (flags + '; ROOT_PREFIX=\n' + body + stubs +
                      ('\nstage_cache_open\necho "cache=$STAGE_CACHE_DIR" >> "$CALLS.cache"' if cache else '') +
                      '\nexplicit_role_package_handoff\n')
            environ = dict(os.environ)
            if unit_payload is not None:
                environ['AEGIS_UNINSTALL_SKIP_ROOT_CHECK'] = '1'
            done = subprocess.run(['bash', '-c', script], capture_output=True, text=True, env=environ)
            restored = (sysd / 'aegis-foreign-policy-monitor.service')
            self.handoff_calls = calls.read_text() if calls.exists() else ''
            deb_calls = Path(str(calls) + '.deb')
            self.deb_reads = len(deb_calls.read_text().splitlines()) if deb_calls.exists() else 0
            opened = Path(str(calls) + '.cache')
            self.cache_dir = opened.read_text().strip().partition('=')[2] if opened.exists() else ''
            self.cache_left = bool(self.cache_dir) and Path(self.cache_dir).exists()
            self.owner_left = (sysd / 'aegis-client-capture.service').exists()
            return (done.returncode, done.stdout + done.stderr,
                    restored.read_bytes() if restored.exists() else None,
                    state.exists(), (sysd / 'aegis-client.service').exists(),
                    (sysd / 'aegis-client.service.d').exists(), identity.exists())

    def test_explicit_role_purge_returns_the_package_to_its_passive_payload(self):
        # Guest finding (DEB 123, 4b14082d): after the guard's recovery the
        # DEB prerm refused apt purge (activation state present, package unit
        # files the recovery removed). The handoff restores exactly those
        # files from the installed version's .deb and removes the state.
        rc, out, restored, state, unit, dropins, identity = self._handoff()
        self.assertEqual(rc, 0, out)
        self.assertEqual(restored, b'[Unit]\nDescription=monitor\n')
        self.assertIn('handoff=restored path=/etc/systemd/system/aegis-foreign-policy-monitor.service', out)
        self.assertEqual((state, unit, dropins, identity), (False, False, False, False))
        success_calls = self.handoff_calls
        # The client install leaves an empty gateway identity drop-in. The
        # package passive owner refuses it, so the handoff removes only that
        # empty directory. A directory holding a gateway write-path stays.
        rc, out, restored, state, unit, dropins, identity = self._handoff(identity_file=True)
        self.assertNotEqual(rc, 0)
        self.assertIn('not empty client residue', out)
        self.assertTrue(state)
        self.assertTrue(identity)
        self.handoff_calls = success_calls
        # Guest finding (DEB 123h, 0b4e81a4): the drifted monitor stays
        # failed; the prerm admits only inactive units, so apt refused until
        # its failed state was reset.
        self.assertIn('systemctl reset-failed aegis-foreign-policy-monitor.service', self.handoff_calls)
        self.assertLess(self.handoff_calls.index('systemctl daemon-reload'),
                        self.handoff_calls.index('systemctl reset-failed aegis-foreign-policy-monitor.service'))
        # Review r24 Low 3: only the package's own units; a co-located
        # aegis-server keeps its failed state.
        self.assertNotIn('reset-failed aegis-server.service', self.handoff_calls)
        for kwargs, reason in (({'armed': '1'}, 'not recovered'), ({'table': True}, 'table remains'),
                               # Review r24 Low 4: an nft error is not an absent table.
                               ({'nft_error': True}, 'cannot inspect the device guard table'),
                               ({'tamper': True}, 'cannot restore the exact package file'),
                               ({'stray': True}, 'outside the guard')):
            with self.subTest(**kwargs):
                rc, out, restored, state, unit, dropins, identity = self._handoff(**kwargs)
                self.assertNotEqual(rc, 0)
                self.assertIn(reason, out)
                self.assertTrue(state)
        apt = function('purge_via_apt')
        self.assertLess(apt.index('teardown_wide_before_purge'), apt.index('explicit_role_package_handoff || return 1'))
        self.assertLess(apt.index('explicit_role_package_handoff || return 1'), apt.index('apt-get purge'))

    def test_legacy_role_purge_returns_the_package_to_its_passive_payload(self):
        # F20 stage 3 (D3): the legacy full-wide-tun role (root or the F20
        # split) after its disconnect released the legacy TUN guard. The
        # handoff had no legacy branch, so the DEB prerm kept refusing.
        rc, out, restored, state, unit, dropins, identity = self._handoff(role='legacy', owner=True)
        self.assertEqual(rc, 0, out)
        self.assertEqual(restored, b'[Unit]\nDescription=monitor\n')
        self.assertEqual((state, unit, dropins, identity), (False, False, False, False))
        self.assertFalse(self.owner_left)
        # The owner follows its worker: stopped after the client.
        client = self.handoff_calls.index('systemctl disable --now aegis-client.service')
        owner = self.handoff_calls.index('systemctl stop aegis-client-capture.service')
        self.assertLess(client, owner)
        self.assertLess(owner, self.handoff_calls.index('systemctl daemon-reload'))
        for kwargs, reason in (({'armed': '1'}, 'legacy TUN guard is not released'),
                               ({'legacy_table': True}, 'table remains'),
                               ({'guard_unit': True}, 'legacy TUN guard unit remains'),
                               ({'nft_error': True}, 'cannot inspect')):
            with self.subTest(**kwargs):
                rc, out, restored, state, unit, dropins, identity = self._handoff(
                    role='legacy', owner=True, **kwargs)
                self.assertNotEqual(rc, 0)
                self.assertIn(reason, out)
                self.assertTrue(state)
                self.assertTrue(self.owner_left)

    def test_package_handoff_action_selects_the_installed_role(self):
        start = SCRIPT.index('# package-handoff-preflight is the same proof with no stop and no disarm.')
        block = SCRIPT[start:SCRIPT.index('\nif [[ "${ACTION}" == purge ]]; then', start)]
        self.assertIn('EXPLICIT_LEGACY_ROLE=1', block)
        self.assertIn('/var/lib/aegis-install/client/device-guard.conf', block)
        self.assertIn('\nEXPLICIT_LEGACY_ROLE=0\n', SCRIPT)

    def test_handoff_resets_exactly_the_packages_own_units(self):
        # Review r24 Low 3: the units whose failed state the package's removal
        # guard refuses (its passive actors) plus the explicit capture unit.
        import ast
        source = (ROOT / 'scripts/lib/aegis_installer_auto_v2.py').read_text()
        names = {}
        for node in ast.parse(source).body:
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and \
                    node.targets[0].id in ('FRESH_CLIENT_UNITS', 'TEMPLATE_UNITS'):
                names[node.targets[0].id] = ast.literal_eval(node.value)
        expected = [u for u in names['FRESH_CLIENT_UNITS'] if u not in names['TEMPLATE_UNITS']]
        expected += ['aegis-client.service', 'aegis-device-egress-guard.service', 'aegis-wide-tun-firewall.service']
        body = function('explicit_role_package_handoff')
        listed = body[body.index('    local -a units=(') + len('    local -a units=('):]
        listed = listed[:listed.index(')')].split()
        self.assertEqual(sorted(listed), sorted(expected))
        self.assertNotIn("'aegis*'", body)
        self.assertNotIn('list-units', body)
        self.assertIn('aegis-auto-gateway-apply.service', listed)
        self.assertIn('aegisgateway.slice', listed)
        self.assertNotIn('aegis-server.service', listed)
        self.assertNotIn('aegis-auto-terminal-a@.service', listed)

    def test_handoff_stops_a_running_gateway_unit_and_not_the_server(self):
        # The client package owns the B-14 apply unit. An explicit purge must
        # stop it. A co-located server stays failed and is not stopped.
        rc, out, _restored, state, _unit, _dropins, _identity = self._handoff(
            running='aegis-auto-gateway-apply.service')
        self.assertEqual(rc, 0, out)
        self.assertFalse(state)
        self.assertIn('handoff=stopped unit=aegis-auto-gateway-apply.service', out)
        self.assertIn('systemctl stop aegis-auto-gateway-apply.service', self.handoff_calls)
        self.assertNotIn('systemctl stop aegis-server.service', self.handoff_calls)
        self.assertNotIn('reset-failed aegis-server.service', self.handoff_calls)
        self.assertIn('systemctl reset-failed aegis-foreign-policy-monitor.service', self.handoff_calls)
        self.assertLess(self.handoff_calls.index('systemctl stop aegis-auto-gateway-apply.service'),
                        self.handoff_calls.index('systemctl reset-failed aegis-foreign-policy-monitor.service'))

    def _sourced(self, layout, env=None, call='release_packages_dir', manifest=None):
        import os, shutil
        with tempfile.TemporaryDirectory() as tmp:
            tmp = os.path.realpath(tmp)
            root = Path(tmp)
            target = root / layout / 'aegis-ubuntu-uninstall.sh'
            target.parent.mkdir(parents=True)
            text = SCRIPT.replace('/var/lib/aegis-install/', tmp + '/var/lib/aegis-install/')
            target.write_text(text)
            module = MANUAL.replace('/var/lib/aegis-install/', tmp + '/var/lib/aegis-install/')
            library = target.parent / 'lib'
            library.mkdir(parents=True)
            (library / 'aegis-ubuntu-manual-purge.sh').write_text(module)
            (root / 'rel/packages').mkdir(parents=True)
            if manifest is not None:
                state = root / 'var/lib/aegis-install/client'
                state.mkdir(parents=True)
                (state / 'install-manifest.json').write_text(manifest.replace('@ROOT@', tmp))
            environ = dict(os.environ, AEGIS_UNINSTALL_SKIP_ROOT_CHECK='1', **(env or {}))
            environ = {k: v.replace('@ROOT@', tmp) for k, v in environ.items()}
            done = subprocess.run(['bash', '-c', 'source "$1" verify; %s' % call, 'x', str(target)],
                                  capture_output=True, text=True, env=environ, cwd=tmp)
            return done.returncode, done.stdout.replace(tmp, '@ROOT@').strip(), done.stderr.replace(tmp, '@ROOT@')

    def test_explicit_role_flag_is_initialised_not_inherited(self):
        # Review r24 Low 5: an inherited EXPLICIT_DEVICE_ROLE=1 must not select
        # the explicit handoff for another route.
        rc, out, err = self._sourced('rel/scripts', {'EXPLICIT_DEVICE_ROLE': '1'},
                                     call='echo "role=${EXPLICIT_DEVICE_ROLE-unset}"')
        self.assertEqual((rc, out), (0, 'role=0'), err)

    def test_uninstaller_finds_the_release_copy_from_the_helpers_dir(self):
        # Review r24 Low 6: run from /usr/local/lib/aegis/helpers there is no
        # release copy next to the script.
        helpers = 'usr/local/lib/aegis/helpers'
        rc, out, err = self._sourced('rel/scripts')
        self.assertEqual((rc, out), (0, '@ROOT@/rel/packages'), err)
        record = '{"bundle_manifest_path": "@ROOT@/rel/bundle.manifest.json"}'
        rc, out, err = self._sourced(helpers, manifest=record)
        self.assertEqual((rc, out), (0, '@ROOT@/rel/packages'), err)
        rc, out, err = self._sourced(helpers, {'AEGIS_UNINSTALL_RELEASE_DIR': '@ROOT@/rel'})
        self.assertEqual((rc, out), (0, '@ROOT@/rel/packages'), err)
        for env, manifest in (({}, None), ({}, '{"bundle_manifest_path": "@ROOT@/missing/bundle.manifest.json"}'),
                              ({}, '{"bundle_manifest_path": "rel/bundle.manifest.json"}'),
                              ({'AEGIS_UNINSTALL_RELEASE_DIR': 'rel'}, None)):
            with self.subTest(env=env, manifest=manifest):
                rc, out, err = self._sourced(helpers, env, manifest=manifest)
                self.assertNotEqual(rc, 0)
                self.assertEqual(out, '')
                self.assertIn('AEGIS_UNINSTALL_RELEASE_DIR', err)

    def test_explicit_purge_without_a_release_copy_refuses_before_recovery(self):
        # Review r24 Low 6: the guard recovery must not run when the handoff
        # cannot find the installed version's .deb afterwards.
        stubs = ('EXPLICIT_DEVICE_ROLE=1; teardown_wide_before_purge() { echo TEARDOWN; }; '
                 'dpkg-query() { echo 0.3.50-124; }; dpkg() { echo amd64; }; '
                 'stop_client_before_log_cleanup() { :; }; cleanup_auto_runtime_logs() { :; }; '
                 'explicit_role_package_handoff() { echo HANDOFF; }; apt-get() { echo APT; }; purge_manual() { :; }; '
                 'purge_via_apt; echo "rc=$?"')
        rc, out, err = self._sourced('usr/local/lib/aegis/helpers', call=stubs)
        self.assertNotIn('TEARDOWN', out)
        self.assertIn('rc=1', out)
        self.assertIn('AEGIS_UNINSTALL_RELEASE_DIR', err)

    def test_handoff_restores_units_from_package_payload_when_the_deb_is_absent(self):
        # apt clean, dpkg -i, and autoclean leave no verified deb. The package
        # keeps its own copy of the unit bytes and handoff uses that copy.
        import hashlib
        monitor = b'[Unit]\nDescription=monitor\n'
        guardian = b'[Unit]\nDescription=guardian\n'
        rel = 'etc/systemd/system/aegis-foreign-policy-monitor.service'
        guardian_rel = 'etc/systemd/system/aegis-auto-guardian.service'
        # Preflight proves every roster unit from the payload, including ones
        # still on disk. The guardian file is already installed; its copy must
        # still be in the snapshot or the proof stops before the monitor.
        payload = {rel: monitor, guardian_rel: guardian}
        rc, out, restored, state, unit, dropins, identity = self._handoff(
            release_fails=True, unit_payload=payload)
        self.assertEqual(rc, 0, out)
        self.assertEqual(restored, monitor)
        self.assertIn('handoff=restored path=/etc/systemd/system/aegis-foreign-policy-monitor.service', out)
        self.assertEqual((state, unit, dropins, identity), (False, False, False, False))
        self.assertNotIn(hashlib.md5(guardian).hexdigest(), out)
        tampered = {rel: monitor + b'tampered', guardian_rel: guardian}
        rc, out, restored, state, _unit, _dropins, _identity = self._handoff(
            release_fails=True, unit_payload=tampered)
        self.assertNotEqual(rc, 0)
        self.assertIn('cannot restore the exact package file', out)
        self.assertIsNone(restored)
        self.assertTrue(state)
        rc, out, restored, state, _unit, _dropins, _identity = self._handoff(
            release_fails=True, unit_payload=payload, payload_symlink=True)
        self.assertNotEqual(rc, 0)
        self.assertIn('cannot restore the exact package file', out)
        self.assertTrue(state)
        rc, out, _restored, state, _unit, _dropins, _identity = self._handoff(release_fails=True)
        self.assertNotEqual(rc, 0)
        self.assertIn('AEGIS_UNINSTALL_RELEASE_DIR', out)
        self.assertTrue(state)

    def test_handoff_stage_cache_keeps_every_verdict_and_reads_the_deb_once(self):
        # CHG-2026-11-15-HANDOFF-SPEED: the package-handoff action opens a
        # private staging cache. It must restore and refuse exactly as the
        # per-unit reads do, read the deb once instead of once per unit, and
        # leave nothing behind.
        import re
        monitor = b'[Unit]\nDescription=monitor\n'
        guardian = b'[Unit]\nDescription=guardian\n'
        rel = 'etc/systemd/system/aegis-foreign-policy-monitor.service'
        guardian_rel = 'etc/systemd/system/aegis-auto-guardian.service'
        payload = {rel: monitor, guardian_rel: guardian}
        tampered = {rel: monitor + b'tampered', guardian_rel: guardian}

        def norm(text):
            return sorted(re.sub(r'\S*(/tmp|/var/folders)/\S*', '<tmp>', line)
                          for line in text.splitlines())

        cases = (({}, 0), ({'tamper': True}, 1), ({'stray': True}, 1), ({'armed': '1'}, 1),
                 ({'table': True}, 1), ({'identity_file': True}, 1),
                 ({'running': 'aegis-auto-gateway-apply.service'}, 0),
                 ({'role': 'legacy', 'owner': True}, 0),
                 ({'release_fails': True, 'unit_payload': payload}, 0),
                 ({'release_fails': True, 'unit_payload': tampered}, 1),
                 ({'release_fails': True, 'unit_payload': payload, 'payload_symlink': True}, 1),
                 ({'release_fails': True}, 1))
        for kwargs, refused in cases:
            with self.subTest(**{key: str(value)[:24] for key, value in kwargs.items()}):
                plain = self._handoff(**kwargs)
                plain_calls, plain_reads = self.handoff_calls, self.deb_reads
                cached = self._handoff(cache=True, **kwargs)
                self.assertEqual(bool(cached[0]), bool(refused), cached[1])
                self.assertEqual(cached[0], plain[0])
                self.assertEqual(cached[2:], plain[2:])
                self.assertEqual(norm(cached[1]), norm(plain[1]))
                self.assertEqual(self.handoff_calls, plain_calls)
                self.assertTrue(self.cache_dir)
                self.assertFalse(self.cache_left)
                if plain_reads:
                    # A success read both units, then the restored one: three.
                    self.assertGreaterEqual(plain_reads, 1 if refused else 3)
                    self.assertEqual(self.deb_reads, 1)

    def test_a_lying_sidecar_is_ignored_and_an_epoch_cache_name_is_found(self):
        rc, out, restored, state, _unit, _dropins, _identity = self._handoff(
            sidecar='0' * 64)
        self.assertEqual(rc, 0, out)
        self.assertEqual(restored, b'[Unit]\nDescription=monitor\n')
        self.assertFalse(state)
        self.assertNotIn('sha256sum -c', self.handoff_calls)
        # The only file on disk is the apt cache name, with ':' stored as %3a.
        rc, out, restored, state, _unit, _dropins, _identity = self._handoff(version='1:0.3.50-1')
        self.assertEqual(rc, 0, out)
        self.assertEqual(restored, b'[Unit]\nDescription=monitor\n')
        self.assertFalse(state)

    def test_explicit_purge_finishes_with_the_packages_passive_removal(self):
        # Device run f124b (DEB 124, 47d583aa): a plain apt purge left the
        # package's passive-removal journal (/var/lib/aegis-auto-uninstall) as
        # a live barrier, so the same DEB could not be installed again
        # ("pre-unpack custody refused"). Only the package's own passive
        # uninstall archives that barrier.
        apt = function('purge_via_apt')
        self.assertIn('explicit_role_passive_uninstall || return $?', apt)
        explicit = apt[apt.index('if [[ "${EXPLICIT_DEVICE_ROLE}" == 1 ]]; then\n        explicit_role_passive_uninstall'):]
        self.assertLess(apt.index('explicit_role_package_handoff || return 1'),
                        apt.index('explicit_role_passive_uninstall || return $?'))
        body = function('explicit_role_passive_uninstall')
        for rc, expect in ((0, 0), (3, 1), (4, 4)):
            with self.subTest(coordinator_rc=rc), tempfile.TemporaryDirectory() as tmp:
                calls = Path(tmp) / 'calls'
                coordinator = Path(tmp) / 'aegis_installer_auto_v2.py'
                coordinator.write_text('# stub\n')
                py = Path(tmp) / 'python3'
                py.write_text('#!/bin/sh\necho "python3 $*" >> %s\necho \'{"state":"completed","method":"passive-package"}\'\nexit %d\n' % (calls, rc))
                py.chmod(0o755)
                script = '\n'.join([
                    'apt-get() { echo "apt-get $*" >> %s; }' % calls,
                    body.replace('/usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py', str(coordinator))
                        .replace('/usr/bin/python3', str(py)),
                    'explicit_role_passive_uninstall; echo "rc=$?" >> %s' % calls, ''])
                subprocess.run(['bash', '-c', script], capture_output=True, text=True)
                text = calls.read_text()
                self.assertIn('-I -B %s uninstall' % coordinator, text)
                self.assertNotIn('apt-get', text)
                self.assertIn('rc=%d' % expect, text)

    def _inert(self, entries, *, held=False, nft=0, table=False, unit=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            client = root / 'var/lib/aegis-install/client'
            client.mkdir(parents=True)
            for name, data in entries.items():
                (client / name).write_bytes(data)
            units = root / 'etc/systemd/system'
            units.mkdir(parents=True)
            if unit:
                (units / 'aegis-device-egress-guard.service').write_text('x')
            body = function('clear_inert_guard_lock')
            for prefix in ('/var/lib/aegis-install/', '/etc/systemd/system/'):
                body = body.replace(prefix, tmp + prefix)
            stubs = '\n'.join([
                'ROOT_PREFIX=',
                'nft() { %s; }' % ('return 1' if nft else
                                   'echo "table inet aegis_device_guard"' if table else 'echo "table ip filter"'),
                'flock() { return %d; }' % (1 if held else 0),
                'stat() { echo "0 1"; }'])
            done = subprocess.run(['bash', '-c', stubs + '\n' + body + 'clear_inert_guard_lock; echo "rc=$?"'],
                                  capture_output=True, text=True)
            return done.stdout + done.stderr, client.exists(), sorted(p.name for p in client.iterdir()) if client.exists() else []

    def test_only_an_inert_aborted_install_lock_is_cleared(self):
        # A reinstall that stopped before its guard was armed left exactly an
        # empty /var/lib/aegis-install/client/device-guard.conf.lock; the
        # package's passive removal then refused (passive_owner).
        lock = {'device-guard.conf.lock': b''}
        out, present, names = self._inert(lock)
        self.assertIn('cleanup=aborted-install-guard-lock', out)
        self.assertIn('rc=0', out)
        self.assertFalse(present)
        for kwargs, entries, rc in (({}, dict(lock, **{'device-guard.conf': b'armed=1\n'}), 0),
                                    ({}, {'device-guard.conf.lock': b'x'}, 0),
                                    ({'unit': True}, lock, 0),
                                    ({'table': True}, lock, 0),
                                    ({'nft': 1}, lock, 1),
                                    ({'held': True}, lock, 1)):
            with self.subTest(kwargs=kwargs, entries=sorted(entries)):
                out, present, names = self._inert(entries, **kwargs)
                self.assertTrue(present)
                self.assertEqual(names, sorted(entries))
                self.assertIn('rc=%d' % rc, out)
                self.assertNotIn('cleanup=', out)

    def test_resumed_passive_removal_clears_the_inert_lock_before_the_coordinator(self):
        dispatch = SCRIPT[SCRIPT.index("        echo 'method=auto-v2 action=purge'"):]
        dispatch = dispatch[:dispatch.index("\n# Refuse before install-method detection")]
        self.assertLess(dispatch.index('clear_inert_guard_lock || exit 1'),
                        dispatch.index('"${v2_coordinator}" uninstall'))
        self.assertLess(dispatch.index('"${v2_coordinator}" uninstall'),
                        dispatch.index('remove_backup_residue'))

    def test_auto_v2_purge_reports_pass_only_after_verify(self):
        # F20 stage 3 guest: the AUTO V2 route printed "result=PASS
        # method=auto-v2" right after the coordinator and exited, so verify
        # (and the purge data erasure) never ran on that route.
        route = SCRIPT[SCRIPT.index("        echo 'method=auto-v2 action=purge'"):]
        route = route[:route.index("\n# Refuse before install-method detection")]
        self.assertNotIn('exit 0', route)
        self.assertNotIn('result=PASS', route)
        self.assertIn('V2_ROUTE_COMPLETED=1', route)
        self.assertLess(route.index('"${v2_coordinator}" uninstall'), route.index('V2_ROUTE_COMPLETED=1'))
        self.assertIn('\nV2_ROUTE_COMPLETED=0\n', SCRIPT[:SCRIPT.index("echo 'method=auto-v2 action=purge'")])
        # The read-only action exits before route completion. A completed purge
        # then takes the shared tail: no log deletion or second purge after it.
        main = SCRIPT[SCRIPT.index('\nif [[ -n "${WRAPPER_SOURCE}" && "${WRAPPER_SOURCE}" != "$0" ]]; then\n'):]
        preflight = main.index('if [[ "${ACTION}" == purge-preflight ]]; then')
        self.assertLess(preflight, main.index('if [[ "${V2_ROUTE_COMPLETED}" == 1 ]]; then'))
        main = main[main.index('# The AUTO V2 route above completed'):]
        completed = main.index('if [[ "${V2_ROUTE_COMPLETED}" == 1 ]]; then\n    finish_purge 0 auto-v2\nfi\n')
        for later in ('cleanup_auto_runtime_logs check', 'method="$(detect_install_method)"', 'purge_via_apt'):
            self.assertLess(completed, main.index(later))
        refusal = SCRIPT[SCRIPT.index("\n# Refuse before install-method detection"):]
        self.assertTrue(refusal.startswith('\n# Refuse before install-method detection'))
        self.assertIn('if [[ "${ACTION}" == purge && "${V2_ROUTE_COMPLETED}" != 1 ]]; then', refusal[:600])
        # The shared tail: erase, verify, and PASS only when both succeed;
        # otherwise FAIL with the verify output.
        body = function('finish_purge')
        stubs = ('erase_client_secrets() { echo erase >> "$CALLS"; return "$ERASE_RC"; }\n'
                 'purge_owned_residue() { echo residue >> "$CALLS"; return "${RESIDUE_RC:-0}"; }\n'
                 'verify_clean() { echo verify >> "$CALLS"; echo "verify=retention $IDENTITY_RETENTION"; '
                 'if [[ "$VERIFY_RC" == 0 ]]; then echo verify=PASS; else echo "verify=leftover path=/x"; '
                 'echo "verify=FAIL leftovers=1"; fi; return "$VERIFY_RC"; }\n')
        for erase_rc, verify_rc, purge_rc in ((0, 0, 0), (0, 1, 0), (1, 0, 0), (1, 1, 0), (0, 0, 1), (0, 0, 4)):
            with self.subTest(erase=erase_rc, verify=verify_rc, purge=purge_rc), \
                    tempfile.TemporaryDirectory() as tmp:
                calls = Path(tmp) / 'calls'
                done = subprocess.run(
                    ['bash', '-c', 'ROOT_PREFIX=; IDENTITY_RETENTION=preserve; ' + stubs + body +
                     'finish_purge %d auto-v2; echo unreachable' % purge_rc],
                    capture_output=True, text=True,
                    env={'CALLS': str(calls), 'ERASE_RC': str(erase_rc), 'VERIFY_RC': str(verify_rc),
                         'PATH': '/usr/bin:/bin'})
                order = calls.read_text().split() if calls.exists() else []
                self.assertNotIn('unreachable', done.stdout)
                if purge_rc == 4:
                    self.assertEqual(done.returncode, 4)
                    self.assertEqual(order, [], 'rollback-only must not erase or report verify PASS')
                    self.assertIn('purge=not-performed', done.stdout)
                    self.assertNotIn('PASS', done.stdout)
                    continue
                self.assertEqual(order[-1], 'verify')
                if purge_rc == 0:
                    # B-02 F2/F5: the owned residue goes only after a successful erase.
                    self.assertEqual(order, ['erase', 'residue', 'verify'] if erase_rc == 0 else ['erase', 'verify'])
                passed = erase_rc == verify_rc == purge_rc == 0
                self.assertEqual(done.returncode, 0 if passed else 1, done.stdout + done.stderr)
                self.assertIn('verify=PASS' if verify_rc == 0 else 'verify=FAIL leftovers=1', done.stdout)
                retention = 'erase' if erase_rc == purge_rc == 0 else 'preserve'
                self.assertIn('verify=retention ' + retention, done.stdout)
                if passed:
                    self.assertIn('result=PASS method=auto-v2', done.stdout)
                else:
                    self.assertNotIn('result=PASS', done.stdout + done.stderr)
                    self.assertIn('result=FAIL method=auto-v2', done.stdout + done.stderr)
        # A refused owned-residue removal fails the purge after the verify output.
        with tempfile.TemporaryDirectory() as tmp:
            done = subprocess.run(
                ['bash', '-c', 'ROOT_PREFIX=; IDENTITY_RETENTION=preserve; ' + stubs + body +
                 'finish_purge 0 auto-v2; echo unreachable'], capture_output=True, text=True,
                env={'CALLS': str(Path(tmp) / 'calls'), 'ERASE_RC': '0', 'VERIFY_RC': '0',
                     'RESIDUE_RC': '1', 'PATH': '/usr/bin:/bin'})
            self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
            self.assertEqual((Path(tmp) / 'calls').read_text().split(), ['erase', 'residue', 'verify'])
            self.assertIn('result=FAIL method=auto-v2', done.stdout)

    def test_forced_install_backups_are_purged_and_reported(self):
        # Device run f124b: install_copy_file's forced backups
        # (<path>.bak.<14 digits>: a client binary, /etc/default and 16 unit
        # files) survived purge and verify.
        residue = ['usr/local/bin/aegis-client.bak.20261107213533',
                   'etc/default/aegis-client.bak.20261107213532',
                   'etc/systemd/system/aegis-auto-config.service.bak.20261107213532',
                   'etc/systemd/system/aegis-device-dhcp-refresh.timer.bak.20261107213533']
        foreign = ['etc/systemd/system/other.service.bak.20261107213532',
                   'etc/systemd/system/aegis-x.service.bak.notdigits',
                   'usr/local/bin/aegis-client-other.bak.20261107213533']
        with tempfile.TemporaryDirectory() as tmp:
            for name in residue + foreign:
                path = Path(tmp) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('x')
            body = function('backup_residue') + function('remove_backup_residue')
            script = 'ROOT_PREFIX=%s\n%s' % (tmp, body)
            listed = subprocess.run(['bash', '-c', script + 'backup_residue'],
                                    capture_output=True, text=True).stdout.split()
            self.assertEqual(sorted(listed), sorted('/' + n for n in residue))
            subprocess.run(['bash', '-c', script + 'remove_backup_residue'], check=True, capture_output=True)
            for name in residue:
                self.assertFalse((Path(tmp) / name).exists(), name)
            for name in foreign:
                self.assertTrue((Path(tmp) / name).exists(), name)
        self.assertIn('remove_backup_residue', function('purge_manual'))
        verify = function('verify_clean')
        self.assertIn('for producer in backup_residue data_residue; do\n'
                      '        while IFS= read -r p; do\n'
                      '            echo "verify=leftover path=${p}"\n'
                      '            leftovers=$((leftovers + 1))\n'
                      '        done < <("$producer")\n', verify)

    def test_only_the_guards_failed_manager_is_restarted(self):
        body = function('restore_guard_network_manager')
        for manager, state, expected in (('systemd-networkd.service', 'failed', 'restart systemd-networkd.service'),
                                         ('NetworkManager.service', 'failed', 'restart NetworkManager.service'),
                                         # Review r24 Low 4: a manager whose start job failed on the
                                         # guard dependency stays inactive, not failed.
                                         ('systemd-networkd.service', 'inactive', 'restart systemd-networkd.service'),
                                         ('NetworkManager.service', 'inactive', 'restart NetworkManager.service'),
                                         ('systemd-networkd.service', 'active', None),
                                         ('systemd-networkd.service', 'activating', None),
                                         ('networking.service', 'failed', None)):
            with self.subTest(manager=manager, state=state), tempfile.TemporaryDirectory() as tmp:
                guard = Path(tmp) / 'device-guard.conf'
                guard.write_text('schema=aegis_device_guard_v2\narmed=0\nmanager=%s\n' % manager)
                calls = Path(tmp) / 'calls'
                stub = ('systemctl() { echo "$*" >> %s; if [[ "$1" == show ]]; then echo %s; fi; '
                        'if [[ "$1" == is-active ]]; then return 0; fi; }\n' % (calls, state))
                script = stub + body.replace('/var/lib/aegis-install/client/device-guard.conf', str(guard)) + \
                    'restore_guard_network_manager\n'
                done = subprocess.run(['bash', '-c', script], capture_output=True, text=True)
                self.assertEqual(done.returncode, 0, done.stderr)
                text = calls.read_text() if calls.exists() else ''
                if expected:
                    self.assertIn(expected, text)
                else:
                    self.assertNotIn('restart', text)


class HandoffStageCache(unittest.TestCase):
    """CHG-2026-11-15-HANDOFF-SPEED: the staging cache only supplies bytes the
    per-unit reader would have produced; anything else falls back to it."""

    UNITS = 'etc/systemd/system/'

    def _script(self, tmp, body):
        functions = ''.join(function(name) for name in (
            'stage_cache_open', 'stage_cache_close', 'stage_cached_unit', 'roster_unit_sha256'))
        functions = functions.replace('/usr/share/aegis/package-payload', tmp + '/payload')
        show = ('show() { out=$(mktemp); if stage_cached_unit "$1" "$out" "${2:-}"; then '
                'printf "HIT %s %s\\n" "$1" "$(od -An -tx1 -v "$out" | tr -d " \\n")"; '
                'else echo "MISS $1"; fi; rm -f "$out"; }\n')
        return functions + show + body

    def _run(self, script, env=None):
        import os
        done = subprocess.run(['bash', '-c', script], capture_output=True, text=True,
                              env=dict(os.environ, **(env or {})))
        rows = {}
        for line in done.stdout.splitlines():
            parts = line.split()
            if parts[:1] == ['HIT']:
                rows[parts[1]] = bytes.fromhex(parts[2] if len(parts) > 2 else '')
            elif parts[:1] == ['MISS']:
                rows[parts[1]] = None
        return done, rows

    def _deb(self, root, members):
        import io, tarfile
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w', format=tarfile.GNU_FORMAT) as tar:
            for name, kind, data in members:
                info = tarfile.TarInfo(name)
                if kind == 'file':
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
                else:
                    info.type = tarfile.SYMTYPE if kind == 'symlink' else tarfile.LNKTYPE
                    info.linkname = data
                    tar.addfile(info)
        deb = root / 'pkg.deb'
        deb.write_bytes(stream.getvalue())
        return deb

    def test_deb_cache_holds_what_tar_xO_prints_and_misses_the_rest(self):
        u = self.UNITS
        members = [('./' + u + 'aegis-a.service', 'file', b'alpha\n'),
                   ('./' + u + 'aegis-b.service', 'file', b'one\n'),
                   ('./' + u + 'aegis-b.service', 'file', b'two\n'),
                   ('./' + u + 'aegis-link.service', 'symlink', '/etc/passwd'),
                   ('./' + u + 'aegis-hard.service', 'hard', './' + u + 'aegis-a.service'),
                   ('./' + u + 'aegis-a.service.d/x.conf', 'file', b'dropin\n'),
                   ('./usr/' + u + 'aegis-a.service', 'file', b'elsewhere\n'),
                   ('./' + u + 'other.service', 'file', b'other\n')]
        rels = ['aegis-a.service', 'aegis-b.service', 'aegis-link.service', 'aegis-hard.service',
                'aegis-missing.service', 'aegis-a.service.d/x.conf', 'other.service']
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            deb = self._deb(root, members)
            body = ('calls=%s/reads; dpkg-deb() { echo read >> "$calls"; cat "$2"; }\n' % tmp +
                    'stage_cache_open\n' +
                    ''.join('show %s %s\n' % (u + rel, deb) for rel in rels) +
                    # A second source, or no cache, is always read the original way.
                    'show %saegis-a.service %s/other.deb\n' % (u, tmp) +
                    'echo "LEFT $STAGE_CACHE_DIR"\n')
            done, _rows = self._run(self._script(tmp, body))
            self.assertEqual(done.returncode, 0, done.stderr)
            lines = done.stdout.splitlines()
            self.assertEqual(lines[-2], 'MISS %saegis-a.service' % u)
            self.assertTrue(lines[-1].startswith('LEFT /'))
            _done, rows = self._run(self._script(tmp, body.replace(
                'show %saegis-a.service %s/other.deb\n' % (u, tmp), '')))
            self.assertEqual(rows[u + 'aegis-a.service'], b'alpha\n')
            # A repeated name, a symlink and a hard link take the original read.
            for rel in ('aegis-b.service', 'aegis-link.service', 'aegis-hard.service',
                        'aegis-missing.service', 'aegis-a.service.d/x.conf', 'other.service'):
                self.assertIsNone(rows[u + rel], rel)
            self.assertEqual((root / 'reads').read_text().splitlines(), ['read', 'read'])
            # GNU tar on the package host prints the same bytes (or fails on a miss).
            tar = subprocess.run(['tar', '--version'], capture_output=True, text=True)
            if tar.returncode == 0 and 'GNU tar' in tar.stdout:
                for rel in rels:
                    printed = subprocess.run(['tar', '-xOf', str(deb), './' + u + rel],
                                             capture_output=True)
                    if rows[u + rel] is not None:
                        self.assertEqual(printed.returncode, 0, rel)
                        self.assertEqual(printed.stdout, rows[u + rel], rel)
            # Without an open cache, and after a failed fill, every unit misses.
            body = 'dpkg-deb() { cat "$2"; }\nshow %saegis-a.service %s\n' % (u, deb)
            done, rows = self._run(self._script(tmp, body))
            self.assertIsNone(rows[u + 'aegis-a.service'])
            body = ('dpkg-deb() { return 2; }\nstage_cache_open\n'
                    'show %saegis-a.service %s\nshow %saegis-b.service %s\n' % (u, deb, u, deb))
            done, rows = self._run(self._script(tmp, body))
            self.assertIsNone(rows[u + 'aegis-a.service'])
            self.assertIsNone(rows[u + 'aegis-b.service'])
            body = 'stage_cache_open\nd=$STAGE_CACHE_DIR\nstage_cache_close\n[[ ! -e $d ]] && echo GONE\n'
            done, _rows = self._run(self._script(tmp, 'dpkg-deb() { cat "$2"; }\n' + body))
            self.assertIn('GONE', done.stdout)

    def test_payload_cache_applies_the_per_unit_descriptor_checks(self):
        import os
        u = self.UNITS
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            units = root / 'payload' / u
            units.mkdir(parents=True)
            for name, data, mode in (('aegis-good.service', b'good\n', 0o644),
                                     ('aegis-private.service', b'private\n', 0o600),
                                     ('aegis-empty.service', b'', 0o644),
                                     ('aegis-twice.service', b'twice\n', 0o644)):
                (units / name).write_bytes(data)
                (units / name).chmod(mode)
            os.link(units / 'aegis-twice.service', root / 'second-link')
            (units / 'aegis-link.service').symlink_to(units / 'aegis-good.service')
            (units / 'aegis-dir.service').mkdir()
            names = ('aegis-good.service', 'aegis-private.service', 'aegis-empty.service',
                     'aegis-twice.service', 'aegis-link.service', 'aegis-dir.service',
                     'aegis-missing.service')
            body = 'stage_cache_open\n' + ''.join('show %s\n' % (u + name) for name in names)
            done, rows = self._run(self._script(tmp, body), {'AEGIS_UNINSTALL_SKIP_ROOT_CHECK': '1'})
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(rows[u + 'aegis-good.service'], b'good\n')
            for name in names[1:]:
                self.assertIsNone(rows[u + name], name)
            # The original per-unit reader refuses each of those misses too.
            reader = function('stage_package_unit').replace(
                '/usr/share/aegis/package-payload', tmp + '/payload')
            for name in names:
                data = (units / name).read_bytes() if (units / name).is_file() else b''
                script = ('roster_unit_sha256() { return 1; }\nstage_cached_unit() { return 1; }\n' + reader +
                          'out=$(mktemp); stage_package_unit %s %s "$out"; '
                          'echo "rc=$?"; cat "$out"; rm -f "$out"\n'
                          % (__import__('hashlib').md5(data).hexdigest(), u + name))
                done = subprocess.run(['bash', '-c', script], capture_output=True, text=True,
                                      env=dict(os.environ, AEGIS_UNINSTALL_SKIP_ROOT_CHECK='1'))
                staged = done.stdout.partition('\n')[2].encode()
                if rows[u + name] is None:
                    self.assertEqual(staged, b'', name)
                else:
                    self.assertEqual(staged, rows[u + name], name)

    def test_roster_is_parsed_once_and_a_miss_takes_the_original_lookup(self):
        import hashlib, json
        u = self.UNITS
        good = hashlib.sha256(b'a').hexdigest()
        roster = {'files': {u + 'aegis-a.service': {'sha256': good},
                            u + 'aegis-bad.service': {'sha256': 'XYZ'},
                            u + 'aegis-odd name.service': {'sha256': good},
                            u + 'aegis-b.service': {'sha256': hashlib.sha256(b'b').hexdigest()}}}
        with tempfile.TemporaryDirectory() as tmp:
            prerm = Path(tmp) / 'prerm'
            prerm.write_text('EXPECTED = json.loads(%r)\n' % json.dumps(roster))
            lookups = (u + 'aegis-a.service', u + 'aegis-b.service', u + 'aegis-bad.service',
                       u + 'aegis-odd name.service', u + 'aegis-absent.service')
            body = ('dpkg-query() { echo "%s"; }\n' % prerm +
                    'python3() { echo py >> %s/parses; command python3 "$@"; }\n' % tmp +
                    '[[ "${CACHE:-}" == 1 ]] && stage_cache_open\n' +
                    ''.join('if v=$(roster_unit_sha256 "%s"); then echo "SHA %s"; else echo "NONE"; fi\n'
                            % (rel, '$v') for rel in lookups))
            results = {}
            for cache in ('0', '1'):
                parses = Path(tmp) / 'parses'
                if parses.exists():
                    parses.unlink()
                done, _rows = self._run(self._script(tmp, body), {'CACHE': cache})
                self.assertEqual(done.returncode, 0, done.stderr)
                results[cache] = (done.stdout.splitlines(),
                                  len(parses.read_text().splitlines()) if parses.exists() else 0)
            self.assertEqual(results['1'][0], results['0'][0])
            self.assertEqual(results['0'][0], ['SHA ' + good, 'SHA ' + hashlib.sha256(b'b').hexdigest(),
                                               'NONE', 'SHA ' + good, 'NONE'])
            self.assertEqual(results['0'][1], 5)
            # One parse fills the cache; the odd name and two misses re-read.
            self.assertEqual(results['1'][1], 4)


if __name__ == '__main__':
    unittest.main()
