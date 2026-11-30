#!/usr/bin/env python3
"""Actual drill admission, helpers and lanes; recorder transport only.

No SSH, SCP, private key bytes or network: ssh/scp/ssh-keygen are local
recorder stubs. A refused SSH input must stop the whole drill, including a
refusal inside $(...) or a pipeline, so no empty capture is graded as a lane
verdict. Each helper rechecks its own key and the known_hosts file, bound to
the device/inode admitted at the start.
"""
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name('aegis-full-ubuntu-live-drill.sh')
SOURCE = SCRIPT.read_text()
PREFIX = SOURCE.split('# ---- pre-flight ----\n', 1)[0]
DNS_OFF_LANE = SOURCE.split('# ---- lane: DNS off (fail-closed) ----\n', 1)[1].split(
    '# ---- lane: DNS preview', 1)[0]
STALE_LANE = SOURCE.split('# Stale rules check\n', 1)[1].split('# ---- uninstall lane', 1)[0]
# Top-level refusal exits 2; a refusal inside a subshell terminates the drill.
STOPPED = (2, -signal.SIGTERM)
ALL_LANES_BUT_DNS_OFF = ('socks,transport_matrix,brain,redirect_wide,dns_preview,'
                         'tproxy_gateway,ipv6,uninstall')
# Every transport call "shows" a DNS leak and a stale chain, so only a real
# transport outcome can be graded. FLIP makes one input unsafe right after
# the BEFORE snapshot, as an operator-side change during a drill would.
RECORDER = '''#!/bin/sh
echo "${0##*/}" >> "$RECORD"
case "$*" in *"=== iptables nat ==="*) [ -z "${FLIP:-}" ] || chmod 644 "$FLIP" ;; esac
echo "203.0.113.5 STREAM example.com"
echo "rc=0"
echo "Chain AEGIS_WIDE_X (1 references)"
'''


class DrillRefusalTests(unittest.TestCase):
    def setUp(self):
        self.bash = shutil.which('bash')
        self.assertIsNotNone(self.bash, 'bash is required')
        version = subprocess.run([self.bash, '-c', 'echo "${BASH_VERSINFO[0]}"'],
                                 capture_output=True, text=True, timeout=10).stdout
        self.assertGreaterEqual(int(version or 0), 4, 'bash 4+ is required')
        self.tmp = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        private = self.root / 'private'
        private.mkdir(mode=0o700)
        self.key_a, self.key_b = private / 'key-a', private / 'key-b'
        self.known = private / 'known_hosts'
        for path in (self.key_a, self.key_b, self.known):
            path.write_bytes(b'INERT_NOT_A_KEY ' + path.name.encode() + b'\n')
            path.chmod(0o600)
        tools = self.root / 'tools'
        tools.mkdir(mode=0o700)
        for name, body in (('ssh', RECORDER), ('scp', RECORDER),
                           ('ssh-keygen', '#!/bin/sh\nexit 0\n')):
            (tools / name).write_text(body)
            (tools / name).chmod(0o700)
        self.record = self.root / 'transport.log'
        self.artifacts = self.root / 'result'
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(('VPS_', 'AEGIS_')) and k not in (
                   'RELAY_HOST', 'EXPECTED_EGRESS_IPS', 'SKIP_LANES', 'RUN_UNINSTALL',
                   'ARTIFACT_DIR', 'SSH_AUTH_SOCK', 'FLIP', 'TARGET', 'RECORD')}
        env.update(PATH=str(tools) + os.pathsep + os.environ['PATH'], RECORD=str(self.record),
                   ARTIFACT_DIR=str(self.artifacts), RELAY_HOST='192.0.2.30',
                   EXPECTED_EGRESS_IPS='192.0.2.30', VPS_A_HOST='192.0.2.10',
                   VPS_A_SSH_ALIAS='fixture-a', VPS_A_SSH_KEY=str(self.key_a),
                   AEGIS_SSH_KNOWN_HOSTS=str(self.known), VPS_B_HOST='192.0.2.11',
                   VPS_B_SSH_ALIAS='fixture-b', VPS_B_SSH_KEY=str(self.key_b))
        self.env = env

    def run_bash(self, argv, ignore_term=False, **extra):
        if self.record.exists():
            self.record.unlink()
        if ignore_term:
            # A signal ignored on entry cannot be trapped or reset by bash.
            argv = [self.bash, '-c', 'trap "" TERM; exec "$@"', 'fixture'] + argv
        result = subprocess.run(argv, env={**self.env, **extra}, capture_output=True,
                                text=True, timeout=60)
        calls = self.record.read_text().split() if self.record.exists() else []
        for path in (self.key_a, self.key_b, self.known):
            path.chmod(0o600)
        return result, calls

    def run_leaf(self, suffix, ignore_term=False, **extra):
        leaf = self.root / 'leaf.sh'
        leaf.write_text(PREFIX + suffix)
        return self.run_bash([self.bash, str(leaf)], ignore_term, **extra)

    def run_drill(self, ignore_term=False, **extra):
        # Only VPS_A and the dns_off lane: pre-flight, BEFORE, dns_off,
        # teardown, stale check, AFTER and the runtime-events copy.
        extra = dict(VPS_B_HOST='', VPS_B_SSH_ALIAS='', VPS_B_SSH_KEY='',
                     SKIP_LANES=ALL_LANES_BUT_DNS_OFF, **extra)
        result, calls = self.run_bash([self.bash, str(SCRIPT)], ignore_term, **extra)
        log = self.artifacts / 'commands.log'
        return result, calls, log.read_text() if log.exists() else ''

    def assert_stopped(self, result, calls, target):
        self.assertIn(result.returncode, STOPPED, result.stderr)
        self.assertNotIn('CONTINUED', result.stdout)
        self.assertNotIn('verdict=PASS', result.stdout + result.stderr)
        self.assertEqual(calls, [])
        self.assertIn('FATAL: preconfigured SSH identity and pinned host key required', result.stderr)
        self.assertNotIn(str(target), result.stdout + result.stderr)

    def test_refusal_inside_substitution_or_pipeline_stops_the_drill(self):
        cases = (('ssh_a', self.key_a, 'ssh'), ('ssh_a', self.known, 'ssh'),
                 ('ssh_b', self.key_b, 'ssh'), ('ssh_b', self.known, 'ssh'),
                 ('scp_a', self.key_a, 'scp'), ('scp_a', self.known, 'scp'))
        contexts = ('out="$({0} fixture)"\n', 'stale=$({0} fixture)\n',
                    '{0} fixture | cat\n', 'echo "$({0} fixture | head -1)"\n')
        for helper, target, tool in cases:
            for context in contexts:
                with self.subTest(helper=helper, target=target.name, context=context):
                    suffix = context.format(helper) + 'echo CONTINUED\n'
                    result, calls = self.run_leaf(suffix)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn('CONTINUED', result.stdout)
                    self.assertEqual(calls, [tool])
                    result, calls = self.run_leaf('chmod 644 "$TARGET"\n' + suffix,
                                                  TARGET=str(target))
                    self.assert_stopped(result, calls, target)

    def test_actual_lanes_never_grade_a_refused_capture(self):
        # Review repro: the input is unsafe only while these two lanes run.
        lanes = DNS_OFF_LANE + STALE_LANE + 'chmod 600 "$TARGET"\necho CONTINUED\n'
        result, calls = self.run_leaf(lanes, TARGET=str(self.key_a))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('lane=dns_off verdict=PARTIAL', result.stderr)
        self.assertIn('lane=cleanup verdict=PARTIAL', result.stderr)
        self.assertEqual(calls, ['ssh', 'ssh'])
        for target in (self.key_a, self.known):
            with self.subTest(target=target.name):
                result, calls = self.run_leaf('chmod 644 "$TARGET"\n' + lanes,
                                              TARGET=str(target))
                self.assert_stopped(result, calls, target)
                self.assertNotIn('verdict=', result.stderr)

    def test_actual_drill_stops_at_mid_run_refusal_and_names_recovery(self):
        result, calls, log = self.run_drill()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('lane=dns_off verdict=PARTIAL', log)
        self.assertIn('lane=cleanup verdict=PARTIAL', log)
        self.assertTrue((self.artifacts / 'result.json').exists())
        self.assertNotIn('aegis-wide-disable.sh', result.stderr)
        for target in (self.key_a, self.known):
            with self.subTest(target=target.name):
                shutil.rmtree(self.artifacts)
                result, calls, log = self.run_drill(FLIP=str(target))
                self.assertIn(result.returncode, STOPPED, result.stderr)
                # Only pre-flight and BEFORE ran; dns_off was never graded.
                self.assertEqual(calls, ['ssh', 'ssh'])
                self.assertNotIn('verdict=PASS', log)
                self.assertNotIn('lane=dns_off', log)
                self.assertFalse((self.artifacts / 'result.json').exists())
                self.assertFalse((self.artifacts / 'summary.md').exists())
                for text in (result.stderr, log):
                    self.assertIn('VPS_A may remain in AEGIS wide mode', text)
                    self.assertIn('/tmp/aegis-wide-helpers/aegis-wide-disable.sh', text)
                self.assertNotIn(str(target), result.stdout + result.stderr + log)

    def test_capture_rc_is_checked_even_if_the_stop_signal_is_ignored(self):
        lanes = ('chmod 644 "$TARGET"\n' + DNS_OFF_LANE + STALE_LANE +
                 'chmod 600 "$TARGET"\necho CONTINUED\n')
        result, calls = self.run_leaf(lanes, ignore_term=True, TARGET=str(self.key_a))
        # Nothing stops this snippet, yet neither refused capture is graded PASS.
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CONTINUED', result.stdout)
        self.assertEqual(calls, [])
        self.assertNotIn('verdict=PASS', result.stderr)
        self.assertRegex(result.stderr, r'lane=dns_off verdict=PARTIAL reason=\S.*rc=2')
        self.assertRegex(result.stderr, r'lane=cleanup verdict=PARTIAL reason=\S.*rc=2')
        result, calls, log = self.run_drill(ignore_term=True, FLIP=str(self.key_a))
        # The next top-level helper call still stops the drill.
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(calls, ['ssh', 'ssh'])
        self.assertNotIn('verdict=PASS', log)
        self.assertRegex(log, r'lane=dns_off verdict=PARTIAL reason=\S.*rc=2')
        self.assertFalse((self.artifacts / 'result.json').exists())

    def test_each_helper_rechecks_its_own_key_and_known_hosts(self):
        helpers = (('ssh_a', 'ssh', 'fixture'), ('ssh_b', 'ssh', 'fixture'),
                   ('scp_a', 'scp', 'fixture-upload root@fixture-a:/tmp/fixture'))
        uses = {'ssh_a': (self.key_a, self.known), 'ssh_b': (self.key_b, self.known),
                'scp_a': (self.key_a, self.known)}
        for target in (None, self.key_a, self.key_b, self.known):
            for helper, tool, args in helpers:
                name = target.name if target else 'none'
                with self.subTest(helper=helper, unsafe=name):
                    suffix = '%s %s\necho "helper_rc=$?"\n' % (helper, args)
                    if target is not None:
                        suffix = 'chmod 644 "$TARGET"\n' + suffix
                    result, calls = self.run_leaf(suffix, TARGET=str(target or ''))
                    if target in uses[helper]:
                        self.assertEqual(result.returncode, 2, result.stderr)
                        self.assertNotIn('helper_rc=', result.stdout)
                        self.assertEqual(calls, [])
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn('helper_rc=0', result.stdout)
                        self.assertEqual(calls, [tool])

    def test_rechecks_refuse_a_replacement_of_the_admitted_file(self):
        # Same name, same safe metadata, different inode after admission.
        replace = ('cp -p "$TARGET" "$TARGET.next" && mv -f "$TARGET.next" "$TARGET"\n'
                   '{0} fixture\necho "helper_rc=$?"\n')
        for helper, target in (('ssh_a', self.key_a), ('ssh_b', self.key_b),
                               ('scp_a', self.key_a), ('ssh_a', self.known)):
            with self.subTest(helper=helper, target=target.name):
                before = target.stat().st_ino
                result, calls = self.run_leaf(replace.format(helper), TARGET=str(target))
                self.assertNotEqual(target.stat().st_ino, before)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertNotIn('helper_rc=', result.stdout)
                self.assertEqual(calls, [])


if __name__ == '__main__':
    unittest.main()
