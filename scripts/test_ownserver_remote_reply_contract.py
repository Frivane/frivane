#!/usr/bin/env python3
"""Four content checks + four source-wiring checks; NOT Rust parser/test execution.

The commit-window checks execute the real installer ``commit()`` (with root and
run-owner checks stubbed) and compare its progress steps with the client's set.
"""
import ast
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
REPLY = ROOT / 'aegis-provision/src/remote_reply.rs'
TESTS = ROOT / 'aegis-provision/src/remote_reply_tests.rs'
INSTALLER = ROOT / 'aegis-provision/installer/install-own-server.py'


def refusal_codes():
    source = (ROOT / 'aegis-provision/src/error.rs').read_text()
    table = source.split('pub fn parse(value: &str)', 1)[1].split('_ => return None', 1)[0]
    codes = set(re.findall(r'"([a-z_]+)"', table))
    for node in ast.walk(ast.parse(INSTALLER.read_text())):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in ('Fail', 'write_error') and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)):
            codes.add(node.args[0].value)
    return codes


def load_installer(name):
    spec = importlib.util.spec_from_file_location(name, INSTALLER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def client_change_steps():
    """The progress steps after which the client treats commit as started."""
    match = re.search(r'const COMMIT_CHANGES: &\[&str\] = &\[([^\]]*)\];', REPLY.read_text())
    if match is None:
        return set()
    return set(re.findall(r'"([a-z_]+)"', match.group(1)))


def progress_steps(function):
    return {
        node.args[0].value for node in ast.walk(function)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        and node.func.id == 'progress' and node.args
        and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)
    }


def installer_commit_steps():
    """Every progress step ``commit`` can print, directly or through its callees."""
    functions = {node.name: node for node in ast.parse(INSTALLER.read_text()).body
                 if isinstance(node, ast.FunctionDef)}
    seen, pending, steps = set(), ['commit'], set()
    while pending:
        name = pending.pop()
        if name in seen or name not in functions:
            continue
        seen.add(name)
        steps |= progress_steps(functions[name])
        pending.extend(node.func.id for node in ast.walk(functions[name])
                       if isinstance(node, ast.Call) and isinstance(node.func, ast.Name))
    return steps


# Audit events that change a file, a directory or a process. Reads are allowed.
CHANGE_EVENTS = {
    'os.mkdir', 'os.chmod', 'os.chown', 'os.rename', 'os.remove', 'os.rmdir',
    'os.truncate', 'os.symlink', 'os.link', 'os.utime', 'shutil.copyfile',
    'shutil.copymode', 'shutil.copystat', 'shutil.rmtree', 'shutil.move',
    'subprocess.Popen', 'os.system', 'os.exec', 'os.posix_spawn', 'os.spawn', 'os.fork',
}
WATCH = {'on': False, 'changes': []}


def change_audit(event, args):
    if not WATCH['on']:
        return
    if event == 'open':
        mode, flags = (args[1] if len(args) > 1 else None), (args[2] if len(args) > 2 else 0)
        writing = isinstance(mode, str) and any(ch in mode for ch in 'wax+')
        writing |= isinstance(flags, int) and bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT))
        if writing:
            WATCH['changes'].append(event)
            raise ChangeBeforeMarker(event)
    elif event in CHANGE_EVENTS:
        WATCH['changes'].append(event)
        # Refuse the change itself: a misplaced marker must not touch a host.
        raise ChangeBeforeMarker(event)


class MarkerReached(Exception):
    pass


class ChangeBeforeMarker(Exception):
    pass


class RemoteReplyContract(unittest.TestCase):
    def test_client_and_installer_share_the_commit_change_steps(self):
        client = client_change_steps()
        self.assertIn('apply', client)
        self.assertEqual(client, installer_commit_steps())

    @staticmethod
    def reachable_request(module, decision):
        """Host files that let each decision reach its first real change."""
        module.ETC.mkdir(parents=True)
        (module.ETC / 'ca.pem').write_bytes(b'fixture-ca')
        if decision != 'install':
            module.ROOT.mkdir(parents=True)
            module.STATE.write_text('{}', encoding='utf-8')
            (module.ETC / 'server.toml').write_text('fixture', encoding='utf-8')
        parts = [(name, b'' if name == 'bundle.json' else b'fixture-ca')
                 for name in ('bundle.json', 'outer-ca.pem', 'inner-ca.pem', 'device-ca.pem')]
        return {'invitation_sha256': 'ab' * 32, 'decision': decision, 'run_id': 'cd' * 16,
                'profile_b64': '', 'digest': module.profile_digest(parts), 'relay_port': 443,
                'enroll_port': 9445, 'ssh_port': 22, 'advertise': '192.0.2.1',
                'device_id': 'own-fixture'}

    def test_change_marker_precedes_every_commit_change(self):
        module = load_installer('remote_reply_window')
        sys.addaudithook(change_audit)
        for decision in ('install', 'update', 'reuse'):
            with self.subTest(decision=decision), tempfile.TemporaryDirectory() as directory:
                saved = module.isolate_host_paths(Path(directory))
                steps = []

                def progress(step):
                    steps.append(step)
                    if step == 'apply':
                        WATCH['on'] = False
                        raise MarkerReached()

                try:
                    request = self.reachable_request(module, decision)
                    with mock.patch.object(module, 'require_root'), \
                            mock.patch.object(module, 'require_run_owner'), \
                            mock.patch.object(module, 'progress', side_effect=progress):
                        WATCH['on'], WATCH['changes'] = True, []
                        try:
                            module.commit(request)
                        except MarkerReached:
                            pass
                        except Exception as exc:  # noqa: BLE001 - report, never pass
                            self.fail(f'commit left before its change marker: {type(exc).__name__} after {WATCH["changes"]}')
                        else:
                            self.fail('commit returned without its change marker')
                finally:
                    WATCH['on'] = False
                    for name, value in saved.items():
                        setattr(module, name, value)
                self.assertEqual(steps, ['apply'])
                self.assertEqual(WATCH['changes'], [])


    def test_rust_matrix_covers_both_refusal_tables(self):
        roster = TESTS.read_text().split('const REFUSALS:', 1)[1].split('];', 1)[0]
        self.assertEqual(set(re.findall(r'"([a-z_]+)"', roster)), refusal_codes())

    def test_real_writer_emits_complete_empty_and_nonempty_refusals(self):
        spec = importlib.util.spec_from_file_location('remote_reply_fixture', INSTALLER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for code in refusal_codes():
            for detail in ('', 'synthetic-fixture-detail-not-a-credential'):
                with self.subTest(code=code, empty=not detail):
                    captured = io.StringIO()
                    with contextlib.redirect_stderr(captured):
                        module.write_error(code, detail)
                    self.assertTrue(json.loads(captured.getvalue()) == {'error': code, 'detail': detail})

    def test_wiring_completed_refusal_uses_fixed_nonempty_discriminator(self):
        source = REPLY.read_text()
        self.assertNotIn('ProvisionError::new(mapped, "", lang)', source)
        self.assertIn('ProvisionError::new(mapped, SERVER_REFUSED, lang)', source)
        self.assertRegex(source, r'const SERVER_REFUSED: &str = "[^"\n]+";')

    def test_wiring_completed_process_has_a_finished_failure_fallback(self):
        source = REPLY.read_text()
        body = source.split('fn parse_remote(', 1)[1].split('fn reply_uncertain(', 1)[0]
        self.assertNotIn('commit_reply_absent(&text)', body)
        self.assertIn('reply_uncertain(&text)', body)
        self.assertIn('FINISHED_FAILURE', body)

    def test_wiring_stdout_parser_retains_eof_and_object_checks(self):
        source = REPLY.read_text()
        self.assertNotIn('ErrorCode::RemoteFailed, "json", lang', source)
        self.assertIn('error.is_eof()', source)
        self.assertIn('let Some(map) = value.as_object() else', source)

    def test_wiring_live_runner_delegates_to_the_reply_parser(self):
        source = (ROOT / 'aegis-provision/src/install.rs').read_text()
        body = source.split('async fn run_remote(', 1)[1].split('async fn cleanup(', 1)[0]
        for token in ('parse_reply(', 'output.status', '&output.stdout', '&output.stderr'):
            self.assertIn(token, body)
        self.assertIn('mod remote_reply_tests;', REPLY.read_text())


if __name__ == '__main__':
    unittest.main()
