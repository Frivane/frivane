#!/usr/bin/env python3
"""Бюджет обычного block и непривилегированная модель его снятия."""
import fcntl
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
# Ссылки и границы каждой группы приведены в документе ветки.
LOCK = 30
MANAGER = 3 * 30
GENERATION = 3 * 4 + .4
APPLY = 3 * (3 * GENERATION + 10 + 4 * 3) + .8
ASSESSMENT = 6 * 3 + 4 * 3
INTERNAL = LOCK + MANAGER + APPLY + ASSESSMENT
SCALE = .005
WORKER = r'''
import fcntl, os, pathlib, signal, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
with open('guard.lock', 'w') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    pathlib.Path('ready').write_text(str(os.getpid()))
    for seconds in map(float, sys.argv[1:]):
        time.sleep(seconds)
    pathlib.Path('completed').touch()
'''


def identity(pid):
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return fields[19], Path(f'/proc/{pid}/cwd').resolve()


def model(service, caller, mode):
    """PID1 моделируется; процесс, flock, SIGTERM/SIGKILL и wait настоящие."""
    assert 0 < service < caller
    phases = [LOCK, MANAGER, APPLY, ASSESSMENT]
    if mode == 'overdue':
        phases = [caller + 20]
    with tempfile.TemporaryDirectory(prefix='guard-deadline-') as temporary:
        directory = Path(temporary)
        worker = subprocess.Popen(
            [sys.executable, '-c', WORKER, *(str(s * SCALE) for s in phases)],
            cwd=directory, start_new_session=True)
        started = time.monotonic()
        saved = identity(worker.pid)
        assert saved[1] == directory
        try:
            ready_deadline = started + 2
            while not directory.joinpath('ready').exists():
                assert worker.poll() is None and time.monotonic() < ready_deadline
                time.sleep(.002)
            assert directory.joinpath('ready').read_text() == str(worker.pid)
            if mode == 'overdue':
                assert identity(worker.pid) == saved
                worker.send_signal(signal.SIGTERM)
                time.sleep(.03)
                assert worker.poll() is None, 'Процесс должен игнорировать SIGTERM'
            remaining = max(.001, service * SCALE - (time.monotonic() - started))
            try:
                result = worker.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                assert identity(worker.pid) == saved
                os.killpg(worker.pid, signal.SIGKILL)
                assert worker.wait(timeout=2) == -signal.SIGKILL
                assert not directory.joinpath('completed').exists()
                result = 124
            assert worker.poll() is not None
            assert not Path(f'/proc/{worker.pid}').exists()
            with directory.joinpath('guard.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if mode == 'slow':
                assert result == 0 and directory.joinpath('completed').exists(), (
                    f'Честная операция {INTERNAL:g} с прервана сроком {service:g} с')
            else:
                assert result == 124, 'Превышение обязано завершить процесс'
            print(f'Модель {mode}: внутренние сроки {INTERNAL:g} с, '
                  f'служба {service:g} с, вызов {caller:g} с, результат {result}',
                  flush=True)
            return result
        finally:
            if worker.poll() is None:
                assert identity(worker.pid) == saved
                os.killpg(worker.pid, signal.SIGKILL)
                worker.wait(timeout=2)


class GuardDeadlineTests(unittest.TestCase):
    def test_both_calls_cover_all_internal_deadlines_and_explicit_reserve(self):
        source = ROOT.joinpath('install.sh').read_text()
        self.assertAlmostEqual(INTERNAL, 328.4)
        for name in ('activate_device_full_wide_capture', 'install_device_full_wide_role'):
            body = re.search(r'^' + name + r'\(\) \{\n.*?^\}', source, re.M | re.S).group()
            service = re.search(r'BLOCK_SERVICE_SECONDS=(\d+)', body)
            caller = re.search(r'BLOCK_CALL_SECONDS=(\d+)', body)
            self.assertIsNotNone(service, name)
            self.assertIsNotNone(caller, name)
            self.assertAlmostEqual(int(service[1]) - INTERNAL, 31.6)
            self.assertEqual(int(caller[1]) - int(service[1]), 20)
            self.assertIn('"${BLOCK_CALL_SECONDS}s" /usr/bin/systemd-run', body)
            self.assertIn('"TimeoutStartSec=${BLOCK_SERVICE_SECONDS}s"', body)
            self.assertIn('TimeoutStartFailureMode=kill -p KillMode=control-group', body)

    def test_native_process_ignoring_term_is_killed_and_reaped(self):
        self.assertEqual(model(360, 380, 'overdue'), 124)

    def test_honest_slow_process_completes_near_internal_limits(self):
        source = ROOT.joinpath('install.sh').read_text()
        for name in ('activate_device_full_wide_capture', 'install_device_full_wide_role'):
            body = re.search(r'^' + name + r'\(\) \{\n.*?^\}', source, re.M | re.S).group()
            service = re.search(r'BLOCK_SERVICE_SECONDS=(\d+)', body)
            caller = re.search(r'BLOCK_CALL_SECONDS=(\d+)', body)
            service = int(service[1]) if service else int(re.search(r'TimeoutStartSec=(\d+)s', body)[1])
            caller = int(caller[1]) if caller else int(re.search(r'--signal=KILL (\d+)s', body)[1])
            with self.subTest(phase=name):
                self.assertEqual(model(service, caller, 'slow'), 0)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--model']:
        sys.exit(model(float(sys.argv[2]), float(sys.argv[3]), sys.argv[4]))
    unittest.main()
