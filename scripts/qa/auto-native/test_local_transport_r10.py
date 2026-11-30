"""Inert FD inheritance check; no SSH, guest, or Aegis selector starts."""
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest

WRAPPER = Path(__file__).with_name('run-local-transport-r10.py')


class TransportFdTests(unittest.TestCase):
    def test_descendant_inherits_private_log_instead_of_parent_pipe(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'stage.transport.log'
            program = ("import importlib.util,subprocess,sys;"
                "spec=importlib.util.spec_from_file_location('transport',sys.argv[1]);"
                "module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);"
                "module.redirect_fds(sys.argv[2]);"
                "subprocess.Popen([sys.executable,'-c','import time;time.sleep(1.2)'],"
                "start_new_session=True);"
                "print('private-stage-output',flush=True);"
                "raise SystemExit(7)")
            started = time.monotonic()
            try:
                completed = subprocess.run([sys.executable, '-c', program, str(WRAPPER), str(log)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=0.8, check=False)
            finally:
                # The inert descendant exits naturally; no process is killed.
                time.sleep(1.3)
            self.assertLess(time.monotonic() - started - 1.3, 0.8)
            self.assertEqual(completed.returncode, 7)
            self.assertEqual(completed.stdout, b'')
            self.assertEqual(completed.stderr, b'')
            self.assertEqual(log.read_text(), 'private-stage-output\n')
            self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)

    def test_existing_log_refuses_without_clobber(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'stage.transport.log'
            log.write_text('retained failure\n')
            program = ("import importlib.util,sys;"
                "spec=importlib.util.spec_from_file_location('transport',sys.argv[1]);"
                "module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);"
                "module.redirect_fds(sys.argv[2])")
            completed = subprocess.run([sys.executable, '-c', program, str(WRAPPER), str(log)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=2, check=False)
            self.assertNotEqual(completed.returncode, 0)
            self.assertEqual(log.read_text(), 'retained failure\n')


if __name__ == '__main__':
    unittest.main()
