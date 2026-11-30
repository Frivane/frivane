#!/usr/bin/env python3
"""The hosted guest NSS step must keep /etc/nsswitch.conf's mode under umask 077.

r22a (6 November 2026): the worker's `umask 077` made the replacement 0600,
the step then asserted the original 0644 after the rename and stopped,
leaving a root-only nsswitch.conf. Root-only (real ownership checks); runs
the exact generated script against a temporary copy of the paths it touches.
"""
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ORIGINAL = (b'# fixture\npasswd:         files systemd\ngroup:          files systemd\n'
            b'shadow:         files systemd\nhosts:          files dns\n')


@unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid() == 0,
                     'root Linux ownership controls')
class HostedNssNormalize(unittest.TestCase):
    def test_original_mode_survives_umask_077(self):
        hosted = runpy.run_path(str(HERE / 'run-hosted-guest-r10.py'), run_name='nss_probe')
        with tempfile.TemporaryDirectory(dir='/run') as tmp:
            etc = Path(tmp) / 'etc'
            etc.mkdir(mode=0o755)
            conf = etc / 'nsswitch.conf'
            conf.write_bytes(ORIGINAL)
            conf.chmod(0o644)
            base = Path(tmp) / 'var-lib-aegis-auto-ci'
            script = (hosted['nss_source']()
                      .replace("'/etc/nsswitch.conf'", repr(str(conf)))
                      .replace("'/etc/.nsswitch.conf.aegis-auto-ci'",
                               repr(str(etc / '.nsswitch.conf.aegis-auto-ci')))
                      .replace("'/etc'", repr(str(etc)))
                      .replace("'/var/lib/aegis-auto-ci'", repr(str(base))))
            self.assertNotIn("'/etc/", script)
            result = subprocess.run([sys.executable, '-I', '-c', script],
                                    preexec_fn=lambda: os.umask(0o077),
                                    capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode()[-500:])
            self.assertEqual(stat.S_IMODE(conf.stat().st_mode), 0o644)
            self.assertIn(b'passwd: files\n', conf.read_bytes())
            self.assertTrue((base / 'nss-normalization.json').exists())


if __name__ == '__main__':
    unittest.main()
