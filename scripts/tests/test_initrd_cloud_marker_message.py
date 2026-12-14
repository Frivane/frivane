#!/usr/bin/env python3
"""prepare-cloud without the cloud-init marker names the missing step.

0.3.52 on an Ubuntu 24.04 cloud image: the desktop join stopped with the raw
"[Errno 2] No such file or directory: '/etc/cloud/cloud-init.disabled'".
Nothing is changed on the host: the check runs before any other step.
"""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / 'lib')]
import aegis_initrd_policy as p


class MissingMarker(unittest.TestCase):
    def test_missing_marker_is_a_plain_instruction_not_an_errno(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / 'etc/cloud').mkdir(parents=True)
            run = mock.Mock(side_effect=AssertionError('no command may run'))
            with mock.patch.object(p.os, 'geteuid', return_value=0):
                with self.assertRaises(ValueError) as caught:
                    p.prepare_cloud_dependencies(opt_in=True, root=root, run=run)
            text = str(caught.exception)
            self.assertNotIn('Errno', text)
            self.assertIn('/etc/cloud/cloud-init.disabled', text)
            self.assertIn('restart the computer', text)
            run.assert_not_called()
            self.assertEqual(sorted(os.listdir(Path(root) / 'etc/cloud')), [])


if __name__ == '__main__':
    unittest.main()
