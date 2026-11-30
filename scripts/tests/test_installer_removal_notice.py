"""Generated prerm/postrm warnings distinguish absent and unknown protection."""
from pathlib import Path
import tempfile
import unittest

import test_installer_removal_fail_closed as closed


class RemovalNotice(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_refusal_notice_names_risk_and_observed_guard_state(self):
        for phase in ('prerm', 'postrm'):
            for present in (False, None, True):
                with self.subTest(phase=phase, present=present):
                    hook, _ = closed.generated_hook(self.root, phase)
                    hook['TEARDOWN_STARTED'] = True
                    hook['guard_table_present'] = lambda: present
                    notice = hook['protection_off_notice']()
                    if present:
                        self.assertIsNone(notice)
                        continue
                    closed.RemovalFailsClosed.assert_guard_warning(self, notice, unknown=present is None)
                    self.assertIn('review the client service state', notice)
                    if phase == 'prerm':
                        self.assertIn('the package stays installed', notice)
                        self.assertIn('systemctl is-active aegis-client.service', notice)
                    else:
                        self.assertIn('dpkg has already deleted the package program files', notice)


if __name__ == '__main__':
    unittest.main()
